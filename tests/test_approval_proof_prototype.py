"""Tasks 1.1 to 1.6 of `executor-verified-approval`. All keys are made here. No test runs `pct`."""

import json
import os
import secrets
import threading
from dataclasses import replace
from subprocess import CompletedProcess
from types import SimpleNamespace

import cbor2
import pytest
import webauthn
from approval_proof_prototype import (
    DigestClaimStore,
    Refused,
    check_path,
    check_proof,
    load_key_file,
    node_dispatch,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers.exceptions import InvalidAuthenticationResponse

from privilege_broker.core.canonical import b64encode, sha256
from privilege_broker.core.ceremony import Ceremony, Purpose
from privilege_broker.core.pickup import MAX_APPROVAL_HOLD_SECONDS, pve_pickup_deadline
from privilege_broker.pve.authorization import (
    CERTIFICATE_MAX_TTL_SECONDS,
    CapabilityProfile,
    LeaseFactory,
    LeaseSigner,
    Policy,
    create_request,
)
from privilege_broker.pve.dispatcher import ClaimStore, DispatchConfig

RP_ID = "approve.example.test"
ORIGIN = f"https://{RP_ID}"
DEADLINE = 1_800_000_000
CT_ID = 101
APPROVAL_ID = "0b0e7c2a-1111-4222-8333-944444444444"
CREDENTIAL_ID = b64encode(secrets.token_bytes(32))
KEY = ec.generate_private_key(ec.SECP256R1())


def pem(key) -> str:
    public = key.public_key()
    return public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def key_document() -> dict:
    entry = {"credential_id": CREDENTIAL_ID, "public_key": pem(KEY), "label": "main", "admin": "admin-1"}
    return {"schema": "pve-approver-keys-v1", "rp_id": RP_ID, "origin": ORIGIN, "snapshot_retention_days": 14,
            "keys": [entry]}


def request_for(action="ct.start", ct_id=CT_ID):
    public_key = LeaseSigner.generate().public_key_openssh()
    return create_request(action, ct_id, "test", "agent", "192.0.2.10", "agent-demo", public_key)


def auth_data(*, rp_id=RP_ID, flags=0x05, extra=b"", cut=0) -> bytes:
    data = bytes.fromhex(sha256(rp_id.encode())) + bytes([flags]) + (7).to_bytes(4, "big") + extra
    return data[: len(data) - cut]


def proof_for(request, *, client=None, raw_client=None, auth=None, key=KEY, purpose=Purpose.PVE_APPROVAL,
              subject=APPROVAL_ID) -> dict:
    """An assertion as an honest page and security key make it. An argument changes one signed part."""
    nonce = secrets.token_bytes(32)
    challenge = b64encode(Ceremony(purpose, subject, nonce, DEADLINE).challenge(request.digest()))
    members = {"type": "webauthn.get", "challenge": challenge, "origin": ORIGIN, "crossOrigin": False}
    members.update(client or {})
    client_json = raw_client(members) if raw_client else json.dumps(members).encode()
    auth = auth_data() if auth is None else auth
    signature = key.sign(auth + bytes.fromhex(sha256(client_json)), ec.ECDSA(hashes.SHA256()))
    return {"schema": "pve-approval-proof-v1", "request": request.to_payload(), "deadline": DEADLINE,
            "nonce": b64encode(nonce), "credential_id": CREDENTIAL_ID, "authenticator_data": b64encode(auth),
            "client_data_json": b64encode(client_json), "signature": b64encode(signature)}


@pytest.fixture
def paths(tmp_path):
    """The two protected files below one `top` directory that the test owns."""
    top = tmp_path / "top"
    keys, database = top / "etc" / "approver" / "keys.json", top / "var" / "dispatcher" / "claims.sqlite3"
    for directory in (top, keys.parent.parent, keys.parent, database.parent.parent, database.parent):
        directory.mkdir(mode=0o755)
    keys.write_text(json.dumps(key_document()))
    keys.chmod(0o644)
    DigestClaimStore(database).close()
    return SimpleNamespace(top=top, keys=keys, database=database, owner=os.geteuid())


def verify(paths, request, proof, **changes):
    arguments = {"action": request.action, "ct_id": request.ct_id, "request_digest": request.digest(),
                 "approval_id": APPROVAL_ID, "retention": 14, "now": DEADLINE,
                 "keys": load_key_file(paths.keys, owner=paths.owner, top=paths.top)}
    return check_proof(proof, **(arguments | changes))


def put(name, value):
    return lambda proof: proof.__setitem__(name, value)


def signed_put(name, value):
    return lambda proof: proof["request"].__setitem__(name, value)


# (reason, change before the signature, change of the proof after it, change of the node input)
REFUSALS = [
    ("proof_names", {}, put("extra", 1), {}),
    ("proof_names", {}, lambda proof: proof.pop("nonce"), {}),
    ("proof_schema", {}, put("schema", "pve-approval-proof-v2"), {}),
    ("request_names", {}, signed_put("node", "node.example.test"), {}),
    ("type", {}, signed_put("ct_id", True), {}),
    ("type", {}, signed_put("ct_id", 0), {}),
    ("type", {}, put("deadline", 2**53), {}),
    ("base64url", {}, lambda proof: proof.__setitem__("credential_id", proof["credential_id"] + "="), {}),
    ("type", {}, put("deadline", True), {}),
    ("type", {}, signed_put("reason", 1), {}),
    ("base64url", {}, lambda proof: proof.__setitem__("nonce", proof["nonce"] + "="), {}),
    ("size", {}, put("signature", b64encode(bytes(8193))), {}),
    ("size", {}, put("authenticator_data", b64encode(bytes(4097))), {}),
    ("size", {}, put("client_data_json", b64encode(bytes(4097))), {}),
    ("action_mismatch", {}, None, {"action": "ct.stop"}),
    ("target_mismatch", {}, None, {"ct_id": CT_ID + 1}),
    ("digest", {}, signed_put("reason", "other"), {}),
    ("digest", {}, None, {"request_digest": "0" * 64}),
    ("credential", {}, put("credential_id", b64encode(b"not pinned")), {}),
    ("client_data", {"raw_client": lambda m: b'{"type":"x",' + json.dumps(m).encode()[1:]}, None, {}),
    ("client_data", {"raw_client": lambda m: json.dumps([m]).encode()}, None, {}),
    ("client_type", {"client": {"type": "webauthn.create"}}, None, {}),
    ("challenge", {"purpose": Purpose.UNIFI_APPROVAL}, None, {}),
    ("challenge", {"subject": "another-approval"}, None, {}),
    ("challenge", {}, None, {"approval_id": "another-approval"}),
    ("origin", {"client": {"origin": "https://broker.example.test"}}, None, {}),
    ("cross_origin", {"client": {"crossOrigin": True}}, None, {}),
    ("cross_origin", {"client": {"crossOrigin": 0}}, None, {}),
    ("top_origin", {"client": {"topOrigin": ORIGIN}}, None, {}),
    ("auth_data_length", {"auth": auth_data(cut=1)}, None, {}),
    ("auth_data_length", {"auth": auth_data(extra=b"\0")}, None, {}),
    ("rp_id", {"auth": auth_data(rp_id="broker.example.test")}, None, {}),
    ("flag_up", {"auth": auth_data(flags=0x04)}, None, {}),
    ("flag_uv", {"auth": auth_data(flags=0x01)}, None, {}),
    ("flag_be", {"auth": auth_data(flags=0x0D)}, None, {}),
    ("flag_bs", {"auth": auth_data(flags=0x15)}, None, {}),
    ("flag_at", {"auth": auth_data(flags=0x45)}, None, {}),
    ("flag_ed", {"auth": auth_data(flags=0x85)}, None, {}),
    ("signature", {"key": ec.generate_private_key(ec.SECP256R1())}, None, {}),
    ("signature", {"key": ec.generate_private_key(ec.SECP384R1())}, None, {}),
]


@pytest.mark.parametrize(("reason", "signed", "mutate", "node"), REFUSALS)
def test_one_change_refuses(paths, reason, signed, mutate, node):
    request = request_for()
    assert verify(paths, request, proof_for(request)).label == "main"
    proof = proof_for(request, **signed)
    if mutate:
        mutate(proof)
    with pytest.raises(Refused, match=f"^{reason}$"):
        verify(paths, request, proof, **node)


def test_only_ct_actions_and_the_retention_of_the_page(paths):
    other = replace(request_for(), action="ct.destroy")
    with pytest.raises(Refused, match="^action$"):
        verify(paths, other, proof_for(other))
    prune = request_for("ct.snapshot_prune")
    verify(paths, prune, proof_for(prune))
    with pytest.raises(Refused, match="^retention$"):
        verify(paths, prune, proof_for(prune), retention=13)


@pytest.mark.parametrize(("offset", "accepted"), [(-301, False), (-300, True), (180, True), (181, False)])
def test_time_window(paths, offset, accepted):
    request = request_for()
    if accepted:
        verify(paths, request, proof_for(request), now=DEADLINE + offset)
        return
    with pytest.raises(Refused, match="^time$"):
        verify(paths, request, proof_for(request), now=DEADLINE + offset)


def test_latest_honest_dispatch_is_in_the_window(paths):
    pickup = pve_pickup_deadline(DEADLINE, DEADLINE, DEADLINE + 300, DEADLINE + MAX_APPROVAL_HOLD_SECONDS)
    assert pickup + CERTIFICATE_MAX_TTL_SECONDS == DEADLINE + 180
    request = request_for()
    verify(paths, request, proof_for(request), now=pickup + CERTIFICATE_MAX_TTL_SECONDS)


def entry_put(name, value):
    return lambda document: document["keys"][0].__setitem__(name, value)


@pytest.mark.parametrize(("reason", "change"), [
    ("key_names", put("extra", 1)),
    ("key_names", entry_put("extra", 1)),
    ("key_schema", put("schema", "v2")),
    ("type", put("snapshot_retention_days", True)),
    ("type", entry_put("label", "")),
    ("type", put("rp_id", 1)),
    ("no_keys", put("keys", [])),
    ("duplicate_key", lambda document: document["keys"].append(document["keys"][0])),
    ("duplicate_key", lambda document: document["keys"].append({**document["keys"][0], "credential_id": "AAAA"})),
    ("key_rp_id", put("rp_id", "example.test")),
    ("public_key", entry_put("public_key", "not a key")),
    ("algorithm", entry_put("public_key", pem(ec.generate_private_key(ec.SECP384R1())))),
    ("algorithm", entry_put("public_key", LeaseSigner.generate().private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode())),
    ("key_json", None),
])
def test_key_file_content(paths, reason, change):
    der = KEY.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert load_key_file(paths.keys, owner=paths.owner, top=paths.top).keys[CREDENTIAL_ID].fingerprint == sha256(der)
    document = key_document()
    if change:
        change(document)
        text = json.dumps(document)
    else:
        text = '{"schema":"x",' + json.dumps(document)[1:]  # a duplicate name
    paths.keys.write_text(text)
    with pytest.raises(Refused, match=f"^{reason}$"):
        load_key_file(paths.keys, owner=paths.owner, top=paths.top)


def moved_and_linked(level):
    level.rename(level.with_name("moved"))
    level.symlink_to(level.with_name("moved"))


@pytest.mark.parametrize("which", ["keys", "database"])
@pytest.mark.parametrize("depth", [0, 1, 2, 3], ids=["file", "parent", "grandparent", "top"])
@pytest.mark.parametrize("fault", ["group", "others", "symlink", "owner"])
def test_unsafe_level(paths, monkeypatch, which, depth, fault):
    path = getattr(paths, which)
    level = [path, *path.parents][depth]
    arguments = {"owner": paths.owner, "dir_owners": {paths.owner}, "top": paths.top}
    check_path(path, **arguments)
    if fault in ("group", "others"):
        level.chmod(level.stat().st_mode | (0o020 if fault == "group" else 0o002))
    elif fault == "symlink":
        moved_and_linked(level)
    else:  # Only root can change an owner, so the answer of `lstat` changes.
        real = os.lstat

        def other_owner(name):
            found = list(real(name))
            if name == level:
                found[4] = paths.owner + 1
            return os.stat_result(found)

        monkeypatch.setattr(os, "lstat", other_owner)
    with pytest.raises(Refused, match="^writable$" if fault in ("group", "others") else f"^{fault}$"):
        check_path(path, **arguments)


@pytest.mark.parametrize("which", ["keys", "database"])
@pytest.mark.parametrize(("reason", "change"), [
    ("links", lambda path: os.link(path, path.with_name("second"))),
    ("missing", lambda path: path.unlink()),
    ("file_type", lambda path: (path.unlink(), path.mkdir(mode=0o700))),
])
def test_unsafe_file(node, which, reason, change):
    text = node.input(proof_for(node.request))
    change(getattr(node.paths, which))
    assert node.run(text) == (1, {"error": reason, "exit_code": 1})
    assert node.ran == []


def library_accepts(proof, request) -> bool:
    numbers = KEY.public_key().public_numbers()
    cose = {1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")}
    challenge = Ceremony(Purpose.PVE_APPROVAL, APPROVAL_ID, webauthn.base64url_to_bytes(proof["nonce"]), DEADLINE)
    response = {"authenticatorData": proof["authenticator_data"], "clientDataJSON": proof["client_data_json"],
                "signature": proof["signature"]}
    credential = {"id": CREDENTIAL_ID, "rawId": CREDENTIAL_ID, "type": "public-key", "response": response}
    try:
        webauthn.verify_authentication_response(
            credential=credential, expected_challenge=challenge.challenge(request.digest()), expected_rp_id=RP_ID,
            expected_origin=ORIGIN, credential_public_key=cbor2.dumps(cose), credential_current_sign_count=0,
            require_user_verification=True,
        )
    except InvalidAuthenticationResponse:
        return False
    return True


# (change, the refusal of the node or None, `webauthn` 3.1.0 accepts). A row with two different answers is on purpose.
COMPARISON = [
    ({}, None, True),
    ({"client": {"other": 1}}, None, True),
    ({"raw_client": lambda m: json.dumps(m).encode().ljust(4096)}, None, True),
    ({"client": {"type": "webauthn.create"}}, "client_type", False),
    ({"client": {"origin": "https://broker.example.test"}}, "origin", False),
    ({"client": {"challenge": "AAAA"}}, "challenge", False),
    ({"auth": auth_data(rp_id="broker.example.test")}, "rp_id", False),
    ({"auth": auth_data(flags=0x04)}, "flag_up", False),
    ({"auth": auth_data(flags=0x01)}, "flag_uv", False),
    ({"auth": auth_data(cut=1)}, "auth_data_length", False),
    ({"auth": auth_data(extra=b"\0")}, "auth_data_length", False),
    ({"auth": auth_data(flags=0x15)}, "flag_bs", False),  # BS without BE
    ({"key": ec.generate_private_key(ec.SECP256R1())}, "signature", False),
    ({"auth": auth_data(flags=0x0D)}, "flag_be", True),  # BE: a synced passkey
    ({"auth": auth_data(flags=0x1D)}, "flag_be", True),  # BE and BS
    ({"auth": auth_data(flags=0x85, extra=cbor2.dumps({}))}, "auth_data_length", True),  # ED, more than 37 bytes
    ({"client": {"crossOrigin": True}}, "cross_origin", True),
    ({"client": {"topOrigin": ORIGIN}}, "top_origin", True),
    ({"raw_client": lambda m: b'{"type":"x",' + json.dumps(m).encode()[1:]}, "client_data", True),  # duplicate name
]


@pytest.mark.parametrize(("signed", "node", "library"), COMPARISON)
def test_compare_with_webauthn(paths, signed, node, library):
    request = request_for()
    proof = proof_for(request, **signed)
    try:
        verify(paths, request, proof)
        refusal = None
    except Refused as exc:
        refusal = str(exc)
    assert (refusal, library_accepts(proof, request)) == (node, library)


class Node:
    """One node with the real dispatcher and leases of the real broker factory."""

    def __init__(self, paths):
        self.paths, self.signer, self.ran, self.log = paths, LeaseSigner.generate(), [], []
        lxc = paths.top.parent / "lxc"
        lxc.mkdir()
        (lxc / f"{CT_ID}.conf").write_text("")
        policy = paths.top.parent / "policy.json"
        grants = {"ct.start": [CT_ID], "ct.snapshot_prune": [CT_ID]}
        policy.write_text(json.dumps({"version": 2, "grants": grants, "snapshot_retention_days": 14}))
        self.config = DispatchConfig(policy, paths.top.parent / "unused.pub", paths.database, lxc)
        self.factory = LeaseFactory(self.signer, Policy({name: frozenset({CT_ID}) for name in grants}, 14))
        self.request = request_for()

    def input(self, proof=None, approval_id=APPROVAL_ID) -> str:
        lease = self.factory.create_lease(
            self.request, CapabilityProfile.OPERATE, [self.request.action], [CT_ID], approval_id=approval_id,
            now=DEADLINE,
        )
        members = lease.to_claims() | ({"approval_proof": proof} if proof else {})
        return json.dumps({"action": self.request.action, "ct_id": CT_ID, "lease": members,
                           "signature": b64encode(lease.signature)})

    def run(self, text, *, now=DEADLINE, runner=None):
        def ran(argv, **_):
            self.ran.append(argv)
            return CompletedProcess(argv, 0, "ok", "")

        return node_dispatch(
            text, self.config, public_key=self.signer.private_key.public_key(), now=now, runner=runner or ran,
            log=self.log.append, keys_path=self.paths.keys, key_owner=self.paths.owner,
            claim_owner=self.paths.owner, top=self.paths.top,
        )

    def rows(self) -> list[tuple]:
        with DigestClaimStore(self.paths.database) as store:
            return [tuple(row) for row in store._connection.execute("SELECT * FROM dispatch_claims ORDER BY lease_id")]


@pytest.fixture
def node(paths):
    return Node(paths)


@pytest.mark.parametrize(("reason", "change"), [
    ("proof_names", lambda proof: None),
    ("signature", lambda proof: proof_for_other_key(proof)),
    ("credential", None),  # the key is removed from the file
])
def test_a_factory_lease_needs_a_valid_assertion(node, reason, change):
    proof = None if reason == "proof_names" else proof_for(node.request)
    if change:
        change(proof)
    else:
        document = key_document()
        document["keys"][0]["credential_id"] = b64encode(b"spare")
        node.paths.keys.write_text(json.dumps(document))
    assert node.run(node.input(proof)) == (1, {"error": reason, "exit_code": 1})
    assert (node.ran, node.rows(), node.log) == ([], [], [])
    node.paths.keys.write_text(json.dumps(key_document()))
    assert node.run(node.input(proof_for(node.request)))[0] == 0


@pytest.mark.parametrize(("reason", "other"), [
    ("digest", {}),  # the same operation, approved for another request
    ("action_mismatch", {"action": "ct.stop"}),
    ("target_mismatch", {"ct_id": CT_ID + 1}),
])
def test_the_node_binds_the_proof_to_its_lease(node, reason, other):
    assert node.run(node.input(proof_for(request_for(**other)))) == (1, {"error": reason, "exit_code": 1})
    assert (node.ran, node.rows()) == ([], [])


def test_the_node_uses_the_retention_of_its_own_policy(node):
    node.request = request_for("ct.snapshot_prune")
    text, policy = node.input(proof_for(node.request)), node.config.policy_path.read_text()
    node.config.policy_path.write_text(policy.replace('days": 14', 'days": 13'))
    assert node.run(text) == (1, {"error": "retention", "exit_code": 1})
    assert (node.ran, node.rows()) == ([], [])
    node.config.policy_path.write_text(policy)
    assert node.run(text)[0] == 0


def test_one_lease_id_with_another_digest_is_unknown(paths):
    with DigestClaimStore(paths.database) as store:
        claim = ("lease", "d1", "ct.start", CT_ID, DEADLINE)
        assert store.claim_digest(*claim) == ("CLAIMED", None)
        store.complete("lease", "SUCCEEDED", 0, "ok", "", DEADLINE)
        assert store.claim_digest(*claim)[0] == "SUCCEEDED"
        assert store.claim_digest("lease", "d2", "ct.start", CT_ID, DEADLINE) == ("UNKNOWN", None)


@pytest.mark.parametrize("path", [
    lambda paths: paths.keys.relative_to(paths.top),
    lambda paths: paths.keys.parent / ".." / "approver" / paths.keys.name,
    lambda paths: paths.top.parent / "policy.json",
], ids=["relative", "dot-dot", "outside"])
def test_path_form(paths, path):
    with pytest.raises(Refused, match="^path$"):
        check_path(path(paths), owner=paths.owner, dir_owners={paths.owner}, top=paths.top)


def test_duplicate_name_in_the_input(node):
    text = node.input(proof_for(node.request)).replace('"deadline":', '"deadline": 1, "deadline":')
    assert node.run(text) == (1, {"error": "duplicate name", "exit_code": 1})


def proof_for_other_key(proof):
    other = ec.generate_private_key(ec.SECP256R1())
    proof["signature"] = b64encode(other.sign(b"other", ec.ECDSA(hashes.SHA256())))


def test_same_lease_again_second_lease_and_later(node):
    text = node.input(proof_for(node.request))
    assert node.run(text)[0] == 0
    assert node.log == [f"approved request={node.request.digest()} key=main action=ct.start ct={CT_ID}"]
    rows = node.rows()
    assert node.run(text)[1]["replayed"] is True
    assert node.run(node.input(proof_for(node.request)))[1]["outcome"] == "unknown"  # second lease, second touch
    assert node.run(text, now=DEADLINE + 181)[1]["error"] == "time"
    assert node.run(text, now=DEADLINE + 301)[1]["error"] == "lease has expired"
    assert (len(node.ran), len(node.log), node.rows()) == (1, 1, rows)


def test_process_ends_between_claim_and_result(node):
    class Killed(BaseException):
        pass

    def killed(argv, **_):
        raise Killed

    text = node.input(proof_for(node.request))
    with pytest.raises(Killed):
        node.run(text, runner=killed)
    assert len(node.log) == 1  # written before the command starts
    assert node.run(node.input(proof_for(node.request)))[1]["outcome"] == "unknown"
    assert node.run(text)[1]["outcome"] == "unknown"
    assert node.ran == []


def test_claim_that_cannot_be_written_is_a_refusal(node):
    with DigestClaimStore(node.paths.database) as store:
        store._connection.execute(
            "CREATE TRIGGER full BEFORE INSERT ON dispatch_claims BEGIN SELECT RAISE(ABORT, 'full'); END"
        )
    reply = node.run(node.input(proof_for(node.request)))[1]
    assert reply == {"error": "claim store is unavailable; nothing was executed", "exit_code": 1}
    assert node.ran == []


def test_two_leases_with_one_digest_at_the_same_time(node):
    texts = [node.input(proof_for(node.request)) for _ in range(2)]
    start, replies = threading.Barrier(2), []

    def run(text):
        start.wait()
        replies.append(node.run(text))

    threads = [threading.Thread(target=run, args=(text,)) for text in texts]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(code for code, _ in replies) == [0, 1]
    assert [reply["outcome"] for code, reply in replies if code] == ["unknown"]
    assert len(node.ran) == len(node.rows()) == 1


def test_old_row_without_digest_and_previous_dispatcher(node):
    text = node.input(proof_for(node.request))
    lease_id = json.loads(text)["lease"]["lease_id"]
    node.paths.database.unlink()
    with ClaimStore(node.paths.database) as previous:
        previous.claim(lease_id, "ct.start", CT_ID, DEADLINE)
        previous.complete(lease_id, "SUCCEEDED", 0, "old", "", DEADLINE)
    reply = node.run(text)[1]
    assert (reply["stdout"], reply["replayed"]) == ("old", True)
    with ClaimStore(node.paths.database) as previous:  # after the upgrade
        assert previous.claim("another-lease", "ct.start", CT_ID, DEADLINE)[0] == "CLAIMED"
        assert previous.claim("a-third-lease", "ct.start", CT_ID, DEADLINE)[0] == "CLAIMED"
    assert node.ran == []


def test_container_on_another_node_gets_no_claim(node):
    (node.config.lxc_conf_dir / f"{CT_ID}.conf").unlink()
    assert node.run(node.input())[1]["error"] == "not_on_this_node"
    assert node.rows() == []

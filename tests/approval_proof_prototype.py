"""Prototype of the approval check of a node. No product code imports it.

It follows the change `executor-verified-approval`: design section 4 (key file), section 6 (steps 5 to 7) and
section 7 (single use). It uses only the standard library, `cryptography` and the base package.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from dataclasses import dataclass, fields
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from privilege_broker.core.canonical import b64decode, b64encode, canonical_json, sha256, unique_names
from privilege_broker.pve.authorization import CanonicalRequest
from privilege_broker.pve.dispatcher import PRUNE_ACTION, ClaimStore, dispatch, parse_request

CT_ACTIONS = frozenset(f"ct.{name}" for name in ("start", "stop", "reboot", "shutdown", "snapshot", "snapshot_prune"))
REQUEST_NAMES = frozenset(field.name for field in fields(CanonicalRequest))
BYTE_LIMITS = {"authenticator_data": 4096, "client_data_json": 4096, "signature": 8192}
PROOF_NAMES = frozenset({"schema", "request", "deadline", "nonce", "credential_id", *BYTE_LIMITS})


class Refused(Exception):
    """A refusal. The text is the reason."""


def require(condition: object, reason: str) -> None:
    if not condition:
        raise Refused(reason)


def is_text(value: object) -> bool:
    return isinstance(value, str) and value != ""


def is_positive(value: object) -> bool:
    return type(value) is int and 0 < value < 2**53


def decoded(value: object) -> bytes:
    """Return the bytes of canonical base64url without padding."""
    require(is_text(value), "type")
    try:
        data = b64decode(value)
    except ValueError:
        raise Refused("base64url") from None
    require(b64encode(data) == value, "base64url")
    return data


def json_object(data: bytes, reason: str) -> dict:
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=unique_names)
    except (ValueError, RecursionError):
        raise Refused(reason) from None
    require(isinstance(document, dict), reason)
    return document


def check_path(path: Path, *, owner: int, dir_owners: set[int], top: Path) -> None:
    """Check the file and each directory from *top* to it. A node uses `/` as *top*."""
    require(path.is_absolute() and ".." not in path.parts and top in path.parents, "path")
    for level in [*reversed(path.parents), path]:
        if level != top and top not in level.parents:
            continue
        try:
            found = os.lstat(level)
        except OSError:
            raise Refused("missing") from None
        require(not stat.S_ISLNK(found.st_mode), "symlink")
        if level == path:
            require(stat.S_ISREG(found.st_mode), "file_type")
            require(found.st_uid == owner, "owner")
            require(found.st_nlink == 1, "links")
        else:
            require(found.st_uid in dir_owners, "owner")
        require(not found.st_mode & 0o022, "writable")


@dataclass(frozen=True)
class ApproverKey:
    public_key: ec.EllipticCurvePublicKey
    label: str
    admin: str
    fingerprint: str


@dataclass(frozen=True)
class KeyFile:
    rp_id: str
    origin: str
    snapshot_retention_days: int
    keys: dict[str, ApproverKey]


def load_key_file(path: Path, *, owner: int = 0, top: Path = Path("/")) -> KeyFile:
    check_path(path, owner=owner, dir_owners={owner}, top=top)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        document = json_object(handle.read(), "key_json")
    require(document.keys() == {"schema", "rp_id", "origin", "snapshot_retention_days", "keys"}, "key_names")
    require(document["schema"] == "pve-approver-keys-v1", "key_schema")
    require(is_text(document["rp_id"]) and is_text(document["origin"]), "type")
    require(urlsplit(document["origin"]).hostname == document["rp_id"], "key_rp_id")
    require(is_positive(document["snapshot_retention_days"]), "type")
    require(isinstance(document["keys"], list) and document["keys"], "no_keys")
    keys: dict[str, ApproverKey] = {}
    for entry in document["keys"]:
        require(isinstance(entry, dict) and entry.keys() == {"credential_id", "public_key", "label", "admin"},
                "key_names")
        require(all(is_text(value) for value in entry.values()), "type")
        decoded(entry["credential_id"])
        require(entry["credential_id"] not in keys, "duplicate_key")
        try:
            public_key = serialization.load_pem_public_key(entry["public_key"].encode("utf-8"))
        except (ValueError, UnsupportedAlgorithm):
            raise Refused("public_key") from None
        require(isinstance(public_key, ec.EllipticCurvePublicKey) and public_key.curve.name == "secp256r1",
                "algorithm")
        der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        require(sha256(der) not in {key.fingerprint for key in keys.values()}, "duplicate_key")
        keys[entry["credential_id"]] = ApproverKey(public_key, entry["label"], entry["admin"], sha256(der))
    return KeyFile(document["rp_id"], document["origin"], document["snapshot_retention_days"], keys)


def check_proof(
    proof: object, *, action: str, ct_id: int, request_digest: str, approval_id: str,
    keys: KeyFile, retention: int, now: int,
) -> ApproverKey:
    """Design section 6 step 5, in its order. Return the key that signed."""
    # 5.1 form
    require(isinstance(proof, dict) and proof.keys() == PROOF_NAMES, "proof_names")
    require(proof["schema"] == "pve-approval-proof-v1", "proof_schema")
    request, deadline = proof["request"], proof["deadline"]
    require(isinstance(request, dict) and request.keys() == REQUEST_NAMES, "request_names")
    require(is_positive(request["ct_id"]) and is_positive(deadline), "type")
    require(all(isinstance(request[name], str) for name in REQUEST_NAMES - {"ct_id"}), "type")
    decoded(proof["nonce"])
    decoded(proof["credential_id"])
    raw = {name: decoded(proof[name]) for name in BYTE_LIMITS}
    require(all(len(raw[name]) <= limit for name, limit in BYTE_LIMITS.items()), "size")
    # 5.2 to 5.5 operation, retention, digest, time
    require(request["action"] in CT_ACTIONS, "action")
    require(request["action"] == action, "action_mismatch")
    require(request["ct_id"] == ct_id, "target_mismatch")
    require(action != PRUNE_ACTION or retention == keys.snapshot_retention_days, "retention")
    digest = sha256(canonical_json(request).encode("ascii"))
    require(digest == request_digest, "digest")
    require(deadline - 300 <= now <= deadline + 180, "time")
    # 5.6 challenge and 5.7 key
    document = {
        "deadline": deadline, "digest": digest, "nonce": proof["nonce"],
        "purpose": "pve-approval", "subject": approval_id,
    }
    challenge = b64encode(bytes.fromhex(sha256(canonical_json(document).encode("ascii"))))
    key = keys.keys.get(proof["credential_id"])
    require(key is not None, "credential")
    # 5.8 client data
    client = json_object(raw["client_data_json"], "client_data")
    require(client.get("type") == "webauthn.get", "client_type")
    require(client.get("challenge") == challenge, "challenge")
    require(client.get("origin") == keys.origin, "origin")
    require(client.get("crossOrigin", False) is False, "cross_origin")
    require("topOrigin" not in client, "top_origin")
    # 5.9 authenticator data: rpIdHash, flags, counter
    data = raw["authenticator_data"]
    require(len(data) == 37, "auth_data_length")
    require(data[:32].hex() == sha256(keys.rp_id.encode("utf-8")), "rp_id")
    for name, bit, wanted in (("up", 0x01, True), ("uv", 0x04, True), ("be", 0x08, False),
                              ("bs", 0x10, False), ("at", 0x40, False), ("ed", 0x80, False)):
        require(bool(data[32] & bit) is wanted, f"flag_{name}")
    # 5.10 signature
    signed = data + bytes.fromhex(sha256(raw["client_data_json"]))
    try:
        key.public_key.verify(raw["signature"], signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise Refused("signature") from None
    return key


class DigestClaimStore(ClaimStore):
    """The claim store with one nullable, unique column for the request digest."""

    def _apply_schema(self, deadline: float) -> None:
        super()._apply_schema(deadline)
        self._wait_for_the_next_statement(deadline)
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in self._connection.execute("PRAGMA table_info(dispatch_claims)")}
            if "request_digest" not in columns:
                self._connection.execute("ALTER TABLE dispatch_claims ADD COLUMN request_digest TEXT")
            self._connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS dispatch_claims_digest ON dispatch_claims (request_digest)"
            )
            self._connection.execute("COMMIT")
        except BaseException:
            if self._connection.in_transaction:
                self._connection.execute("ROLLBACK")
            raise

    def claim_digest(self, lease_id: str, digest: str, action: str, ct_id: int, now: int) -> tuple[str, dict | None]:
        """Claim both in one statement. A used digest of another lease changes no row."""
        cursor = self._connection.execute(
            "INSERT OR IGNORE INTO dispatch_claims (lease_id, action, ct_id, state, created_at, request_digest) "
            "VALUES (?, ?, ?, 'CLAIMED', ?, ?)",
            (lease_id, action, ct_id, now, digest),
        )
        if cursor.rowcount == 1:
            return ("CLAIMED", None)
        row = self._connection.execute(
            "SELECT request_digest FROM dispatch_claims WHERE lease_id = ?", (lease_id,)
        ).fetchone()
        if row is None or row["request_digest"] not in (None, digest):
            return ("UNKNOWN", None)
        return self.claim(lease_id, action, ct_id, now)


@dataclass
class _Gate:
    """The store that `dispatch` gets. It calls `claim` after its present checks and the node locality."""

    store: DigestClaimStore
    prove: object
    log: object
    complete: object

    def claim(self, lease_id: str, action: str, ct_id: int, now: int) -> tuple[str, dict | None]:
        key, digest = self.prove()
        state = self.store.claim_digest(lease_id, digest, action, ct_id, now)
        if state[0] == "CLAIMED":
            self.log(f"approved request={digest} key={key.label} action={action} ct={ct_id}")
        return state


def node_dispatch(
    text: str, config, *, public_key, now: int, keys_path: Path, claim_owner: int, runner, log,
    key_owner: int = 0, top: Path = Path("/"),
) -> tuple[int, dict]:
    """Run the real dispatcher with the new checks of design section 6."""
    try:
        request = parse_request(text)
        document = json.loads(text, object_pairs_hook=unique_names)  # step 1: no duplicate name at any level
        keys = load_key_file(keys_path, owner=key_owner, top=top)
        check_path(config.claim_db_path, owner=claim_owner, dir_owners={0, claim_owner}, top=top)

        def prove() -> tuple[ApproverKey, str]:
            lease = request.lease
            digest = lease.approval_binding["request_digest"]
            key = check_proof(
                document["lease"].get("approval_proof"), action=request.action, ct_id=request.ct_id,
                request_digest=digest, approval_id=lease.approval_id, keys=keys,
                # `dispatch` loaded this policy before. A real node reads it once.
                retention=json.loads(config.policy_path.read_bytes())["snapshot_retention_days"], now=now,
            )
            return key, digest

        with DigestClaimStore(config.claim_db_path) as store:
            gate = _Gate(store, prove, log, store.complete)
            return dispatch(request, config, public_key=public_key, now=now, store=gate, runner=runner)
    except (Refused, ValueError) as exc:
        return (1, {"error": str(exc), "exit_code": 1})
    except (sqlite3.Error, OSError):
        return (1, {"error": "claim store is unavailable; nothing was executed", "exit_code": 1})

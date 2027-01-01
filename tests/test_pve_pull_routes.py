"""The routes with which a PVE executor finds approved work and claims it once."""

from __future__ import annotations

import html
import json
import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from test_operator_ui import ORIGIN, _sign_in, _Verifier
from test_pve_refusals import _passkey
from test_pve_result import NOW, clock  # noqa: F401
from test_unifi import proposal as unifi_proposal

from privilege_broker.core.audit import event_totals, list_events
from privilege_broker.core.canonical import canonical_json, sha256
from privilege_broker.core.identity import TrustedProxyMtlsExtractor
from privilege_broker.pve import pull
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import TYPED_ACTIONS, VM_MUTATION_ACTIONS, Policy
from privilege_broker.pve.grant import PveGrant, verify_grant
from privilege_broker.pve.service import BrokerStore, create_broker_app, read_settings
from privilege_broker.unifi import UniFiPolicy

WORK = "/v1/pve/work"
END = NOW + 60
TOKEN = "synthetic-monitoring-token-000000"
KEY = LeaseSigner.generate()
CT = frozenset({7001})
POLICY = Policy({"ct.reboot": CT, "ct.snapshot": CT}, 7, version=3, vm_grants={"vm.start": frozenset({8001})})


def _caller(identity: str, address: str) -> dict[str, str]:
    return {"x-pve-broker-mtls-identity": identity, "x-pve-broker-mtls-source-ip": address}


NODE_A, NODE_B = _caller("pve-node-a", "192.0.2.21"), _caller("pve-node-b", "192.0.2.22")
AGENT = _caller("agent-demo", "192.0.2.10")


def _client(store, policy: Policy = POLICY, **options) -> TestClient:
    known = {"pve-node-a": "192.0.2.21", "pve-node-b": "192.0.2.22"}
    options = {"executor_extractor": TrustedProxyMtlsExtractor(known), "monitoring_token": TOKEN} | options
    app = create_broker_app(
        store, KEY, TrustedProxyMtlsExtractor({"agent-demo": "192.0.2.10"}), origin=ORIGIN, verifier=_Verifier(),
        policy=policy, **options,
    )
    return TestClient(app, base_url=ORIGIN, headers={"origin": ORIGIN}, client=("127.0.0.1", 40000),
                      raise_server_exceptions=False)


@pytest.fixture
def broker(tmp_path, clock):  # noqa: F811
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as store:
        yield store, _client(store)


def _add(store, action: str = "ct.reboot", target: int = 7001, **changes) -> str:
    """Store an approved pull request, because no route creates one yet. Return its ID."""
    operation = {"action": action, "target_kind": action[:2], "target_id": target}
    proposal = canonical_json({"schema": "pve-proposal-v1", **operation, "params": {}})
    empty = dict.fromkeys(("self_reported_hostname", "ssh_public_key", "ssh_fingerprint", "request_nonce"), "")
    args_digest = changes.get("arguments_digest", sha256(proposal.encode()))
    canonical_str = canonical_json({"execution_mode": "pull", "arguments_digest": args_digest})
    row = empty | operation | {
        "request_id": str(uuid4()), "ct_id": target, "reason": "private reason", "requester": "demo",
        "mtls_identity": "agent-demo", "observed_source_ip": "192.0.2.10",
        "canonical": canonical_str, "digest": sha256(canonical_str.encode("ascii")),
        "status": "approved", "created_at": NOW, "expires_at": END, "pickup_deadline": END,
        "execution_mode": "pull", "proposal_json": proposal, "arguments_digest": args_digest,
    } | changes
    names, marks = ", ".join(row), ", ".join("?" * len(row))
    store.connection.execute(f"INSERT INTO broker_requests ({names}) VALUES ({marks})", tuple(row.values()))
    return row["request_id"]


def _capable(tokens: str) -> dict[str, str]:
    return NODE_A | {pull.CAPABILITIES_HEADER: tokens}


def _claim(client, request_id: str, caller=NODE_A):
    return client.post(f"/v1/pve/requests/{request_id}/claim", headers=caller)


def _work(client, caller=NODE_A) -> dict:
    return client.get(WORK, headers=caller).json()


def _ids(client, caller=NODE_A) -> list[str]:
    return [candidate["request_id"] for candidate in _work(client, caller)["candidates"]]


def _row(store, request_id: str) -> dict:
    query = "SELECT * FROM broker_requests WHERE request_id = ?"
    return dict(store.connection.execute(query, (request_id,)).fetchone())


def _metrics(client) -> str:
    return client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"}).text


def _outcomes(client) -> dict[str, int]:
    found = re.findall(r'^privilege_broker_pve_claims_total\{outcome="(\w+)"\} (\d+)$', _metrics(client), re.M)
    return {outcome: int(total) for outcome, total in found}


def test_a_claim_gives_one_grant_for_this_executor(broker, clock) -> None:  # noqa: F811
    store, client = broker
    request_id = _add(store)
    clock[0] = END - 1
    reply = _claim(client, request_id)
    assert reply.status_code == 200 and set(reply.json()) == {"grant", "signature", "proposal"}
    grant, signature, proposal = (reply.json()[name] for name in ("grant", "signature", "proposal"))
    row = _row(store, request_id)
    assert proposal == json.loads(row["proposal_json"])
    assert verify_grant(
        PveGrant.from_claims(grant, signature), KEY.private_key.public_key(), expected_executor="pve-node-a",
        expected_policy_version=3, now=END - 1, expected_request_id=request_id,
        expected_arguments_digest=sha256(canonical_json(proposal).encode()),
    ) == {
        "schema": "pve-grant-v1", "request_id": request_id, "approval_id": request_id, "request_digest": row["digest"],
        "arguments_digest": row["arguments_digest"], "executor": "pve-node-a", "policy_version": 3,
        "policy_revision": None, "issued_at": END - 1, "expires_at": END + 89,
    }
    assert (row["claimed_by"], row["claimed_at"]) == ("pve-node-a", END - 1)
    assert row["grant_expires_at"] == row["expires_at"] == END + 89
    summary = f"executor pve-node-a, arguments digest {row['arguments_digest']}"
    event = {"created_at": END - 1, "event": "pve_execution_claimed", "summary": summary}
    assert list_events(store, request_id) == [event]
    for caller in (NODE_A, NODE_B):
        again = _claim(client, request_id, caller)
        assert (again.status_code, again.json()["code"]) == (409, "request_state_conflict")
    assert _row(store, request_id) == row and list_events(store, request_id) == [event]
    assert _outcomes(client) == {"claimed": 1, "conflict": 2, "expired": 0, "refused": 0}
    # The claim is found again only when its grant ended, and only by its executor.
    assert _work(client) == {"candidates": [], "recover_ids": []}
    clock[0] = END + 89
    assert _work(client)["recover_ids"] == [request_id]
    assert _work(client, NODE_B)["recover_ids"] == []


def test_two_concurrent_claims_give_one_grant(broker, tmp_path) -> None:
    store, client = broker
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as other, ThreadPoolExecutor(2) as threads:
        calls = [(client, NODE_A), (_client(other), NODE_B)]
        for _ in range(10):
            request_id, start = _add(store), Barrier(2)

            def claim(call, request_id=request_id, start=start):
                start.wait(10)
                return _claim(call[0], request_id, call[1])

            replies = sorted(threads.map(claim, calls), key=lambda reply: reply.status_code)
            assert [reply.status_code for reply in replies] == [200, 409]
            assert replies[1].json()["code"] == "request_state_conflict"
            assert replies[0].json()["grant"]["executor"] == _row(store, request_id)["claimed_by"]
            assert [event["event"] for event in list_events(store, request_id)] == ["pve_execution_claimed"]


def test_other_callers_get_the_same_refusal_for_each_request(broker) -> None:
    store, client = broker
    request_id = _add(store)
    before = _row(store, request_id)
    for caller in (AGENT, _caller("unknown", "192.0.2.21"), _caller("pve-node-a", "192.0.2.22"), {}):
        replies = [client.get(WORK, headers=caller)]
        replies += [_claim(client, name, caller) for name in (request_id, str(uuid4()), "not-an-id")]
        assert {reply.status_code for reply in replies} == {403}
        assert {reply.text for reply in replies} == {
            '{"detail":"PVE executor is not authorized","code":"access_denied"}'
        }
    assert _row(store, request_id) == before
    # An executor is neither a requester nor an operator.
    for path in ("", "/approval"):
        assert client.get(f"/v1/broker/requests/{request_id}{path}", headers=NODE_A).status_code == 403


@pytest.mark.parametrize(
    ("changes", "code", "outcome"),
    [
        ({"expires_at": NOW}, "request_expired", "expired"),
        ({"certificate_fetched": 1}, "request_state_conflict", "conflict"),
        ({"status": "pending"}, "request_state_conflict", "conflict"),
        ({"status": "denied"}, "request_state_conflict", "conflict"),
        ({"execution_mode": "ssh"}, "execution_mode_mismatch", "refused"),
        ({"execution_mode": None}, "execution_mode_mismatch", "refused"),
        ({"target_id": 7002}, "policy_refused", "refused"),
        ({"action": "vm.start", "target_kind": "vm", "target_id": 8001}, "capability_missing", "refused"),
        ({"proposal_json": '{"schema":"pve-proposal-v1"}'}, "digest_mismatch", "refused"),
        ({"proposal_json": None}, "digest_mismatch", "refused"),
        ({"arguments_digest": None}, "digest_mismatch", "refused"),
        # The digest is correct, but the policy check used another target.
        ({"proposal_json": "{}", "arguments_digest": sha256(b"{}")}, "digest_mismatch", "refused"),
    ],
)
def test_a_refused_claim_stores_no_claim(broker, changes, code, outcome) -> None:
    store, client = broker
    request_id = _add(store, **changes)
    before = _row(store, request_id)
    # The list and the claim agree, except for a damaged proposal, which only the claim reads.
    listed = code == "digest_mismatch" and "arguments_digest" not in changes or changes.get("proposal_json") == "{}"
    assert _ids(client) == ([request_id] if listed else [])
    reply = _claim(client, request_id)
    assert (reply.status_code, reply.json()["code"]) == (409, code)
    expired = outcome == "expired"
    assert _row(store, request_id) == before | ({"status": "expired"} if expired else {})
    assert [event["event"] for event in list_events(store, request_id)] == ["approval_not_picked_up"] * expired
    assert _outcomes(client) == {"claimed": 0, "conflict": 0, "expired": 0, "refused": 0, outcome: 1}


def test_the_present_policy_decides(broker) -> None:
    store, unchanged = broker
    assert _claim(unchanged, str(uuid4())).json()["code"] == "request_not_found"
    request_id = _add(store)
    client = _client(store, Policy({"ct.reboot": CT}, 7, version=3, denied_ct=CT))
    assert _ids(client) == []
    assert _claim(client, request_id).json()["code"] == "policy_refused"
    assert _claim(unchanged, request_id).status_code == 200


def test_a_failed_signature_leaves_the_request_unclaimed(broker, monkeypatch) -> None:
    store, client = broker
    request_id = _add(store)
    before = _row(store, request_id)

    def fail(*_) -> bytes:
        assert _row(store, request_id)["claimed_by"] == "pve-node-a"
        raise RuntimeError("synthetic")

    with monkeypatch.context() as patch:
        patch.setattr(LeaseSigner, "sign", fail)
        assert _claim(client, request_id).status_code == 500
    assert _row(store, request_id) == before
    assert list_events(store, request_id) == [] and event_totals(store) == {}
    assert _claim(client, request_id).status_code == 200


@pytest.mark.parametrize("value", ['"\\ud800"', "NaN", "[" * 400 + "]" * 400])
def test_a_claim_is_stored_only_with_a_reply_that_has_the_signed_proposal(broker, value) -> None:
    store, client = broker
    request_id = _add(store)
    text = _row(store, request_id)["proposal_json"].replace('"params":{}', f'"params":{{"n":{value}}}')
    args_digest = sha256(text.encode())
    doc_text = canonical_json({"execution_mode": "pull", "arguments_digest": args_digest})
    changes = (text, args_digest, doc_text, sha256(doc_text.encode("ascii")), request_id)
    store.connection.execute(
        "UPDATE broker_requests SET proposal_json = ?, arguments_digest = ?, canonical = ?, digest = ? "
        "WHERE request_id = ?", changes,
    )
    before = _row(store, request_id)
    reply = _claim(client, request_id)
    if value.startswith("["):
        sent = reply.json()
        assert sha256(canonical_json(sent["proposal"]).encode()) == sent["grant"]["arguments_digest"]
        return
    # JSON cannot carry these values, so the only grant is not used up.
    assert (reply.status_code, reply.json()["code"]) == (409, "digest_mismatch")
    assert _row(store, request_id) == before and list_events(store, request_id) == []
    assert _outcomes(client) == {"claimed": 0, "conflict": 0, "expired": 0, "refused": 1}


def test_work_has_at_most_twenty_minimal_candidates_in_order(broker, clock) -> None:  # noqa: F811
    store, client = broker
    # The rows that the policy refuses come first and must not use up the list.
    for _ in range(21):
        _add(store, target=7002, expires_at=NOW + 1)
    late, same = _add(store, expires_at=END + 1), [_add(store) for _ in range(20)]
    for number in range(21):
        _add(store, claimed_by="pve-node-a", claimed_at=NOW - number, grant_expires_at=NOW)
    work = _work(client)
    assert [candidate["request_id"] for candidate in work["candidates"]] == sorted(same)
    assert work["candidates"][0] == {
        "request_id": min(same), "action": "ct.reboot", "target_kind": "ct", "target_id": 7001,
        "arguments_digest": _row(store, late)["arguments_digest"], "expires_at": END,
    }
    recover = [_row(store, request_id)["claimed_at"] for request_id in work["recover_ids"]]
    assert recover == list(range(NOW - 20, NOW))
    clock[0] = END
    assert _ids(client) == [late]


def test_the_capability_header_only_filters(broker) -> None:
    store, client = broker
    reboot, snapshot, start = _add(store), _add(store, "ct.snapshot"), _add(store, "vm.start", 8001)
    forbidden = _add(store, "vm.stop", 8001)
    assert _ids(client) == _ids(client, _capable("ct.lifecycle")) == [reboot]
    assert _ids(client, _capable("ct.snapshot")) == [snapshot]
    assert _ids(client, _capable("node.service")) == []
    every = _capable(", ".join(pull.CAPABILITY_ACTIONS))
    assert _ids(client, every) == sorted([reboot, snapshot, start])
    assert _claim(client, forbidden, every).json()["code"] == "policy_refused"
    assert _claim(client, start, _capable("vm.lifecycle")).status_code == 200
    assert frozenset().union(*pull.CAPABILITY_ACTIONS.values()) == TYPED_ACTIONS | VM_MUTATION_ACTIONS


@pytest.mark.parametrize("values", [[""], ["ct.unknown"], ["ct.lifecycle,"], ["CT.lifecycle"], ["ct.lifecycle"] * 2])
def test_a_malformed_capability_header_is_refused(broker, values) -> None:
    store, client = broker
    request_id = _add(store)
    headers = [*NODE_A.items(), *((pull.CAPABILITIES_HEADER, value) for value in values)]
    for method, path in (("GET", WORK), ("POST", f"/v1/pve/requests/{request_id}/claim")):
        reply = client.request(method, path, headers=headers)
        assert (reply.status_code, reply.json()["code"]) == (400, "invalid_request")
    assert _row(store, request_id)["claimed_at"] is None


def test_the_component_name_is_only_for_executors(broker) -> None:
    store, client = broker
    version = {"Component-Version": "pve-executor/1.2.3"}
    url = f"/v1/broker/requests/{_add(store)}"
    assert client.get(url, headers=AGENT | version).status_code == 200
    assert '{component="pve-executor"} 0\n' in _metrics(client)
    _work(client, NODE_A | version)
    assert f'{{component="pve-executor"}} {NOW}\n' in _metrics(client)


def test_without_executors_there_is_no_route_and_no_metric(broker) -> None:
    store, _ = broker
    client = _client(store, executor_extractor=None)
    for reply in (client.get(WORK, headers=NODE_A), _claim(client, _add(store))):
        assert (reply.status_code, reply.json()["code"]) == (404, "route_not_found")
    assert "pve_claims_total" not in _metrics(client) and "pve-executor" not in _metrics(client)


def test_the_pages_know_the_mode_of_a_request(broker) -> None:
    store, client = broker
    _passkey(store)
    _sign_in(client)
    modes = {_add(store): "pull", _add(store, execution_mode="ssh"): "ssh", _add(store, execution_mode=None): "ssh"}
    items = client.get("/v1/operator/requests", params={"provider": "pve"}).json()["items"]
    assert {item["request_id"]: item["execution_mode"] for item in items} == modes
    for request_id, mode in modes.items():
        page = html.unescape(client.get(f"/v1/broker/requests/{request_id}/approval").text)
        assert re.search(rf'"execution_mode": ?"{mode}"', page)
    # The mode, and not the provider, decides what the pages show.
    assert "'approved' && view.execution_mode === 'ssh') {\n    addKvRow(dl, 'Certificate'" in page
    assert "view.execution_mode === 'pull' ? 'Executor report' : 'Worker report'" in page
    assert "item.execution_mode === 'ssh' ? 'worker' : 'executor'" in client.get("/").text


@pytest.fixture
def settings(tmp_path, monkeypatch):
    """Set a complete configuration with both providers, which has no executor of PVE."""
    (tmp_path / "lease.pem").write_bytes(KEY.to_pem())
    policy = {"version": 2, "grants": {"ct.reboot": [7001]}, "snapshot_retention_days": 7}
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    unifi = UniFiPolicy(
        requesters={"unifi-agent": "192.0.2.10"}, executor="unifi-exec", executor_sources=["192.0.2.12"],
        targets=[unifi_proposal()["target"]],
    )
    (tmp_path / "unifi.json").write_text(unifi.model_dump_json())
    for name, value in {
        "PVE_BROKER_DATABASE": f"{tmp_path}/broker.sqlite3", "PVE_BROKER_LEASE_KEY_PATH": f"{tmp_path}/lease.pem",
        "PVE_BROKER_POLICY_FILE": f"{tmp_path}/policy.json", "UNIFI_BROKER_POLICY_FILE": f"{tmp_path}/unifi.json",
        "PVE_BROKER_RP_ID": "broker.example.test", "PVE_BROKER_ORIGIN": "https://broker.example.test",
        "PVE_BROKER_MTLS_CLIENTS_JSON": '{"agent-demo": "192.0.2.10"}',
        "UNIFI_BROKER_OPERATOR_PROXY_TOKEN": "synthetic-operator-token-00000000",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("PVE_BROKER_EXECUTORS_JSON", raising=False)
    assert read_settings()[1]["executor_extractor"] is None
    monkeypatch.setenv("PVE_BROKER_EXECUTORS_JSON", '{"pve-node-a": ["192.0.2.21", "192.0.2.22"]}')
    assert read_settings()[1]["executor_extractor"] is not None
    return lambda value: monkeypatch.setenv("PVE_BROKER_EXECUTORS_JSON", value)


@pytest.mark.parametrize("value", [
    *(f'{{"a": "192.0.2.21", "{other}": "192.0.2.99"}}' for other in ("agent-demo", "unifi-agent", "unifi-exec")),
    "synthetic", "{}", '{"a": []}', '{"a": "synthetic"}', '{"a": "192.0.2.1", "a": "192.0.2.2"}',
])
def test_an_executor_with_another_role_or_a_wrong_map_stops_the_start(settings, value) -> None:
    settings(value)
    with pytest.raises(RuntimeError, match="PVE_BROKER_EXECUTORS_JSON") as error:
        read_settings()
    assert ("must not be a PVE requester or a UniFi identity" in str(error.value)) == ("192.0.2.99" in value)

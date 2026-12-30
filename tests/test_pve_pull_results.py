"""The routes with which a PVE executor recovers its claim and reports the verified result."""

from __future__ import annotations

import json
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from test_operator_ui import _sign_in
from test_pve_pull_routes import (
    AGENT,
    CT,
    NODE_A,
    NODE_B,
    _add,
    _caller,
    _capable,
    _claim,
    _client,
    _metrics,
    _row,
    _work,
    broker,  # noqa: F401
)
from test_pve_refusals import _passkey
from test_pve_result import DONE, FAILED, NOW, _shown, clock  # noqa: F401
from test_unknown_outcomes import _check, _open

from privilege_broker.core.audit import list_events
from privilege_broker.core.canonical import canonical_json, sha256
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore, missing_result_job

ENDED = NOW + 90
UNCERTAIN = {"state": "uncertain", "code": "NO_UPID_AFTER_CLAIM"}
RESULT, CONFLICT = "pve_execution_result", "pve_execution_result_conflict"
OPENED, CHECKED = "pve_execution_uncertain", "pve_outcome_checked"
DIFFERS = "the report differs from an earlier report"


def _claimed(store, client, **options) -> str:
    request_id = _add(store, **options)
    assert _claim(client, request_id).status_code == 200
    return request_id


def _recover(client, request_id: str, caller=NODE_A):
    return client.get(f"/v1/pve/requests/{request_id}/recovery", headers=caller)


def _send(client, request_id: str, body: dict = DONE, caller=NODE_A):
    return client.post(f"/v1/pve/requests/{request_id}/result", headers=caller, json=body)


def _refused(reply, code: str, status: int = 409) -> None:
    assert (reply.status_code, reply.json()["code"]) == (status, code)


def _events(store, request_id: str) -> list[tuple[str, str]]:
    """Return the events after the claim."""
    events = [(event["event"], event["summary"]) for event in list_events(store, request_id)]
    return [event for event in events if event[0] != "pve_execution_claimed"]


def _names(store, request_id: str) -> list[str]:
    return [name for name, _ in _events(store, request_id)]


def _status(client, request_id: str) -> tuple:
    view = client.get(f"/v1/broker/requests/{request_id}", headers=AGENT).json()
    return view["execution_state"], view["execution_report"], view["poll_after_seconds"]


def _verified(code: str, at: int = NOW) -> dict:
    return {"code": code, "reported_at": at, "verified": True, "execution_source": "executor"}


def _totals(client) -> dict[str, int]:
    found = re.findall(r'^privilege_broker_pve_results_total\{state="(\w+)"\} (\d+)$', _metrics(client), re.M)
    return {state: int(total) for state, total in found}


# -- Recovery --------------------------------------------------------------------


def test_recovery_gives_the_proposal_only_from_the_end_of_the_grant(broker, clock) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    before = _row(store, request_id)
    clock[0] = ENDED - 1
    _refused(_recover(client, request_id), "request_state_conflict")
    for clock[0] in (ENDED, ENDED + 30 * 86400):
        reply = _recover(client, request_id)
        # No grant and no signature.
        assert reply.status_code == 200 and reply.json() == {
            "proposal": {
                "schema": "pve-proposal-v1", "action": "ct.reboot", "target_kind": "ct", "target_id": 7001,
                "params": {},
            },
            "read_back_permitted": True,
        }
    assert _row(store, request_id) == before and _events(store, request_id) == []
    # The recovery gives no second grant.
    _refused(_claim(client, request_id), "request_state_conflict")
    assert _send(client, request_id).status_code == 200
    _refused(_recover(client, request_id), "request_state_conflict")


@pytest.mark.parametrize(
    ("policy", "caller"),
    [
        (Policy({}, 7, version=3), NODE_A),
        (Policy({"ct.reboot": CT}, 7, version=3, denied_ct=CT), NODE_A),
        (None, _capable("vm.lifecycle")),
    ],
    ids=["not-granted", "denied", "no-capability"],
)
def test_a_changed_policy_or_capability_hides_no_unknown_outcome(broker, clock, policy, caller) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    clock[0] = ENDED
    changed = _client(store, policy) if policy else client
    assert _work(changed, caller)["recover_ids"] == [request_id]
    reply = _recover(changed, request_id, caller)
    assert reply.status_code == 200 and reply.json()["proposal"]["target_id"] == 7001
    assert reply.json()["read_back_permitted"] is False
    assert _send(changed, request_id, UNCERTAIN, caller).status_code == 200


@pytest.mark.parametrize("value", [float("inf"), float("nan"), "\ud800"], ids=["infinity", "nan", "surrogate"])
def test_a_proposal_that_json_cannot_carry_stops_only_the_recovery(broker, clock, value) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    proposal = json.loads(_row(store, request_id)["proposal_json"]) | {"params": {"x": value}}
    text = canonical_json(proposal)
    store.connection.execute(
        "UPDATE broker_requests SET proposal_json = ?, arguments_digest = ?", (text, sha256(text.encode("ascii")))
    )
    clock[0] = ENDED
    _refused(_recover(client, request_id), "digest_mismatch")
    assert _send(client, request_id, UNCERTAIN).status_code == 200


def test_a_damaged_proposal_stops_the_recovery_and_not_the_result(broker, clock) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    clock[0] = ENDED
    for text, digest in (("{}", None), ("{}", sha256(b"{}")), (None, None)):
        store.connection.execute(
            "UPDATE broker_requests SET proposal_json = ?, arguments_digest = COALESCE(?, arguments_digest)",
            (text, digest),
        )
        _refused(_recover(client, request_id), "digest_mismatch")
    _refused(_recover(client, request_id, _capable("ct.unknown")), "invalid_request", 400)
    assert _send(client, request_id, UNCERTAIN).status_code == 200


# -- Callers -----------------------------------------------------------------------


def test_only_the_executor_of_the_claim_gets_an_answer(broker, clock) -> None:  # noqa: F811
    store, client = broker
    claimed, waiting, ssh = _claimed(store, client), _add(store), _add(store, execution_mode="ssh")
    for clock[0] in (NOW, ENDED):
        before = [_row(store, name) for name in (claimed, waiting, ssh)]
        for caller in (AGENT, _caller("unknown", "192.0.2.21"), _caller("pve-node-a", "192.0.2.22"), {}):
            for name in (claimed, waiting, str(uuid4()), "not-an-id"):
                for reply in (_recover(client, name, caller), _send(client, name, {}, caller)):
                    assert (reply.status_code, reply.text) == (
                        403, '{"detail":"PVE executor is not authorized","code":"access_denied"}'
                    )
            client.app.state.limiter.reset()
        # A foreign claim looks like no claim.
        recovery = {_recover(client, *call).text for call in ((claimed, NODE_B), (waiting, NODE_A), (waiting, NODE_B))}
        result = {
            _send(client, *call).text
            for call in ((claimed, DONE, NODE_B), (waiting, DONE, NODE_A), (waiting, DONE, NODE_B))
        }
        assert recovery == {'{"detail":"recovery is unavailable","code":"request_state_conflict"}'}
        assert result == {'{"detail":"this executor has no claim for the result","code":"result_conflict"}'}
        for call in (_recover, _send):
            _refused(call(client, ssh), "execution_mode_mismatch")
            _refused(call(client, str(uuid4())), "request_not_found", 404)
        assert [_row(store, name) for name in (claimed, waiting, ssh)] == before
    assert _names(store, claimed) == []
    assert set(_totals(client).values()) == {0}


@pytest.mark.parametrize(("body", "status", "code"), [
    (b"{", 422, "invalid_request"), (b" " * 300_000, 413, "body_too_large"),
], ids=["not-json", "too-large"])
def test_the_check_of_the_body_shows_no_request(broker, body, status, code) -> None:  # noqa: F811
    store, client = broker
    replies = set()
    for name in (_claimed(store, client), str(uuid4())):
        for caller in (AGENT, {}, NODE_A):
            headers = caller | {"content-type": "application/json"}
            reply = client.post(f"/v1/pve/requests/{name}/result", headers=headers, content=body)
            _refused(reply, code, status)
            replies.add(reply.text)
    assert len(replies) == 1


def test_the_result_route_ignores_the_capabilities(broker) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    assert _send(client, request_id, caller=_capable("ct.unknown")).status_code == 200


def test_without_executors_the_routes_do_not_exist(broker) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    without = _client(store, executor_extractor=None)
    for reply in (_recover(without, request_id), _send(without, request_id)):
        _refused(reply, "route_not_found", 404)
    assert "pve_results_total" not in _metrics(without)


def test_each_route_has_one_limit_for_all_requests_of_an_identity(broker) -> None:  # noqa: F811
    _, client = broker
    for call in (_recover, _send):
        client.app.state.limiter.reset()
        assert [call(client, str(uuid4())).status_code for _ in range(121)] == [404] * 120 + [429]
        assert call(client, str(uuid4()), caller=NODE_B).status_code == 404


# -- Results -----------------------------------------------------------------------


@pytest.mark.parametrize("state", ["succeeded", "failed", "refused", "uncertain"])
def test_a_result_is_verified_and_stored_once(broker, clock, state) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    before, body = _row(store, request_id), {"state": state, "code": "DEMO_CODE"}
    assert _status(client, request_id) == ("claimed", None, 15)
    first = _send(client, request_id, body)
    assert first.status_code == 200
    assert first.json() == body | {"request_id": request_id, "reported_at": NOW}
    stored = {"result_state": state, "result_code": "DEMO_CODE", "reported_at": NOW, "result_verified": 1}
    case = state == "uncertain"
    after = before | stored | ({"outcome_unknown_at": NOW} if case else {})
    events = [(RESULT, f"{state}: DEMO_CODE")]
    events += [(OPENED, "the stored result is uncertain: DEMO_CODE")] if case else []
    clock[0] += 1
    again = _send(client, request_id, body)
    assert (again.status_code, again.json()) == (200, first.json())
    assert _row(store, request_id) == after and _events(store, request_id) == events
    assert _status(client, request_id) == (state, _verified("DEMO_CODE"), None)
    states = ("succeeded", "failed", "refused", "uncertain", "conflict")
    assert _totals(client) == dict.fromkeys(states, 0) | {state: 2}
    clock[0] = ENDED
    missing_result_job(store)(ENDED)
    assert _events(store, request_id) == events and _work(client)["recover_ids"] == []


@pytest.mark.parametrize("other", [FAILED, DONE | {"code": "OTHER_CODE"}, DONE | {"state": "failed"}])
def test_a_different_result_makes_the_outcome_uncertain_for_good(broker, clock, other) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    assert _send(client, request_id).status_code == 200
    clock[0] += 1
    for body in (other, DONE, other):
        reply = _send(client, request_id, body)
        assert (reply.status_code, reply.json()) == (409, {"detail": DIFFERS, "code": "result_conflict"})
        clock[0] += 1
    assert _status(client, request_id) == ("uncertain", _verified("CONFLICTING_REPORTS", NOW + 1), None)
    assert _events(store, request_id) == [
        (RESULT, "succeeded: OPERATION_SUCCEEDED"),
        (CONFLICT, f"succeeded: OPERATION_SUCCEEDED, then {other['state']}: {other['code']}"),
        (OPENED, "the stored result is uncertain: CONFLICTING_REPORTS"),
    ]
    assert _totals(client)["succeeded"] == 1 and _totals(client)["conflict"] == 3


def test_two_processes_with_different_results_store_one_conflict(broker, tmp_path) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as second, ThreadPoolExecutor(2) as pool:
        calls = [(client, DONE), (_client(second), FAILED)]
        replies = [*pool.map(lambda call: _send(call[0], request_id, call[1]), calls)]
    assert sorted(reply.status_code for reply in replies) == [200, 409]
    assert _names(store, request_id) == [RESULT, CONFLICT, OPENED]


@pytest.mark.parametrize("body", [
    {}, {"state": "succeeded"}, DONE | {"state": "claimed"}, DONE | {"code": "text with spaces"},
    DONE | {"code": "A" * 65}, DONE | {"output": "text"}, {"state": "uncertain", "code": "CONFLICTING_REPORTS"},
])
def test_a_result_has_only_a_known_state_and_a_short_code(broker, body) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    before = _row(store, request_id)
    _refused(_send(client, request_id, body), "invalid_request", 422)
    assert _row(store, request_id) == before and _names(store, request_id) == []


@pytest.mark.parametrize(
    ("first", "body", "event"),
    [(None, DONE, RESULT), (None, UNCERTAIN, OPENED), (DONE, FAILED, CONFLICT), (DONE, FAILED, OPENED)],
)
def test_a_result_and_its_events_are_one_transaction(broker, first, body, event) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    if first:
        _send(client, request_id, first)
    before, names = _row(store, request_id), _names(store, request_id)
    store.connection.execute(
        f"CREATE TRIGGER refuse BEFORE INSERT ON broker_audit_events WHEN NEW.event = '{event}' "
        "BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    with pytest.raises(sqlite3.IntegrityError):
        _send(TestClient(client.app, client=("127.0.0.1", 40000)), request_id, body)
    assert _row(store, request_id) == before and _names(store, request_id) == names


@pytest.mark.parametrize("bodies", [(DONE,), (UNCERTAIN,), (DONE, FAILED)], ids=["clear", "uncertain", "different"])
@pytest.mark.parametrize("checked", [False, True], ids=["open", "checked"])
def test_a_late_result_is_stored_and_changes_no_case(broker, clock, bodies, checked) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    clock[0] = ENDED
    missing_result_job(store)(ENDED)
    _passkey(store)
    _sign_in(client)
    if checked:
        assert _check(client, request_id).status_code == 200
    case = [OPENED, CHECKED] if checked else [OPENED]
    assert _names(store, request_id) == case
    clock[0] = ENDED + 60
    assert [_send(client, request_id, body).status_code for body in bodies] == [200, 409][:len(bodies)]
    missing_result_job(store)(clock[0])
    assert _row(store, request_id)["result_state"] == ("uncertain" if len(bodies) > 1 else bodies[0]["state"])
    assert _open(client) == ([] if checked else [request_id])
    assert _names(store, request_id) == case + [RESULT, CONFLICT][:len(bodies)]


def test_a_deleted_request_takes_no_result(broker) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    store.connection.execute("DELETE FROM broker_requests")
    _refused(_send(client, request_id), "request_not_found", 404)
    assert _names(store, request_id) == []


def test_the_operator_pages_show_the_result_of_the_executor(broker) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    _passkey(store)
    _sign_in(client)
    url = f"/v1/broker/requests/{request_id}"
    assert _shown(client, url) == [None, None]
    assert _send(client, request_id).status_code == 200
    note = {"reported_at": NOW, "note": "reported by the executor"}
    assert _shown(client, url) == [DONE | note | {"level": "neutral"}] * 2
    assert _send(client, request_id, FAILED).status_code == 409
    conflict = {"state": "uncertain", "code": "CONFLICTING_REPORTS", "level": "danger"}
    assert _shown(client, url) == [conflict | note] * 2
    assert _open(client) == [request_id]


def test_a_call_with_a_version_is_noted(broker) -> None:  # noqa: F811
    store, client = broker
    request_id = _claimed(store, client)
    assert _send(client, request_id, caller=NODE_A | {"Component-Version": "pve-executor/1.2.3"}).status_code == 200
    assert f'{{component="pve-executor"}} {NOW}\n' in _metrics(client)

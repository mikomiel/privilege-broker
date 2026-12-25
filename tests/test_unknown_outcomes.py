"""An unknown outcome of a UniFi operation is stored once, and only a signed-in operator closes it."""

from __future__ import annotations

import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from test_operator_ui import ORIGIN, _create_unifi_create, _make_app, _sign_in

from privilege_broker import unifi
from privilege_broker.core.audit import event_totals, list_events
from privilege_broker.pve.service import BrokerStore
from privilege_broker.unifi import API_PREFIX, unknown_outcome_job

WORKER = {"x-pve-broker-mtls-identity": "unifi-exec", "x-pve-broker-mtls-source-ip": "192.0.2.11"}
OPENED, CHECKED = "unifi_execution_uncertain", "unifi_outcome_checked"
UNKNOWN_ID = "a0000000-0000-4000-8000-0000000000ff"
UNCERTAIN = '{"code":"TIMEOUT","observed_policy_id":null,"state":"uncertain"}'
SUCCEEDED = '{"code":"UNIFI_VERIFIED","observed_policy_id":null,"state":"succeeded"}'
MONTH = 31 * 86400
WAIT = 10.0


@pytest.fixture()
def broker(tmp_path):
    store, client = _make_app(tmp_path)
    client.headers["origin"] = ORIGIN
    with closing(store):
        yield store, client


@pytest.fixture()
def other(broker, tmp_path):
    """The same database in a second process."""
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as second:
        yield second


def _claimed(client, store, *, grant_ended: int = 10, result: str | None = None) -> str:
    """Return a claimed request whose grant ended this number of seconds ago."""
    request_id = _create_unifi_create(client)
    ended = int(time.time()) - grant_ended
    store.connection.execute(
        "UPDATE unifi_broker_requests SET status = 'approved', claimed_by = 'unifi-exec', claimed_at = ?, "
        "expires_at = ?, result = ? WHERE request_id = ?",
        (ended - 90, ended, result, request_id),
    )
    return request_id


def _run(store) -> bool:
    return unknown_outcome_job(store)(int(time.time()))


def _row(store, request_id: str) -> sqlite3.Row:
    return store.connection.execute(
        "SELECT * FROM unifi_broker_requests WHERE request_id = ?", (request_id,)
    ).fetchone()


def _events(store, request_id: str) -> list[str]:
    return [event["event"] for event in list_events(store, request_id) if event["event"] in (OPENED, CHECKED)]


def _open(client) -> list[str]:
    return [item["request_id"] for item in client.get("/v1/operator/requests").json()["unknown_outcomes"]]


def _check(client, request_id: str, **headers):
    return client.post(f"/v1/operator/requests/{request_id}/checked", headers=headers)


def _report(client, request_id: str, state: str):
    return client.post(f"{API_PREFIX}/{request_id}/result", json={"state": state, "code": "DONE"}, headers=WORKER)


def test_claim_without_a_result_opens_one_case_when_its_grant_ends(broker) -> None:
    store, client = broker
    request_id = _claimed(client, store)
    ended = _row(store, request_id)["expires_at"]
    job = unknown_outcome_job(store)
    assert job(ended - 1) is False
    assert _events(store, request_id) == []
    for now in (ended, ended + 60):
        job(now)
        assert _events(store, request_id) == [OPENED]
        assert _row(store, request_id)["outcome_unknown_at"] == ended


def test_grant_of_an_earlier_release_ends_before_the_stored_deadline(broker) -> None:
    store, client = broker
    request_id = _claimed(client, store)
    store.connection.execute("UPDATE unifi_broker_requests SET expires_at = expires_at + 300")
    _run(store)
    assert _events(store, request_id) == [OPENED]


@pytest.mark.parametrize(
    "columns",
    [
        f"result = '{SUCCEEDED}'",
        f"result = '{SUCCEEDED.replace('succeeded', 'refused')}'",
        "claimed_at = NULL",
    ],
    ids=["succeeded", "refused", "not-claimed"],
)
def test_other_requests_are_no_case(broker, columns) -> None:
    store, client = broker
    request_id = _claimed(client, store)
    store.connection.execute(f"UPDATE unifi_broker_requests SET {columns}")
    _run(store)
    assert _events(store, request_id) == []


def test_reported_uncertain_opens_the_case_at_once_and_only_once(broker) -> None:
    store, client = broker
    request_id = _claimed(client, store, grant_ended=-60)
    for _ in range(2):
        assert _report(client, request_id, "uncertain").status_code == 200
        assert _events(store, request_id) == [OPENED]
    _run(store)
    assert _events(store, request_id) == [OPENED]


@pytest.mark.parametrize("state", ["succeeded", "uncertain"])
@pytest.mark.parametrize("checked", [False, True], ids=["open", "checked"])
def test_late_result_is_stored_and_changes_no_case(broker, state, checked) -> None:
    store, client = broker
    request_id = _claimed(client, store)
    _run(store)
    _sign_in(client)
    if checked:
        assert _check(client, request_id).status_code == 200
    assert _report(client, request_id, state).json()["execution_state"] == state
    _run(store)
    assert _open(client) == ([] if checked else [request_id])
    assert _events(store, request_id) == ([OPENED, CHECKED] if checked else [OPENED])


def test_checked_case_stores_who_and_when_and_changes_nothing_else(broker) -> None:
    store, client = broker
    request_id = _claimed(client, store)
    _report(client, request_id, "uncertain")
    before = dict(_row(store, request_id))
    _sign_in(client)
    assert _open(client) == [request_id]
    reply = _check(client, request_id)
    assert reply.status_code == 200
    admin = store.connection.execute("SELECT admin_id FROM broker_admins").fetchone()[0]
    new = {"outcome_checked_at": reply.json()["outcome_checked_at"], "outcome_checked_by": admin}
    assert dict(_row(store, request_id)) == before | new
    assert abs(new["outcome_checked_at"] - time.time()) < WAIT
    assert list_events(store, request_id)[-1]["summary"] == "operator operator-alice checked the target"
    assert _open(client) == []
    # The request cannot run again.
    assert client.post(f"{API_PREFIX}/{request_id}/claim", headers=WORKER).status_code == 409


def test_checked_needs_a_session_and_the_origin(broker) -> None:
    store, client = broker
    request_id = _claimed(client, store)
    _run(store)
    missing = _check(client, request_id)
    assert (missing.status_code, missing.json()["code"]) == (401, "authentication_required")
    # The identity of an agent is no session.
    assert _check(client, request_id, **WORKER).status_code == 401
    _sign_in(client)
    wrong = _check(client, request_id, origin="https://other.example.test")
    assert (wrong.status_code, wrong.json()["code"]) == (403, "access_denied")
    del client.headers["origin"]
    assert _check(client, request_id).status_code == 403
    assert _open(client) == [request_id]
    assert _events(store, request_id) == [OPENED]


def test_checked_refuses_a_request_that_has_no_open_case(broker) -> None:
    store, client = broker
    active, case = _claimed(client, store, grant_ended=-60), _claimed(client, store)
    _run(store)
    _sign_in(client)
    unknown = _check(client, UNKNOWN_ID)
    assert (unknown.status_code, unknown.json()["code"]) == (404, "request_not_found")
    assert _check(client, "no-id").status_code == 422
    assert _check(client, case).status_code == 200
    stored = dict(_row(store, case))
    for request_id in (active, case):
        refused = _check(client, request_id)
        assert (refused.status_code, refused.json()["code"]) == (409, "request_state_conflict")
    assert dict(_row(store, case)) == stored
    assert (_events(store, active), _events(store, case)) == ([], [OPENED, CHECKED])


def test_two_processes_write_one_event(broker, other) -> None:
    store, client = broker
    request_id = _claimed(client, store)
    began = threading.Event()
    other.connection.set_trace_callback(lambda statement: began.set() if statement == "BEGIN IMMEDIATE" else None)
    second = []
    with ThreadPoolExecutor(1) as pool:

        def second_process_after_the_search(statement: str) -> None:
            if statement.startswith("UPDATE ") and not second:
                second.append(pool.submit(_run, other))
                assert began.wait(WAIT)

        store.connection.set_trace_callback(second_process_after_the_search)
        _run(store)
        store.connection.set_trace_callback(None)
        assert second[0].result(WAIT) is False
    assert _events(store, request_id) == [OPENED]


def test_case_and_its_event_are_one_transaction(broker) -> None:
    store, client = broker
    request_id = _claimed(client, store)
    store.connection.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON broker_audit_events BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    with pytest.raises(sqlite3.IntegrityError):
        _run(store)
    assert _row(store, request_id)["outcome_unknown_at"] is None


def test_each_step_opens_at_most_100_cases_and_reads_no_other_row(broker) -> None:
    store, _ = broker
    with store.transaction():
        store.connection.executemany(
            "INSERT INTO unifi_broker_requests (request_id, proposal, digest, requester, source, status, expires_at, "
            "claimed_at) VALUES (?, '{}', '', 'unifi-req', '192.0.2.10', 'approved', 1, 1)",
            [(f"demo-{number}",) for number in range(150)],
        )
    assert [(_run(store), event_totals(store)[OPENED]) for _ in range(2)] == [(True, 100), (False, 150)]
    plan = store.connection.execute(
        f"EXPLAIN QUERY PLAN {unifi._UNKNOWN_OUTCOME_SQL}", {"grant": 90, "now": 1, "batch": 100}
    ).fetchall()
    assert ["INDEX idx_unifi_outcome_due" in row["detail"] for row in plan] == [True]


@pytest.mark.parametrize("result", [None, UNCERTAIN, SUCCEEDED], ids=["no-result", "uncertain", "late-success"])
def test_retention_deletes_a_case_only_after_it_is_checked(broker, result) -> None:
    store, client = broker
    request_id = _claimed(client, store, grant_ended=MONTH)
    _run(store)
    store.connection.execute("UPDATE unifi_broker_requests SET result = ?", (result,))

    def prune(retention: int = 30 * 86400) -> int:
        with store.transaction():
            return unifi._prune_terminal_requests(store, int(time.time()), retention)

    assert prune() == 0
    _sign_in(client)
    assert _open(client) == [request_id]
    assert _check(client, request_id).status_code == 200
    assert prune(2 * MONTH) == 0
    assert prune() == 1
    assert _row(store, request_id) is None
    assert _events(store, request_id) == [OPENED, CHECKED]


@pytest.mark.parametrize("with_unifi", [True, False], ids=["with-unifi", "pve-only"])
def test_app_opens_the_case_before_the_retention_and_the_console_shows_it(tmp_path, with_unifi) -> None:
    """The result comes from release 0.7.0, which opens no case. Its row is older than the retention."""
    store, client = _make_app(tmp_path)
    request_id = _claimed(client, store, grant_ended=MONTH, result=UNCERTAIN)
    store.close()
    store, client = _make_app(tmp_path, with_unifi=with_unifi, with_passkey=False)
    client.headers["origin"] = ORIGIN
    with closing(store), client:
        began = time.monotonic()
        while not _events(store, request_id):
            assert time.monotonic() - began < WAIT
            time.sleep(0.01)
        _sign_in(client)
        assert _open(client) == [request_id]
        assert _check(client, request_id).status_code == 200

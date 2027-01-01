"""The state of a PVE request that an executor claims, next to that of a request with a certificate."""

from __future__ import annotations

import pytest
from test_operator_ui import PVE_REQ, _sign_in
from test_pve_refusals import _app, _create, _passkey, _request
from test_pve_request_retention import DAYS, ON, runs  # noqa: F401
from test_pve_result import DONE, NOW, _certificate, _report, broker, clock  # noqa: F401
from test_unknown_outcomes import _check, _open

from privilege_broker.core.audit import list_events
from privilege_broker.core.codes import Code
from privilege_broker.core.state_command import in_progress
from privilege_broker.pve import service

END = NOW + 90
PENDING = {"status": "pending", "expires_at": END}
APPROVED = {"status": "approved", "expires_at": END, "pickup_deadline": END}
FETCHED = APPROVED | {"certificate_fetched": 1}
PULL = {"execution_mode": "pull"}
CLAIMED = APPROVED | PULL | {"claimed_at": NOW, "claimed_by": "executor-example", "grant_expires_at": END}
RESULT = {"result_state": "succeeded", "result_code": "DEMO_CODE", "reported_at": NOW}
REPORT = {"code": "DEMO_CODE", "reported_at": NOW, "verified": False}
VERIFIED = REPORT | {"verified": True, "execution_source": "executor"}
UNUSED, UNDECIDED, OPENED = "approval_not_picked_up", "request_expired", "pve_execution_uncertain"

#: The columns, the time, and then: status, execution state, pickup state, advised interval, whether the request
#: is in progress, and the event of the maintenance.
STATES = {
    "ssh-pending": (PENDING, END, ("pending", "not_executed", None, 5, 1, None)),
    "ssh-undecided": (PENDING, END + 1, ("expired", "not_executed", None, None, 0, UNDECIDED)),
    "ssh-waiting": (APPROVED, END, ("approved", "not_executed", "waiting", 5, 1, None)),
    "ssh-unused": (APPROVED, END + 1, ("expired", "not_executed", "expired_unused", None, 0, UNUSED)),
    "ssh-fetched": (FETCHED, END + 1, ("approved", "awaiting_report", "picked_up", None, 0, None)),
    "ssh-report-expected": (
        FETCHED | {"report_expected": 1}, END + 1, ("approved", "awaiting_report", "picked_up", 15, 0, None)
    ),
    "ssh-reported": (FETCHED | RESULT, END + 1, ("approved", "succeeded", "picked_up", None, 0, None)),
    "pull-pending": (PENDING | PULL, END - 1, ("pending", "not_executed", None, 5, 1, None)),
    "pull-undecided": (PENDING | PULL, END, ("expired", "not_executed", None, None, 0, UNDECIDED)),
    "pull-waiting": (APPROVED | PULL, END - 1, ("approved", "not_executed", "waiting", 5, 1, None)),
    "pull-unused": (APPROVED | PULL, END, ("expired", "not_executed", "expired_unused", None, 0, UNUSED)),
    "pull-claimed": (CLAIMED, END - 1, ("approved", "claimed", "picked_up", 15, 1, None)),
    "pull-grant-ended": (CLAIMED, END, ("approved", "awaiting_report", "picked_up", None, 0, OPENED)),
    "pull-reported": (
        CLAIMED | RESULT | {"result_verified": 1}, END - 1, ("approved", "succeeded", "picked_up", None, 0, None)
    ),
}


def _store(store, url: str, columns: dict) -> str:
    """Write the state directly, because no route claims a request yet. Return the request ID."""
    request_id = url.rsplit("/", 1)[1]
    names = ", ".join(f"{name} = ?" for name in columns)
    store.connection.execute(
        f"UPDATE broker_requests SET {names} WHERE request_id = ?", (*columns.values(), request_id)
    )
    return request_id


def _history(client, **query) -> list[dict]:
    return client.get("/v1/operator/requests", params={"provider": "pve", **query}).json()["items"]


@pytest.mark.parametrize("name", STATES)
def test_each_reader_shows_the_state_after_the_maintenance(runs, broker, clock, tmp_path, name) -> None:  # noqa: F811
    store, client = broker
    columns, now, (status, execution, pickup, poll, active, event) = STATES[name]
    url = _request(store, client)
    request_id = _store(store, url, columns)
    _passkey(store)
    _sign_in(client)
    clock[0] = now
    pull = "execution_mode" in columns

    def readers() -> None:
        (item,) = _history(client)
        assert (item["status"], item["pickup_state"]) == (status, pickup)
        assert item["execution_state"] == (execution if pull else None)
        report = item["worker_report"]
        assert (report and report["state"]) == columns.get("result_state")
        if "result_state" in columns:
            assert report["note"] == ("reported by the executor" if pull else "reported by the worker, not verified")
        inbox = client.get("/v1/operator/requests").json()["pending"]
        assert [item["request_id"] for item in inbox] == ([request_id] if status == "pending" else [])
        assert [item["request_id"] for item in _history(client, status=status)] == [request_id]
        assert in_progress(tmp_path / "broker.sqlite3", now) == (active, 0)

    # The console and the command do not depend on the maintenance.
    readers()
    for _ in range(2):
        runs[-1].run()
        assert runs[-1].failures == 0
        events = [entry["event"] for entry in list_events(store, request_id)]
        assert [entry for entry in events if entry in (UNUSED, UNDECIDED, OPENED)] == ([event] if event else [])
    readers()
    # The approval page carries the pickup texts of its view.
    assert ("Waiting for the executor to claim" in client.get(f"{url}/approval").text) == pull
    assert _open(client) == ([request_id] if event == OPENED else [])

    view = client.get(url, headers=PVE_REQ).json()
    assert (view["status"], view["execution_state"], view["pickup_state"], view["poll_after_seconds"]) == (
        status, execution, pickup, poll
    )
    assert view["certificate_fetched"] == ("certificate_fetched" in columns)
    expected = VERIFIED if pull else REPORT
    assert view["execution_report"] == (expected if "result_state" in columns else None)
    page = client.get(f"{url}/status").json()
    assert (page["status"], page["pickup_state"], page["poll_after_seconds"]) == (status, pickup, poll)


@pytest.mark.parametrize(("mode", "last"), [({}, END), (PULL, END - 1)], ids=["ssh", "pull"])
def test_an_expired_request_does_not_fill_the_pending_limit(broker, clock, monkeypatch, mode, last) -> None:  # noqa: F811
    monkeypatch.setattr(service, "MAX_PENDING_REQUESTS_PER_IDENTITY", 1)
    store, client = broker
    _store(store, _request(store, client), PENDING | mode)
    clock[0] = last
    assert _create(client).status_code == 429
    clock[0] = last + 1
    assert _create(client).status_code == 201


@pytest.mark.parametrize("columns", [APPROVED | PULL, CLAIMED], ids=["waiting", "claimed"])
def test_worker_routes_refuse_a_pull_request_and_change_nothing(broker, columns) -> None:  # noqa: F811
    store, client = broker
    url = _request(store, client, approved=True)
    request_id = _store(store, url, columns)
    before = store.get_broker_request(request_id), list_events(store, request_id)
    replies = (client.get(f"{url}/lease", headers=PVE_REQ), _certificate(client, url), _report(client, url, DONE))
    for reply in replies:
        assert (reply.status_code, reply.json()["code"]) == (409, Code.EXECUTION_MODE_MISMATCH)
    assert (store.get_broker_request(request_id), list_events(store, request_id)) == before


def test_retention_keeps_a_claim_without_a_result_until_an_operator_checked_it(
    runs, broker, clock  # noqa: F811
) -> None:
    store, _ = broker
    client = _app(store, **ON)
    claimed, reported = (_store(store, _request(store, client), CLAIMED | extra) for extra in ({}, RESULT))
    clock[0] = END + DAYS

    def left() -> set[str]:
        return {row[0] for row in store.connection.execute("SELECT request_id FROM broker_requests")}

    # Also before its case is open.
    service.request_retention_job(store, DAYS)(clock[0])
    assert left() == {claimed} != {reported}
    _passkey(store)
    _sign_in(client)
    runs[-1].run()
    assert left() == {claimed}
    assert _check(client, claimed).status_code == 200
    runs[-1].run()
    assert left() == set()


def test_search_for_ended_grants_uses_its_index(broker) -> None:  # noqa: F811
    store, _ = broker
    plan = store.connection.execute(f"EXPLAIN QUERY PLAN {service._MISSING_RESULT_SQL}", {"now": 1, "batch": 1})
    (detail,) = [row["detail"] for row in plan]
    assert "INDEX idx_broker_requests_pull_outcome_due (grant_expires_at<?)" in detail

"""The retention of PVE requests is off without a setting, and deletes only what nothing needs."""

from __future__ import annotations

from contextlib import closing

import pytest
from test_core_migrations import _add_requests, _create
from test_operator_ui import PVE_REQ, _sign_in
from test_pve_idempotency import UUID
from test_pve_idempotency import _create as _create_with_key
from test_pve_refusals import _app, _request
from test_pve_result import DONE, FAILED, NOW, _certificate, _fetched, _report, broker, clock  # noqa: F401
from test_unknown_outcomes import _check, _open

from privilege_broker.core.audit import MINIMUM_RETENTION_SECONDS, event_totals, list_events
from privilege_broker.core.maintenance import Maintenance
from privilege_broker.core.migrations import migrate
from privilege_broker.pve import service
from privilege_broker.pve.service import MINIMUM_REQUEST_RETENTION_SECONDS, BrokerStore, request_retention_job

DAYS = MINIMUM_REQUEST_RETENTION_SECONDS
ON = {"pve_request_retention_seconds": DAYS}
FETCHED = {"status": "approved", "certificate_fetched": 1}
ANNOUNCED = FETCHED | {"report_expected": 1}
CASE = ANNOUNCED | {"outcome_unknown_at": 1}
#: The columns of a request, and whether the retention can delete it.
REQUESTS = {
    "denied": ({"status": "denied"}, True),
    "cancelled": ({"status": "cancelled"}, True),
    "expired": ({"status": "expired"}, True),
    "without-creation-time": ({"status": "denied", "created_at": None}, True),
    "fetched": (FETCHED, True),
    "reported": (ANNOUNCED | {"result_state": "succeeded"}, True),
    "checked": (CASE | {"outcome_checked_at": 1}, True),
    "checked-uncertain": (CASE | {"result_state": "uncertain", "outcome_checked_at": 1}, True),
    "pending": ({"status": "pending"}, False),
    "approved": ({"status": "approved", "certificate_fetched": 0}, False),
    "unknown-status": (FETCHED | {"status": "other"}, False),
    "report-can-arrive": (ANNOUNCED, False),
    "open": (CASE, False),
    "open-uncertain": (CASE | {"result_state": "uncertain"}, False),
    "open-late-result": (CASE | {"result_state": "succeeded"}, False),
}


@pytest.fixture
def store(tmp_path):
    with closing(BrokerStore(tmp_path / "rows.sqlite3")) as store:
        migrate(store)
        yield store


@pytest.fixture
def runs(monkeypatch):
    """The maintenance tasks of the applications, so that a test can do one run at a time."""
    made = []
    monkeypatch.setattr(service, "Maintenance", lambda jobs: made.append(Maintenance(jobs)) or made[-1])
    return made


def _add(store, tmp_path, rows: dict) -> None:
    _add_requests(tmp_path / "rows.sqlite3", {"broker_requests": rows})


def _left(store) -> set[str]:
    return {row[0] for row in store.connection.execute("SELECT request_id FROM broker_requests")}


def _summaries(store) -> list[str]:
    events = list_events(store, "pve-retention")
    assert {event["event"] for event in events} <= {"pve_requests_pruned"}
    return [event["summary"] for event in events]


def _id(url: str) -> str:
    return url.rsplit("/", 1)[1]


def test_only_a_request_that_nothing_needs_is_deleted_at_the_limit(store, tmp_path) -> None:
    times = {"created_at": NOW - 300, "expires_at": NOW}
    _add(store, tmp_path, {name: (times | columns, None) for name, (columns, _) in REQUESTS.items()})
    job = request_retention_job(store, DAYS)
    assert job(NOW + DAYS - 1) is False
    assert (_left(store), _summaries(store)) == (set(REQUESTS), [])
    for _ in range(2):
        assert job(NOW + DAYS) is False
        assert _left(store) == {name for name, (_, deleted) in REQUESTS.items() if not deleted}
        assert _summaries(store) == [f"deleted 8 request(s) with a deadline up to {NOW}"]


def test_a_run_deletes_all_old_requests_in_small_transactions(store, tmp_path, clock) -> None:  # noqa: F811
    _add(store, tmp_path, {f"old-{number}": ({"status": "denied", "created_at": 1}, None) for number in range(250)})
    task = Maintenance([request_retention_job(store, DAYS)])
    store.connection.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON broker_audit_events BEGIN SELECT RAISE(ABORT, 'synthetic'); END"
    )
    task.run()
    # Without its audit event, the deletion does not stay.
    assert (len(_left(store)), task.failures) == (250, 1)
    store.connection.execute("DROP TRIGGER refuse")
    task.run()
    assert (len(_left(store)), task.failures) == (0, 1)
    assert [int(summary.split()[1]) for summary in _summaries(store)] == [100, 100, 50]
    assert event_totals(store)["pve_requests_pruned"] == 3


def test_a_retention_longer_than_the_clock_deletes_nothing(store, tmp_path) -> None:
    _add(store, tmp_path, {"old": ({"status": "denied", "created_at": 1}, None)})
    request_retention_job(store, 10**30)(NOW)
    assert _left(store) == {"old"}


def test_the_query_reads_no_younger_request(store) -> None:
    plan = store.connection.execute(f"EXPLAIN QUERY PLAN {service._PRUNE_SQL}", {"cutoff": 1, "batch": 1}).fetchall()
    details = [row["detail"] for row in plan]
    assert not [detail for detail in details if detail.startswith("SCAN")]
    assert [detail.split("INDEX ")[1] for detail in details if detail.startswith("SEARCH")] == [
        "idx_broker_requests_created (created_at=?)",
        "idx_broker_requests_created (created_at<?)",
    ]


@pytest.mark.parametrize("retention", [0, DAYS - 1])
def test_a_retention_below_the_minimum_is_refused_before_a_migration(tmp_path, retention: int) -> None:
    with closing(BrokerStore(tmp_path / "new.sqlite3")) as new:
        with pytest.raises(ValueError, match="the request retention must be at least 172800 seconds"):
            _app(new, pve_request_retention_seconds=retention)
        assert new.connection.execute("PRAGMA user_version").fetchone()[0] == 0


@pytest.mark.parametrize("options", [{}, ON], ids=["without-the-setting", "with-the-setting"])
def test_an_upgrade_deletes_a_request_only_with_the_setting(tmp_path, runs, options) -> None:
    path = _create(tmp_path / "old.sqlite3", "step-13", 13)
    rows = {name: ({"status": name, "created_at": 1}, None) for name in ("pending", "denied", "cancelled", "expired")}
    _add_requests(path, {"broker_requests": rows | {"fetched": (FETCHED | {"created_at": 1}, None)}})
    with closing(BrokerStore(path)) as store:
        _app(store, **options)
        runs[0].run()
        assert len(_left(store)) == (0 if options else 5)
        assert len(_summaries(store)) == len(options)


def test_a_run_stores_the_expiry_or_the_case_before_it_deletes(broker, clock, runs) -> None:  # noqa: F811
    store, _ = broker
    client = _app(store, **ON)
    pending, missing = _request(store, client), _fetched(store, client)
    clock[0] += DAYS + 301
    runs[-1].run()
    assert _left(store) == {_id(missing)}
    assert [event["event"] for event in list_events(store, _id(pending))] == ["request_created", "request_expired"]
    _sign_in(client)
    assert _open(client) == [_id(missing)]
    assert _check(client, _id(missing)).status_code == 200
    runs[-1].run()
    assert _left(store) == set()
    assert list_events(store, _id(missing))[-1]["event"] == "pve_outcome_checked"


def test_the_audit_rows_of_a_deleted_request_follow_the_audit_retention(broker, clock, runs) -> None:  # noqa: F811
    store, _ = broker
    url = _request(store, _app(store, **ON, audit_retention_seconds=MINIMUM_RETENTION_SECONDS))
    clock[0] += DAYS + 301
    runs[-1].run()
    assert _left(store) == set()
    assert len(list_events(store, _id(url))) == 2
    clock[0] += MINIMUM_RETENTION_SECONDS + 1
    runs[-1].run()
    assert list_events(store, _id(url)) == []


def test_one_run_deletes_a_very_old_request_and_its_audit_rows(broker, clock, runs) -> None:  # noqa: F811
    store, _ = broker
    client = _app(store, **ON, audit_retention_seconds=MINIMUM_RETENTION_SECONDS)
    url = _request(store, client)
    assert client.post(f"{url}/denial").status_code == 200
    clock[0] += MINIMUM_RETENTION_SECONDS + 1
    runs[-1].run()
    assert _left(store) == set()
    # The last row stays, because the next row of the log is young.
    assert [event["event"] for event in list_events(store, _id(url))] == ["request_denied"]


def test_a_deleted_request_gives_no_authority_and_its_key_makes_a_new_one(broker, clock, runs) -> None:  # noqa: F811
    store, _ = broker
    client = _app(store, **ON)
    first = _create_with_key(client)
    url = _fetched(store, client)
    _report(client, url, DONE)
    clock[0] += DAYS + 301
    runs[-1].run()
    assert _left(store) == set()
    # The worker takes each of these replies as final.
    for reply in (
        client.get(url, headers=PVE_REQ),
        client.get(f"{url}/lease", headers=PVE_REQ),
        _certificate(client, url),
        _report(client, url, FAILED),
    ):
        assert (reply.status_code, reply.json()["code"]) == (409, "request_not_found")
    again = _create_with_key(client, UUID)
    assert (again.status_code, again.json()["status"]) == (201, "pending")
    assert _left(store) == {again.json()["request_id"]} != {first.json()["request_id"]}

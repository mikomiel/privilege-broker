"""The maintenance task: small steps, a failed run, the end of the service and the wait for the lock."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from contextlib import asynccontextmanager, closing

import pytest
from fastapi.testclient import TestClient

from privilege_broker import unifi
from privilege_broker.core import maintenance, monitoring
from privilege_broker.core.audit import (
    IDENTITY_EVENTS,
    MINIMUM_RETENTION_SECONDS,
    append_event,
    event_totals,
    list_events,
)
from privilege_broker.core.audit import retention_job as audit_retention_job
from privilege_broker.core.maintenance import Maintenance
from privilege_broker.core.migrations import migrate
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore, create_broker_app
from privilege_broker.unifi import UniFiPolicy, retention_job

TOKEN = "synthetic-monitoring-token-000000"
TARGET = {
    "site_id": "a0000000-0000-4000-8000-000000000001",
    "source_zone": "a0000000-0000-4000-8000-000000000002",
    "destination_zone": "a0000000-0000-4000-8000-000000000003",
}
POLICY = UniFiPolicy(
    requesters={"agent-example": "192.0.2.10"},
    executor="executor-example",
    executor_sources=["192.0.2.12"],
    targets=[TARGET],
)
#: A test must fail, not hang.
WAIT = 20


@pytest.fixture()
def store(tmp_path):
    store = BrokerStore(tmp_path / "broker.sqlite")
    migrate(store)
    yield store
    store.close()


def _add_old(store, count: int) -> None:
    with store.transaction():
        store.connection.executemany(
            "INSERT INTO unifi_broker_requests (request_id, proposal, digest, requester, source, status, expires_at) "
            "VALUES (?, '{}', '', 'agent-example', '192.0.2.10', 'denied', 1)",
            [(f"old-{number}",) for number in range(count)],
        )


def _left(store) -> int:
    with store.lock:
        return store.connection.execute("SELECT COUNT(*) FROM unifi_broker_requests").fetchone()[0]


def _until(condition) -> None:
    end = time.monotonic() + WAIT
    while not condition():
        assert time.monotonic() < end
        time.sleep(0.01)


def _works() -> bool:
    return any(thread.name == "maintenance" for thread in threading.enumerate())


def _app(store, **options):
    return create_broker_app(
        store,
        LeaseSigner.generate(),
        policy=Policy({}, 7),
        unifi_policy=POLICY,
        unifi_operator_token="synthetic-operator-proxy-test-value",
        **{"monitoring_token": TOKEN, **options},
    )


def _metrics(client) -> dict[str, int]:
    text = client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"}).text
    lines = [line.split(" ") for line in text.splitlines() if line.startswith("privilege_broker_maintenance_")]
    return {name.removeprefix("privilege_broker_maintenance_"): int(value) for name, value in lines}


def test_run_deletes_all_old_rows_in_small_transactions(store) -> None:
    _add_old(store, 250)
    Maintenance([retention_job(store, POLICY)]).run()
    assert _left(store) == 0
    counts = [int(event["summary"].split()[1]) for event in list_events(store, "unifi-retention")]
    assert counts == [100, 100, 50]


def test_app_runs_the_retention_at_the_start_and_after_each_interval(store, monkeypatch) -> None:
    monkeypatch.setattr(maintenance, "INTERVAL_SECONDS", 0.05)
    _add_old(store, 1)
    app = _app(store)
    # Only the running application does the work, not its creation.
    assert _left(store) == 1
    with TestClient(app, base_url="https://broker.example.test") as client:
        _until(lambda: _left(store) == 0)
        _add_old(store, 1)
        _until(lambda: _left(store) == 0)
        _until(lambda: _metrics(client)["last_success_timestamp_seconds"] > 0)
        assert _metrics(client)["failures_total"] == 0


def test_failed_run_is_counted_and_the_next_one_tries_again(store, monkeypatch, caplog) -> None:
    monkeypatch.setattr(maintenance, "INTERVAL_SECONDS", 0.05)
    _add_old(store, 1)
    store.connection.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON broker_audit_events BEGIN SELECT RAISE(ABORT, 'synthetic detail'); END"
    )
    with (
        caplog.at_level(logging.WARNING),
        TestClient(_app(store), base_url="https://broker.example.test") as client,
    ):
        _until(lambda: _metrics(client)["failures_total"] >= 2)
        assert _metrics(client)["last_success_timestamp_seconds"] == 0
        # Without its audit event, the deletion does not stay.
        assert _left(store) == 1
        assert client.get("/health").json() == {"status": "ok"}
        with store.lock:
            store.connection.execute("DROP TRIGGER refuse")
        _until(lambda: _metrics(client)["last_success_timestamp_seconds"] > 0)
        assert _left(store) == 0
    assert "maintenance failed: IntegrityError" in caplog.text
    assert "synthetic detail" not in caplog.text


def test_failed_job_does_not_stop_the_next_job() -> None:
    calls = []

    def broken(now: int) -> bool:
        raise sqlite3.OperationalError

    task = Maintenance([broken, lambda now: bool(calls.append(now))])
    task.run()
    assert (len(calls), task.failures, task.last_success) == (1, 1, 0)


def test_shutdown_completes_the_present_transaction_and_starts_no_other(store, monkeypatch) -> None:
    _add_old(store, 300)
    inside, leave = threading.Event(), threading.Event()
    prune = unifi._prune_terminal_requests

    def slow(*args) -> int:
        deleted = prune(*args)
        inside.set()
        assert leave.wait(WAIT)
        return deleted

    monkeypatch.setattr(unifi, "_prune_terminal_requests", slow)
    at_cleanup = []

    @asynccontextmanager
    async def lifespan(_app):
        yield
        at_cleanup.append((_works(), _left(store)))

    def serve() -> None:
        with TestClient(_app(store, lifespan=lifespan)):
            assert inside.wait(WAIT)

    service = threading.Thread(target=serve)
    service.start()
    assert inside.wait(WAIT)
    service.join(0.3)
    assert service.is_alive()
    assert at_cleanup == []
    leave.set()
    service.join(WAIT)
    assert not service.is_alive()
    assert at_cleanup == [(False, 200)]


def test_longest_wait_for_the_lock_is_the_present_step(store) -> None:
    """Many old rows must not delay a decision until the end of the run."""
    _add_old(store, 3000)
    steps = [0]
    prune = retention_job(store, POLICY)

    def counted(now: int) -> bool:
        more = prune(now)
        steps[0] += 1
        return more

    waits = []
    began = time.monotonic()
    with Maintenance([counted]).running():
        while _left(store):
            assert time.monotonic() - began < WAIT
            before, start = steps[0], time.monotonic()
            with store.transaction():
                waits.append((steps[0] - before, time.monotonic() - start))
    # Without a pause, only some Python versions let this thread wait longer.
    assert time.monotonic() - began >= 29 * maintenance.PAUSE_SECONDS
    # The present step, and one more if this thread was late.
    assert max(count for count, _ in waits) <= 2
    # A longer wait would also make `/ready` report a busy database.
    assert max(seconds for _, seconds in waits) < monitoring.LOCK_WAIT_SECONDS


# -- Audit retention -----------------------------------------------------------


def _add_audit(store, count=1, *, request_id="demo-subject", event="passkey_ceremony_refused", created_at=1) -> None:
    with store.transaction():
        for _ in range(count):
            append_event(store, request_id, event, "synthetic", created_at)


def _audit_ids(store) -> list[int]:
    with store.lock:
        rows = store.connection.execute("SELECT event_id FROM broker_audit_events ORDER BY event_id")
        return [row[0] for row in rows]


def _summaries(store) -> list[str]:
    return [event["summary"] for event in list_events(store, "audit-retention")]


def test_audit_retention_deletes_only_old_rows_that_nothing_needs(store) -> None:
    _add_old(store, 1)
    store.connection.execute(
        "INSERT INTO broker_requests (request_id, action, ct_id, reason, requester, self_reported_hostname, "
        "mtls_identity, observed_source_ip, ssh_public_key, ssh_fingerprint, request_nonce, canonical, digest, "
        "status, expires_at) VALUES ('pve-0', '', 101, '', '', '', '', '', '', '', '', '', '', 'denied', 1)"
    )
    _add_audit(store)  # 1: a refused sign-in belongs to no request
    _add_audit(store, request_id="pve-0", event="request_created")  # 2
    _add_audit(store, request_id="old-0", event="unifi_request_created")  # 3
    for event in sorted(IDENTITY_EVENTS):  # 4 to 11
        _add_audit(store, event=event)
    _add_audit(store, created_at=int(time.time()))  # 12
    _add_audit(store)  # 13: old, but the newest row
    totals = event_totals(store)
    job = audit_retention_job(store, MINIMUM_RETENTION_SECONDS)
    assert job(int(time.time())) is False
    assert _audit_ids(store) == [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
    assert _summaries(store) == ["deleted 1 audit row(s), first ID 1, last ID 1"]
    assert event_totals(store) == totals | {"audit_rows_pruned": 1}


def test_audit_retention_keeps_the_newest_row(store) -> None:
    _add_audit(store)
    job = audit_retention_job(store, MINIMUM_RETENTION_SECONDS)
    for _ in range(2):
        assert job(int(time.time())) is False
    assert _audit_ids(store) == [1]
    assert _summaries(store) == []


@pytest.mark.parametrize("retention", [MINIMUM_RETENTION_SECONDS, 2 * MINIMUM_RETENTION_SECONDS])
def test_audit_retention_keeps_each_row_up_to_the_configured_age(store, retention: int) -> None:
    now = 4 * MINIMUM_RETENTION_SECONDS
    old, at_limit = now - retention - 1, now - retention
    # Row 1 stays for the age of row 2, and row 2 for its own age. Row 4 is the newest.
    for created_at in (old, at_limit, old, old):
        _add_audit(store, created_at=created_at)
    audit_retention_job(store, retention)(now)
    assert _audit_ids(store)[:3] == [1, 2, 4]


def test_audit_retention_longer_than_the_clock_deletes_nothing(store) -> None:
    _add_audit(store, 2)
    audit_retention_job(store, 10**30)(int(time.time()))
    assert _audit_ids(store) == [1, 2]


@pytest.mark.parametrize("retention", [0, MINIMUM_RETENTION_SECONDS - 1])
def test_audit_retention_below_the_minimum_is_refused_before_a_migration(tmp_path, retention: int) -> None:
    with closing(BrokerStore(tmp_path / "broker.sqlite")) as store:
        with pytest.raises(ValueError, match="at least 7776000 seconds"):
            _app(store, audit_retention_seconds=retention)
        assert store.connection.execute("PRAGMA user_version").fetchone()[0] == 0


def test_app_deletes_audit_rows_only_with_the_setting(store) -> None:
    _add_audit(store, 3)
    for options, left in (({}, 3), ({"audit_retention_seconds": MINIMUM_RETENTION_SECONDS}, 1)):
        with TestClient(_app(store, **options), base_url="https://broker.example.test") as client:
            _until(lambda: _metrics(client)["last_success_timestamp_seconds"] > 0)
        assert len([number for number in _audit_ids(store) if number <= 3]) == left


def test_audit_retention_drains_a_backlog_in_one_run_and_then_stops(store) -> None:
    _add_audit(store, 250)
    task = Maintenance([audit_retention_job(store, MINIMUM_RETENTION_SECONDS)])
    task.run()
    # Row 250 stays, because the event of the first step follows it and is young.
    assert _summaries(store) == [
        "deleted 100 audit row(s), first ID 1, last ID 100",
        "deleted 100 audit row(s), first ID 101, last ID 200",
        "deleted 49 audit row(s), first ID 201, last ID 249",
    ]
    left = _audit_ids(store)
    task.run()
    assert (_audit_ids(store), task.failures) == (left, 0)


def test_audit_retention_reads_on_from_the_last_step(store) -> None:
    """A whole batch of rows that stay must not hide the rows behind it."""
    _add_audit(store, 100, event="passkey_enrolled")
    _add_audit(store, 5)
    job = audit_retention_job(store, MINIMUM_RETENTION_SECONDS)
    assert job(int(time.time())) is False
    # A step that deletes nothing writes nothing.
    assert (len(_audit_ids(store)), _summaries(store)) == (105, [])
    job(int(time.time()))
    assert _summaries(store) == ["deleted 4 audit row(s), first ID 101, last ID 104"]


def test_audit_retention_finds_a_row_whose_request_is_deleted_later(store) -> None:
    _add_old(store, 1)
    _add_audit(store, request_id="old-0", event="unifi_request_created")
    _add_audit(store, 150)
    job = audit_retention_job(store, MINIMUM_RETENTION_SECONDS)
    now = int(time.time())
    assert job(now) is True
    Maintenance([retention_job(store, POLICY)]).run()
    assert job(now) is False
    assert _audit_ids(store)[0] == 1
    job(now)
    assert _audit_ids(store)[0] > 1


def test_audit_retention_batch_and_its_event_are_one_transaction(store) -> None:
    _add_audit(store, 150)
    store.connection.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON broker_audit_events BEGIN SELECT RAISE(ABORT, 'synthetic'); END"
    )
    job = audit_retention_job(store, MINIMUM_RETENTION_SECONDS)
    with pytest.raises(sqlite3.IntegrityError):
        job(int(time.time()))
    assert len(_audit_ids(store)) == 150
    store.connection.execute("DROP TRIGGER refuse")
    job(int(time.time()))
    assert _audit_ids(store)[0] == 101

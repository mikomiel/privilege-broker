"""The maintenance task: small steps, a failed run, the end of the service and the wait for the lock."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from contextlib import asynccontextmanager

import pytest
from fastapi.testclient import TestClient

from privilege_broker import unifi
from privilege_broker.core import maintenance, monitoring
from privilege_broker.core.audit import list_events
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
        monitoring_token=TOKEN,
        **options,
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

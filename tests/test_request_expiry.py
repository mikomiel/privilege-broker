"""The maintenance task stores the expiry of the requests of both providers, once."""

from __future__ import annotations

import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from privilege_broker import unifi
from privilege_broker.core.audit import event_totals, list_events
from privilege_broker.core.migrations import migrate
from privilege_broker.pve import service
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.unifi import UniFiPolicy, request_expiry_job

POLICY = UniFiPolicy.model_validate(
    {
        "requesters": {"agent-example": ["192.0.2.10"]},
        "executor": "executor-example",
        "executor_sources": ["192.0.2.20"],
        "traffic_list_sites": ["00000000-0000-4000-8000-000000000001"],
    }
)
DEADLINE = 10_000
WAIT = 10.0


@pytest.fixture()
def store(tmp_path):
    store = service.BrokerStore(tmp_path / "broker.sqlite")
    migrate(store)
    yield store
    store.close()


@pytest.fixture()
def other(store, tmp_path):
    """The same database in a second process."""
    with closing(service.BrokerStore(tmp_path / "broker.sqlite")) as second:
        yield second


def _add_pve(store, request_id: str, status: str = "pending", *, expires_at: int = DEADLINE, fetched: int = 0) -> None:
    texts = (
        "action", "reason", "requester", "self_reported_hostname", "mtls_identity", "observed_source_ip",
        "ssh_public_key", "ssh_fingerprint", "request_nonce", "canonical", "digest",
    )
    values = dict.fromkeys(texts, "demo") | {
        "request_id": request_id,
        "ct_id": 7001,
        "status": status,
        "expires_at": expires_at,
        "certificate_fetched": fetched,
    }
    with store.transaction():
        store.connection.execute(
            f"INSERT INTO broker_requests ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
            tuple(values.values()),
        )


def _add_unifi(
    store, request_id: str, status: str = "pending", *, expires_at: int = DEADLINE, claimed_at: int | None = None
) -> None:
    with store.transaction():
        store.connection.execute(
            "INSERT INTO unifi_broker_requests (request_id, proposal, digest, requester, source, status, expires_at, "
            "claimed_at) VALUES (?, '{}', '', 'agent-example', '192.0.2.10', ?, ?, ?)",
            (request_id, status, expires_at, claimed_at),
        )


def _status(store, table: str, request_id: str) -> str:
    with store.lock:
        query = f"SELECT status FROM {table} WHERE request_id = ?"
        return store.connection.execute(query, (request_id,)).fetchone()[0]


def _events(store, request_id: str) -> list[str]:
    return [event["event"] for event in list_events(store, request_id)]


@pytest.mark.parametrize(
    ("status", "fetched", "event"),
    [
        ("pending", 0, "request_expired"),
        ("approved", 0, "approval_not_picked_up"),
        ("approved", 1, None),
        ("denied", 0, None),
        ("cancelled", 0, None),
        ("expired", 0, None),
    ],
)
def test_pve_request_expires_after_its_last_second(store, status, fetched, event) -> None:
    _add_pve(store, "demo", status, fetched=fetched)
    assert store.expire_requests(DEADLINE) is False
    assert (_status(store, "broker_requests", "demo"), _events(store, "demo")) == (status, [])
    for now in (DEADLINE + 1, DEADLINE + 61):
        store.expire_requests(now)
        assert _status(store, "broker_requests", "demo") == ("expired" if event else status)
        assert _events(store, "demo") == ([event] if event else [])


@pytest.mark.parametrize(
    ("status", "claimed_at", "event"),
    [
        ("pending", None, "unifi_request_expired"),
        ("approved", None, "unifi_approval_not_picked_up"),
        ("approved", 1, None),
        ("denied", None, None),
        ("expired", None, None),
    ],
)
def test_unifi_request_expires_from_its_last_second_on(store, status, claimed_at, event) -> None:
    _add_unifi(store, "demo", status, claimed_at=claimed_at)
    job = request_expiry_job(store)
    assert job(DEADLINE - 1) is False
    assert (_status(store, "unifi_broker_requests", "demo"), _events(store, "demo")) == (status, [])
    for now in (DEADLINE, DEADLINE + 60):
        job(now)
        assert _status(store, "unifi_broker_requests", "demo") == ("expired" if event else status)
        assert _events(store, "demo") == ([event] if event else [])


@pytest.mark.parametrize("provider", ["pve", "unifi"])
def test_each_step_stores_at_most_100_requests(store, provider) -> None:
    add, job = (_add_pve, store.expire_requests) if provider == "pve" else (_add_unifi, request_expiry_job(store))
    for number in range(250):
        add(store, f"demo-{number}", "approved" if number % 2 else "pending")

    def stored() -> int:
        return sum(event_totals(store).values())

    assert [(job(DEADLINE + 1), stored()) for _ in range(3)] == [(True, 100), (True, 200), (False, 250)]


@pytest.mark.parametrize(
    ("query", "indexes"),
    [
        (service._EXPIRED_SQL, ("idx_broker_requests_pending", "idx_broker_requests_waiting")),
        (unifi._EXPIRED_SQL, ("idx_unifi_requests_pending", "idx_unifi_requests_waiting")),
    ],
    ids=["pve", "unifi"],
)
def test_search_for_ended_requests_reads_no_other_row(store, query, indexes) -> None:
    """PVE requests are never deleted, and the search runs each minute under the lock."""
    rows = store.connection.execute(f"EXPLAIN QUERY PLAN {query}", {"now": DEADLINE, "batch": 100})
    searches = [row["detail"] for row in rows if "broker_requests" in row["detail"]]
    assert len(searches) == 2
    for detail, index in zip(searches, indexes, strict=True):
        assert detail.startswith("SEARCH ") and f"INDEX {index} (expires_at<?)" in detail


@pytest.mark.parametrize(
    ("status", "event"), [("pending", "request_expired"), ("approved", "approval_not_picked_up")]
)
def test_read_and_task_at_the_same_time_write_one_event(store, other, status, event) -> None:
    _add_pve(store, "demo", status)

    def task_after_the_read(statement: str) -> None:
        if statement == "BEGIN IMMEDIATE":
            other.expire_requests(DEADLINE + 1)

    store.connection.set_trace_callback(task_after_the_read)
    row = store.get_broker_request("demo", now=DEADLINE + 1)
    store.connection.set_trace_callback(None)
    assert row["status"] == "expired"
    assert _events(store, "demo") == [event]


@pytest.mark.parametrize("provider", ["pve", "unifi"])
def test_two_processes_write_one_event_for_each_request(store, other, provider) -> None:
    def job_of(process):
        return process.expire_requests if provider == "pve" else request_expiry_job(process)

    for number in range(3):
        (_add_pve if provider == "pve" else _add_unifi)(store, f"demo-{number}")
    began = threading.Event()
    other.connection.set_trace_callback(lambda statement: began.set() if statement == "BEGIN IMMEDIATE" else None)
    second = []
    with ThreadPoolExecutor(1) as pool:

        def second_process_after_the_search(statement: str) -> None:
            if statement.startswith("UPDATE ") and not second:
                second.append(pool.submit(job_of(other), DEADLINE + 1))
                assert began.wait(WAIT)

        store.connection.set_trace_callback(second_process_after_the_search)
        job_of(store)(DEADLINE + 1)
        store.connection.set_trace_callback(None)
        assert second[0].result(WAIT) is False
    for number in range(3):
        assert len(_events(store, f"demo-{number}")) == 1


@pytest.mark.parametrize("provider", ["pve", "unifi"])
def test_expiry_and_its_event_are_one_transaction(store, provider) -> None:
    add, job = (_add_pve, store.expire_requests) if provider == "pve" else (_add_unifi, request_expiry_job(store))
    table = "broker_requests" if provider == "pve" else "unifi_broker_requests"
    add(store, "demo")
    store.connection.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON broker_audit_events BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    with pytest.raises(sqlite3.IntegrityError):
        job(DEADLINE + 1)
    assert _status(store, table, "demo") == "pending"


@pytest.mark.parametrize("unifi_policy", [None, POLICY], ids=["pve-only", "with-unifi"])
def test_app_stores_the_expiry_of_requests_that_nobody_reads(store, unifi_policy) -> None:
    """The UniFi rows are older than their retention, so their event must come before the deletion."""
    _add_pve(store, "demo-pve", "approved", expires_at=1)
    _add_unifi(store, "demo-unifi", "approved", expires_at=1)
    app = service.create_broker_app(
        store,
        LeaseSigner.generate(),
        policy=Policy({}, 7),
        unifi_policy=unifi_policy,
        unifi_operator_token="synthetic-operator-proxy-test-value",
    )
    began = time.monotonic()
    with TestClient(app, base_url="https://broker.example.test"):
        while not (_events(store, "demo-pve") and _events(store, "demo-unifi")):
            assert time.monotonic() - began < WAIT
            time.sleep(0.01)
    assert _events(store, "demo-pve") == ["approval_not_picked_up"]
    assert _events(store, "demo-unifi") == ["unifi_approval_not_picked_up"]
    with store.lock:
        left = store.connection.execute("SELECT status FROM unifi_broker_requests").fetchall()
    assert [row["status"] for row in left] == ([] if unifi_policy else ["expired"])

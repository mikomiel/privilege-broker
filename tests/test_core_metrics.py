"""Metrics: durable totals for a fixed list of names, and a reply also without the database."""

from __future__ import annotations

import ast
import re
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import privilege_broker
from privilege_broker.core import metrics, monitoring
from privilege_broker.core.audit import EVENTS, append_event, event_totals, list_events
from privilege_broker.core.maintenance import Maintenance
from privilege_broker.core.migrations import STEPS, migrate
from privilege_broker.core.replies import HttpReplies
from privilege_broker.core.store import Store
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore, create_broker_app

TOKEN = "synthetic-monitoring-token-000000"
AUTHORIZED = {"Authorization": f"Bearer {TOKEN}"}
SOURCE = Path(privilege_broker.__file__).parent
SAMPLE = re.compile(r'([a-z_]+)(?:\{([a-z]+)="([a-z_]+)"\})? (\d+)')
REPLY = re.compile(r'privilege_broker_http_replies_total\{route="([^"]+)",method="(\w+)",status="(\d{3})"\} (\d+)')
BUILD = re.compile(r'privilege_broker_build_info\{version="([0-9A-Za-z.+!_-]+)"\} 1')


@pytest.fixture()
def store(tmp_path):
    store = BrokerStore(tmp_path / "broker.sqlite")
    migrate(store)
    yield store
    store.close()


@pytest.fixture()
def client(store) -> TestClient:
    policy = Policy({"ct.start": frozenset({101})}, 7)
    app = create_broker_app(store, LeaseSigner.generate(), policy=policy, monitoring_token=TOKEN)
    return TestClient(app, base_url="https://broker.example.test")


def _samples(text: str) -> dict[tuple[str, str | None], int]:
    """Parse every line that is not a comment, and refuse any other form."""
    found = {}
    for line in text.splitlines():
        if build := BUILD.fullmatch(line):
            assert ("privilege_broker_build_info", build[1]) not in found
            found["privilege_broker_build_info", build[1]] = 1
        elif not line.startswith("# ") and not REPLY.fullmatch(line):
            match = SAMPLE.fullmatch(line)
            assert match, line
            assert (match[1], match[3]) not in found
            found[match[1], match[3]] = int(match[4])
    return found


# -- Names and totals ----------------------------------------------------------


def test_list_of_names_equals_the_names_in_the_source() -> None:
    names = set()
    for path in SOURCE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            called = getattr(node, "func", None)
            if getattr(called, "id", getattr(called, "attr", "")) == "append_event":
                name = node.args[2]
                assert isinstance(name, ast.Constant), f"{path.name}:{node.lineno} must give the name as text"
                names.add(name.value)
    assert names == EVENTS


def test_only_the_audit_module_writes_an_event() -> None:
    writers = {
        path.relative_to(SOURCE).as_posix()
        for path in SOURCE.rglob("*.py")
        if re.search(r"INTO\s+(broker_audit_events|broker_event_totals)", path.read_text(encoding="utf-8"))
    }
    assert writers == {"core/audit.py", "core/migrations.py"}


def test_total_commits_and_rolls_back_with_its_event(store) -> None:
    with pytest.raises(KeyError), store.transaction():
        append_event(store, "demo", "request_created", "", 1)
        raise KeyError
    assert event_totals(store) == {}
    with store.transaction():
        append_event(store, "demo", "request_created", "", 1)
        append_event(store, "demo", "request_created", "", 1)
    assert event_totals(store) == {"request_created": 2}


def test_caller_without_a_transaction_gets_one(store) -> None:
    store.connection.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON broker_event_totals BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    with pytest.raises(sqlite3.IntegrityError):
        append_event(store, "demo", "notification_sent", "", 1)
    assert list_events(store, "demo") == []
    assert not store.connection.in_transaction
    store.connection.execute("DROP TRIGGER refuse")
    append_event(store, "demo", "notification_sent", "", 1)
    assert len(list_events(store, "demo")) == 1
    assert event_totals(store) == {"notification_sent": 1}


def test_total_stays_after_a_deletion_and_a_restart(store, tmp_path) -> None:
    append_event(store, "demo", "request_created", "", 1)
    store.connection.execute("DELETE FROM broker_audit_events")
    with closing(Store(tmp_path / "broker.sqlite")) as again:
        migrate(again)
        assert event_totals(again) == {"request_created": 1}


def test_step_counts_the_events_that_are_stored(tmp_path, monkeypatch) -> None:
    with closing(Store(tmp_path / "earlier.sqlite")) as store:
        with monkeypatch.context() as patch:
            patch.setattr("privilege_broker.core.migrations.STEPS", STEPS[:3])
            migrate(store)
        for event in ("request_created", "request_created", "passkey_enrolled"):
            store.connection.execute("INSERT INTO broker_audit_events VALUES (NULL, 1, 'demo', ?, '')", (event,))
        migrate(store)
        assert event_totals(store) == {"request_created": 2, "passkey_enrolled": 1}


# -- The page --------------------------------------------------------------------


def test_page_has_each_name_and_check(store, client) -> None:
    append_event(store, "demo", "notification_failed", "", 1)
    reply = client.get("/metrics", headers=AUTHORIZED)
    assert reply.status_code == 200
    assert reply.headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8"
    assert reply.headers["cache-control"] == "no-store"
    assert reply.text.endswith("\n")
    samples = _samples(reply.text)
    events = {label: value for (name, label), value in samples.items() if name.endswith("_events_total")}
    assert events == dict.fromkeys([*EVENTS, "other"], 0) | {"notification_failed": 1}
    checks = {label: value for (name, label), value in samples.items() if name == "privilege_broker_ready"}
    assert checks == {"database": 1, "storage": 1, "certificate_authority": 0, "temporary_directory": 1}
    assert samples["privilege_broker_database_free_bytes", None] > 0


def test_each_metric_has_one_description_and_type(client) -> None:
    text = client.get("/metrics", headers=AUTHORIZED).text
    names = {name for name, _ in _samples(text)} | {"privilege_broker_http_replies_total"}
    for kind in ("HELP", "TYPE"):
        assert sorted(re.findall(rf"^# {kind} (\S+) .+$", text, re.M)) == sorted(names)
    assert set(re.findall(r"^# TYPE \S+_total (\S+)$", text, re.M)) == {"counter"}


def test_name_of_another_release_counts_as_other(store, client) -> None:
    for name in ("marker_event_one", 'marker"} 1\nforged 2'):
        store.connection.execute("INSERT INTO broker_event_totals VALUES (?, 3)", (name,))
    text = client.get("/metrics", headers=AUTHORIZED).text
    assert _samples(text)["privilege_broker_audit_events_total", "other"] == 6
    assert "marker" not in text
    assert "forged" not in text


def test_not_required_check_counts_as_passed(store) -> None:
    readiness = monitoring.Readiness({"demo": lambda: monitoring.NOT_REQUIRED, "other": lambda: "busy"})
    samples = _samples(metrics.metrics_reply(store, readiness, HttpReplies(()), Maintenance([])).body.decode())
    assert samples["privilege_broker_ready", "demo"] == 1
    assert samples["privilege_broker_ready", "other"] == 0


def _without_totals(reply) -> None:
    assert reply.status_code == 200
    assert _samples(reply.text)["privilege_broker_ready", "database"] == 0
    assert "privilege_broker_audit_events_total" not in reply.text


def test_closed_database_leaves_out_the_totals(store, client) -> None:
    store.close()
    _without_totals(client.get("/metrics", headers=AUTHORIZED))


def test_held_lock_leaves_out_the_totals(store, client, monkeypatch) -> None:
    monkeypatch.setattr(monitoring, "LOCK_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(metrics, "LOCK_WAIT_SECONDS", 0.05)
    held, release = threading.Event(), threading.Event()

    def hold() -> None:
        with store.lock:
            held.set()
            release.wait(10)

    thread = threading.Thread(target=hold)
    thread.start()
    held.wait(10)
    try:
        _without_totals(client.get("/metrics", headers=AUTHORIZED))
    finally:
        release.set()
        thread.join()


def test_read_only_database_still_shows_the_totals(store, client) -> None:
    append_event(store, "demo", "request_created", "", 1)
    store.connection.execute("PRAGMA query_only = 1")
    samples = _samples(client.get("/metrics", headers=AUTHORIZED).text)
    assert samples["privilege_broker_ready", "database"] == 0
    assert samples["privilege_broker_audit_events_total", "request_created"] == 1


def test_missing_free_space_value_is_left_out(client, monkeypatch) -> None:
    monkeypatch.setattr(metrics, "free_bytes", lambda _: None)
    assert "free_bytes" not in client.get("/metrics", headers=AUTHORIZED).text

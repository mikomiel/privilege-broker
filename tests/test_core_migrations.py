"""The numbered schema steps, on the real schema of each release.

``schemas/unnumbered-*.sql`` are the schemas that the releases before the
numbers created. ``schemas/step-N.sql`` is the schema after step N; release
0.7.0 created the first one without a number. "Add a schema step" in
``docs/database.md`` tells when to add a file.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from privilege_broker.core import migrations
from privilege_broker.core.audit import event_totals
from privilege_broker.core.migrations import SchemaVersionError, migrate
from privilege_broker.core.passkeys import BrokerPasskey
from privilege_broker.core.store import Store
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore, create_broker_app, missing_report_job
from privilege_broker.unifi import request_expiry_job, unknown_outcome_job

SCHEMAS = Path(__file__).parent / "schemas"
UNNUMBERED = [*sorted(path.stem for path in SCHEMAS.glob("unnumbered-*.sql")), "step-1"]
LAST = len(migrations.STEPS)
STATES = ("pending", "approved", "denied", "cancelled", "expired")
EVENTS = {"broker_requests": "request_created", "unifi_broker_requests": "unifi_request_created"}


def _create(path: Path, schema: str = "", number: int = 0) -> Path:
    """Create a database as a release left it: *schema*, *number* and WAL mode."""
    with closing(sqlite3.connect(path, isolation_level=None)) as connection:
        if schema:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript((SCHEMAS / f"{schema}.sql").read_text(encoding="utf-8"))
        connection.execute(f"PRAGMA user_version = {number}")
    return path


def _fill(path: Path) -> dict[str, list[dict]]:
    """Store requests in every state, half of them without an audit event."""
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.row_factory = sqlite3.Row
        for table, event in EVENTS.items():
            required = [
                (row["name"], row["type"])
                for row in connection.execute(f"PRAGMA table_info({table})")
                if row["notnull"] or row["pk"]
            ]
            if not required:
                continue
            for position, state in enumerate(STATES * 2):
                values = {name: 1 if kind == "INTEGER" else f"demo-{name}" for name, kind in required}
                values |= {"request_id": f"{table}-{position}", "status": state, "expires_at": 1000 + position}
                connection.execute(
                    f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                    tuple(values.values()),
                )
                if position < len(STATES):
                    connection.execute(
                        "INSERT INTO broker_audit_events VALUES (NULL, ?, ?, ?, '')",
                        (500 + position, values["request_id"], event),
                    )
        connection.execute("INSERT INTO broker_passkeys VALUES ('demo', 'operator', x'00ff', 7)")
        # Each release stores this together with the first passkey.
        connection.execute("INSERT INTO broker_bootstrap_state VALUES ('consumed', 400)")
        return _rows(connection)


def _before_each_deadline(monkeypatch) -> None:
    """Set the clock before the deadline of each request of :func:`_fill`, so that no request has ended."""
    monkeypatch.setattr(migrations.time, "time", lambda: 999.0)


def _rows(connection: sqlite3.Connection) -> dict[str, list[dict]]:
    tables = [
        row["name"]
        for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '%broker_%'")
    ]
    return {name: [dict(row) for row in connection.execute(f"SELECT * FROM {name} ORDER BY 1")] for name in tables}


def _schema(connection: sqlite3.Connection) -> dict[str, str]:
    """Return the statement of every table and index, without white space."""
    return {
        name: re.sub(r"\s+", "", sql)
        for name, sql in connection.execute("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL")
        if not name.startswith("sqlite_")
    }


def _state(path: Path) -> tuple[int, str, list[str]]:
    """Return everything that a refused or failed start must leave as it was."""
    with closing(sqlite3.connect(path)) as connection:
        return _number(connection), connection.execute("PRAGMA journal_mode").fetchone()[0], [*connection.iterdump()]


def _number(connection: sqlite3.Connection) -> int:
    return connection.execute("PRAGMA user_version").fetchone()[0]


def _recorded(schema: str) -> dict[str, str]:
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.executescript((SCHEMAS / f"{schema}.sql").read_text(encoding="utf-8"))
        return _schema(connection)


@pytest.mark.parametrize("number", range(1, LAST + 1))
def test_each_step_gives_its_recorded_schema(tmp_path, monkeypatch, number) -> None:
    monkeypatch.setattr(migrations, "STEPS", migrations.STEPS[:number])
    with closing(Store(tmp_path / "broker.sqlite3")) as store:
        migrate(store)
        assert _number(store.connection) == number
        assert store.connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert _schema(store.connection) == _recorded(f"step-{number}")


@pytest.mark.parametrize(
    ("schema", "number"),
    [*((name, 0) for name in UNNUMBERED), *((f"step-{number}", number) for number in range(1, LAST + 1))],
)
def test_database_of_each_release_is_upgraded_with_its_rows(tmp_path, monkeypatch, schema, number) -> None:
    _before_each_deadline(monkeypatch)
    path = _create(tmp_path / "broker.sqlite3", schema, number)
    before = _fill(path)
    with closing(Store(path)) as store:
        migrate(store)
        assert _number(store.connection) == LAST
        assert _schema(store.connection) == _recorded(f"step-{LAST}")
        assert store.connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        after = _rows(store.connection)
    for table, rows in before.items():
        for old, new in zip(rows, after[table], strict=True):
            assert {name: new[name] for name in old if name != "created_at"} == {
                name: value for name, value in old.items() if name != "created_at"
            }
        if table in EVENTS and number == 0:
            assert [row["created_at"] for row in after[table]] == [500, 501, 502, 503, 504, 705, 706, 707, 708, 709]


def _adds_a_table(execute) -> None:
    execute("CREATE TABLE added (name TEXT)")
    execute("UPDATE broker_requests SET reason = 'changed'")


def _fails_after_a_change(execute) -> None:
    _adds_a_table(execute)
    execute("INSERT INTO missing VALUES (1)")


@pytest.mark.parametrize(("schema", "number"), [("", 0), ("unnumbered-v0.1.0", 0), ("step-1", 1)])
def test_failed_step_leaves_the_database_as_it_was(tmp_path, monkeypatch, schema, number) -> None:
    path = _create(tmp_path / "broker.sqlite3", schema, number)
    if schema:
        _fill(path)
    before = _state(path)
    steps = migrations.STEPS[:1]
    monkeypatch.setattr(migrations, "STEPS", (*steps, _fails_after_a_change))
    with closing(Store(path)) as store:
        with pytest.raises(sqlite3.OperationalError, match="no such table: missing"):
            migrate(store)
        assert not store.connection.in_transaction
    # An empty database keeps the journal mode, which holds no data.
    assert _state(path) == (before if schema else (0, "wal", before[2]))

    monkeypatch.setattr(migrations, "STEPS", (*steps, _adds_a_table))
    with closing(Store(path)) as store:
        migrate(store)
        assert _number(store.connection) == 2


@pytest.mark.parametrize("schema", ["", "step-1"])
def test_newer_number_stops_the_start_without_a_change(tmp_path, schema) -> None:
    path = _create(tmp_path / "broker.sqlite3", schema, LAST + 1)
    before = _state(path)
    with closing(BrokerStore(path)) as store:
        with pytest.raises(SchemaVersionError, match=f"schema number {LAST + 1}, but this release knows only {LAST}"):
            create_broker_app(store, LeaseSigner.generate(), policy=Policy({}, 7))
        assert store.connection.total_changes == 0
    assert _state(path) == before


def test_second_start_needs_no_write(tmp_path, monkeypatch) -> None:
    path = tmp_path / "broker.sqlite3"
    with closing(Store(path)) as first, closing(Store(path)) as second:
        migrate(first)
        second.connection.execute("PRAGMA busy_timeout = 0")
        with first.transaction():
            # A write would now fail at once with "database is locked".
            migrate(second)


def test_opening_a_store_changes_neither_schema_nor_number(tmp_path) -> None:
    path = _create(tmp_path / "broker.sqlite3", "unnumbered-v0.3.0")
    _fill(path)
    before = _state(path)
    with closing(BrokerStore(path, "synthetic-key")) as store:
        assert store.has_passkey()
    assert _state(path) == before


@pytest.mark.parametrize("schema", ["", "unnumbered-v0.4.0"])
def test_two_processes_that_start_together_run_each_step_once(tmp_path, monkeypatch, schema) -> None:
    path = _create(tmp_path / "broker.sqlite3", schema)
    runs = []
    monkeypatch.setattr(migrations, "STEPS", (*migrations.STEPS, lambda execute: runs.append(1)))
    waiting = [threading.Event(), threading.Event()]

    def start(ready: threading.Event) -> tuple[int, dict[str, str]]:
        with closing(Store(path)) as store:
            blocked = ("PRAGMA journal_mode=WAL", "BEGIN IMMEDIATE")
            store.connection.set_trace_callback(lambda sql: ready.set() if sql in blocked else None)
            migrate(store)
            return _number(store.connection), _schema(store.connection)

    with closing(sqlite3.connect(path, isolation_level=None)) as holder, ThreadPoolExecutor(2) as pool:
        holder.execute("BEGIN IMMEDIATE")
        starts = [pool.submit(start, ready) for ready in waiting]
        reached = [ready.wait(10) for ready in waiting]
        holder.execute("COMMIT")
        results = [started.result(timeout=20) for started in starts]
    assert reached == [True, True]
    assert results == [(LAST + 1, _recorded(f"step-{LAST}"))] * 2
    assert runs == [1]


@pytest.mark.parametrize("schema", ["", "unnumbered-v0.5.0"])
def test_lock_that_is_held_too_long_stops_the_start(tmp_path, monkeypatch, schema) -> None:
    path = _create(tmp_path / "broker.sqlite3", schema)
    before = _state(path)
    monkeypatch.setattr(migrations, "WAL_WAIT_SECONDS", 0.1)
    with closing(Store(path)) as store, closing(sqlite3.connect(path, isolation_level=None)) as holder:
        store.connection.execute("PRAGMA busy_timeout = 100")
        holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            migrate(store)
        holder.execute("ROLLBACK")
    assert _state(path) == before


def test_release_0_7_0_sees_only_the_active_passkeys(tmp_path) -> None:
    """After a return, that release accepts each row and writes four values by position."""
    path = tmp_path / "broker.sqlite3"
    with closing(BrokerStore(path)) as store:
        migrate(store)
        for name in ("active", "removed"):
            store.add_passkey(BrokerPasskey(name, "operator", b"key", 1))
        store.connection.execute("DELETE FROM broker_passkeys WHERE credential_id = 'removed'")
        assert _schema(store.connection)["broker_passkeys"] == _recorded("step-1")["broker_passkeys"]
    with closing(sqlite3.connect(path)) as release:
        assert release.execute("SELECT * FROM broker_passkeys").fetchall() == [("active", "operator", b"key", 1)]
        release.execute("INSERT OR REPLACE INTO broker_passkeys VALUES ('active', 'operator', x'00', 2)")


def _admins(connection: sqlite3.Connection) -> dict[str, list[tuple]]:
    """Return the admins by name, each with the name, ID and key of its passkeys."""
    found: dict[str, list[tuple]] = {}
    for name, *passkey in connection.execute(
        "SELECT a.display_name, r.name, r.credential_id, r.public_key FROM broker_admins a "
        "JOIN broker_passkey_records r USING (admin_id) ORDER BY a.display_name, r.name"
    ):
        found.setdefault(name, []).append(tuple(passkey))
    return found


@pytest.mark.parametrize("schema", UNNUMBERED)
def test_present_passkeys_get_an_admin_and_a_record(tmp_path, schema) -> None:
    path = _create(tmp_path / "broker.sqlite3", schema)
    # This name breaks the rules for a new name, but it must stay.
    long_name = " Zoë\u200b" * 30
    keys = [("k1", "operator", b"1", 7), ("k2", long_name, b"2", 0), ("k3", "operator", b"3", 9)]
    with closing(sqlite3.connect(path)) as release, release:
        release.executemany("INSERT INTO broker_passkeys VALUES (?, ?, ?, ?)", keys)
        if "broker_operator_sessions" in _schema(release):
            release.execute("INSERT INTO broker_operator_sessions VALUES ('hash', 'operator', 1, 9999999999)")
    with closing(BrokerStore(path, "synthetic-key")) as store:
        migrate(store)
        read = store.connection.execute
        assert _admins(store.connection) == {
            "operator": [("Passkey 1", "k1", b"1"), ("Passkey 2", "k3", b"3")],
            long_name: [("Passkey 1", "k2", b"2")],
        }
        assert {row["display_name"]: row["user_handle"] for row in read("SELECT * FROM broker_admins")} == {
            name: hashlib.sha256(f"pve-broker:{name}".encode()).digest() for name in ("operator", long_name)
        }
        assert read("SELECT COUNT(DISTINCT admin_id) FROM broker_admins").fetchone()[0] == 2
        # The migration does not know these times and does not invent them.
        assert {tuple(row) for row in read("SELECT created_at, removed_at FROM broker_admins")} == {(None, None)}
        assert {
            tuple(row) for row in read("SELECT created_at, last_used_at, revoked_at FROM broker_passkey_records")
        } == {(None, None, None)}
        assert [tuple(row) for row in read("SELECT * FROM broker_passkeys ORDER BY credential_id")] == keys
        assert read("SELECT COUNT(*) FROM broker_operator_sessions").fetchone()[0] == 0
        # Bootstrap stays closed, also after the last passkey is gone.
        read("DELETE FROM broker_passkeys")
        assert not store.consume_bootstrap("synthetic-key")


def test_database_without_a_passkey_gets_no_admin_and_keeps_bootstrap_open(tmp_path) -> None:
    path = _create(tmp_path / "broker.sqlite3", "step-1")
    with closing(BrokerStore(path, "synthetic-key")) as store:
        migrate(store)
        assert _admins(store.connection) == {}
        assert store.consume_bootstrap("synthetic-key")


def test_failure_after_the_admins_step_keeps_passkeys_and_sessions(tmp_path, monkeypatch) -> None:
    path = _create(tmp_path / "broker.sqlite3", "step-1")
    _fill(path)
    with closing(sqlite3.connect(path)) as release, release:
        release.execute("INSERT INTO broker_operator_sessions VALUES ('hash', 'operator', 1, 9999999999)")
    before = _state(path)
    monkeypatch.setattr(migrations, "STEPS", (*migrations.STEPS, _fails_after_a_change))
    with closing(Store(path)) as store, pytest.raises(sqlite3.OperationalError, match="no such table: missing"):
        migrate(store)
    assert _state(path) == before


def test_two_active_admins_cannot_have_the_same_name(tmp_path) -> None:
    with closing(Store(tmp_path / "broker.sqlite3")) as store:
        migrate(store)
        insert = "INSERT INTO broker_admins (admin_id, user_handle, display_name, removed_at) VALUES (?, ?, 'demo', ?)"
        store.connection.execute(insert, ("1", b"1", 5))
        store.connection.execute(insert, ("2", b"2", None))
        with pytest.raises(sqlite3.IntegrityError):
            store.connection.execute(insert, ("3", b"3", None))


def test_release_0_7_0_signs_in_and_approves_on_the_new_schema(tmp_path, monkeypatch) -> None:
    """These are the statements of that release. It names each column that it writes."""
    _before_each_deadline(monkeypatch)
    path = _create(tmp_path / "broker.sqlite3", "step-1")
    _fill(path)
    with closing(Store(path)) as store:
        migrate(store)
    with closing(sqlite3.connect(path)) as release, release:
        release.execute(
            "INSERT INTO broker_operator_sessions (token_hash, operator, created_at, expires_at) "
            "VALUES ('hash', 'operator', 1, 2)"
        )
        session = release.execute("SELECT session_id, admin_id, credential_id FROM broker_operator_sessions")
        assert session.fetchall() == [(None, None, None)]
        for table in EVENTS:
            changed = release.execute(
                f"UPDATE {table} SET status = 'approved', approved_by = 'operator' WHERE status = 'pending'"
            )
            assert changed.rowcount == 2
            assert release.execute(
                f"SELECT DISTINCT approved_admin_id, approved_passkey FROM {table}"
            ).fetchall() == [(None, None)]


#: The status before and after step 12, with the other columns of the row. NOW is the time of the upgrade.
NOW = 10_000
PVE_ROWS = {
    "pending-ended": ({"status": "pending", "expires_at": NOW - 1}, "expired"),
    "pending-last-second": ({"status": "pending", "expires_at": NOW}, "pending"),
    "approved-ended": ({"status": "approved", "expires_at": NOW - 1}, "expired"),
    "approved-no-flag": ({"status": "approved", "expires_at": NOW - 1, "certificate_fetched": None}, "expired"),
    "approved-waits": ({"status": "approved", "expires_at": NOW}, "approved"),
    "approved-picked-up": ({"status": "approved", "expires_at": NOW - 1, "certificate_fetched": 1}, "approved"),
    "denied": ({"status": "denied", "expires_at": NOW - 1}, "denied"),
    "cancelled": ({"status": "cancelled", "expires_at": NOW - 1}, "cancelled"),
    "expired": ({"status": "expired", "expires_at": NOW - 1}, "expired"),
}
UNIFI_ROWS = {
    "pending-ended": ({"status": "pending", "expires_at": NOW}, "expired"),
    "pending-waits": ({"status": "pending", "expires_at": NOW + 1}, "pending"),
    "approved-ended": ({"status": "approved", "expires_at": NOW}, "expired"),
    "approved-waits": ({"status": "approved", "expires_at": NOW + 1}, "approved"),
    "approved-claimed": ({"status": "approved", "expires_at": NOW - 1, "claimed_at": 1}, "approved"),
    "denied": ({"status": "denied", "expires_at": NOW - 1}, "denied"),
    "expired": ({"status": "expired", "expires_at": NOW - 1}, "expired"),
}
OLD_ROWS = {"broker_requests": PVE_ROWS, "unifi_broker_requests": UNIFI_ROWS}


def _add_requests(path: Path, rows_of: dict) -> None:
    with closing(sqlite3.connect(path)) as connection, connection:
        for table, rows in rows_of.items():
            columns = connection.execute(f"PRAGMA table_info({table})").fetchall()
            required = {name: 1 if kind == "INTEGER" else name for _, name, kind, notnull, _, key in columns
                        if notnull or key}
            for request_id, (given, _) in rows.items():
                values = required | given | {"request_id": request_id}
                connection.execute(
                    f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
                    tuple(values.values()),
                )


@pytest.mark.parametrize("number", range(1, 12))
def test_upgrade_stores_the_expiry_of_old_requests_with_one_event(tmp_path, monkeypatch, number) -> None:
    monkeypatch.setattr(migrations.time, "time", lambda: float(NOW))
    path = _create(tmp_path / "broker.sqlite3", f"step-{number}", number)
    _add_requests(path, OLD_ROWS)
    with closing(BrokerStore(path)) as store:
        migrate(store)
        for table, rows in OLD_ROWS.items():
            stored = dict(store.connection.execute(f"SELECT request_id, status FROM {table}").fetchall())
            assert stored == {request_id: after for request_id, (_, after) in rows.items()}
        events = [tuple(row) for row in store.connection.execute(
            "SELECT created_at, request_id, event, summary FROM broker_audit_events")]
        summary = "stored the expiry of 3 PVE and 2 UniFi request(s) that ended before the upgrade"
        assert events == [(NOW, "request-expiry", "request_expired", summary)]
        assert event_totals(store) == {"request_expired": 1}
        # The first maintenance run finds nothing, so that no alert fires for an old approval.
        assert store.expire_requests(NOW) is False
        assert request_expiry_job(store)(NOW) is False
        assert store.connection.execute("SELECT COUNT(*) FROM broker_audit_events").fetchone()[0] == 1


def test_upgrade_without_an_old_request_writes_no_event(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(migrations.time, "time", lambda: 999.0)
    path = _create(tmp_path / "broker.sqlite3", "step-11", 11)
    _fill(path)
    with closing(Store(path)) as store:
        before = store.connection.execute("SELECT COUNT(*) FROM broker_audit_events").fetchone()[0]
        migrate(store)
        assert store.connection.execute("SELECT COUNT(*) FROM broker_audit_events").fetchone()[0] == before


#: The claims before step 13, and whether each one is a case at the upgrade.
UNCERTAIN = '{"code":"TIMEOUT","observed_policy_id":null,"state":"uncertain"}'
CLAIMS = {
    "ended": ({"claimed_at": NOW - 90, "expires_at": NOW}, True),
    "ended-before-its-deadline": ({"claimed_at": NOW - 90, "expires_at": NOW + 200}, True),
    "active": ({"claimed_at": NOW - 89, "expires_at": NOW + 1}, False),
    "uncertain": ({"claimed_at": NOW - 5, "expires_at": NOW + 85, "result": UNCERTAIN}, True),
    "succeeded": ({"claimed_at": 1, "expires_at": 91, "result": UNCERTAIN.replace("uncertain", "succeeded")}, False),
    "not-claimed": ({"status": "denied", "expires_at": 1}, False),
}


@pytest.mark.parametrize("number", range(1, 13))
def test_upgrade_opens_the_unknown_outcomes_without_an_event(tmp_path, monkeypatch, number) -> None:
    monkeypatch.setattr(migrations.time, "time", lambda: float(NOW))
    path = _create(tmp_path / "broker.sqlite3", f"step-{number}", number)
    rows = {name: ({"status": "approved"} | given, case) for name, (given, case) in CLAIMS.items()}
    _add_requests(path, {"unifi_broker_requests": rows})
    with closing(BrokerStore(path)) as store:
        migrate(store)
        opened = store.connection.execute("SELECT request_id, outcome_unknown_at FROM unifi_broker_requests")
        assert dict(opened.fetchall()) == {name: NOW if case else None for name, (_, case) in CLAIMS.items()}
        # Nor does the first maintenance run write an event for them.
        assert unknown_outcome_job(store)(NOW) is False
        assert store.connection.execute("SELECT COUNT(*) FROM broker_audit_events").fetchone()[0] == 0


#: The PVE requests with a certificate before step 14, and whether each one is a case. Step 7 added the reports.
ANNOUNCED = {"report_expected": 1, "expires_at": NOW - 90_000}
REPORTS = {
    "missing": (ANNOUNCED, True),
    "can-arrive": (ANNOUNCED | {"expires_at": NOW - 89_999}, False),
    "not-announced": ({"expires_at": NOW - 90_000}, False),
    "uncertain": ({"result_state": "uncertain", "expires_at": NOW}, True),
    "succeeded": (ANNOUNCED | {"result_state": "succeeded"}, False),
}


@pytest.mark.parametrize("number", range(1, 14))
def test_upgrade_opens_the_unknown_pve_outcomes_without_an_event(tmp_path, monkeypatch, number) -> None:
    monkeypatch.setattr(migrations.time, "time", lambda: float(NOW))
    path = _create(tmp_path / "broker.sqlite3", f"step-{number}", number)
    fetched = {"status": "approved", "certificate_fetched": 1}
    rows = {name: (fetched | given, case) for name, (given, case) in REPORTS.items() if number >= 7 or len(given) == 1}
    _add_requests(path, {"broker_requests": rows})
    with closing(BrokerStore(path)) as store:
        migrate(store)
        opened = store.connection.execute("SELECT request_id, outcome_unknown_at FROM broker_requests")
        assert dict(opened.fetchall()) == {name: NOW if case else None for name, (_, case) in rows.items()}
        assert missing_report_job(store)(NOW) is False
        assert store.connection.execute("SELECT COUNT(*) FROM broker_audit_events").fetchone()[0] == 0


def test_release_0_7_0_claims_reports_and_deletes_on_the_new_schema(tmp_path) -> None:
    """These are the statements of that release. Its case is open only after the next upgrade."""
    path = _create(tmp_path / "broker.sqlite3", "step-1")
    waiting = {name: ({"status": "approved", "expires_at": 2**40}, None) for name in ("claimed", "uncertain", "old")}
    _add_requests(path, {"unifi_broker_requests": waiting})
    with closing(Store(path)) as store:
        migrate(store)
    with closing(sqlite3.connect(path)) as release, release:
        old_index = re.search(r"idx_unifi_prune_terminal ON .+;", (SCHEMAS / "step-1.sql").read_text(encoding="utf-8"))
        release.execute(f"CREATE INDEX IF NOT EXISTS {old_index[0]}")
        claim = "UPDATE unifi_broker_requests SET claimed_at = ?, claimed_by = ?, expires_at = ? WHERE request_id = ?"
        for name, claimed_at in (("claimed", 10), ("uncertain", NOW), ("old", 10)):
            release.execute(claim, (claimed_at, "executor-example", claimed_at + 90, name))
        for name in ("uncertain", "old"):
            release.execute("UPDATE unifi_broker_requests SET result = ? WHERE request_id = ?", (UNCERTAIN, name))
        # As if the newer release had opened this case before the return.
        release.execute("UPDATE unifi_broker_requests SET outcome_unknown_at = 100 WHERE request_id = 'old'")
        deleted = release.execute(
            "SELECT request_id FROM unifi_broker_requests WHERE claimed_at IS NOT NULL AND result IS NOT NULL "
            "AND claimed_at <= ? AND expires_at <= ? ORDER BY claimed_at, expires_at, request_id LIMIT ?",
            (NOW - 90, NOW, 100),
        ).fetchall()
        assert deleted == [("old",)]
        release.execute("DELETE FROM unifi_broker_requests WHERE request_id = 'old'")
    with closing(BrokerStore(path)) as store:
        migrate(store)
        unknown_outcome_job(store)(NOW)
        assert event_totals(store)["unifi_execution_uncertain"] == 2

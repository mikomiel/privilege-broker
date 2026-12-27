"""The host command finds work in progress and copies the database, and changes nothing."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

import pytest
from test_core_migrations import LAST, SCHEMAS, UNNUMBERED, _create, _fill

from privilege_broker.core import state_command
from privilege_broker.core.migrations import migrate
from privilege_broker.core.state_command import in_progress, main
from privilege_broker.core.store import Store

NOW = 1_000_000


@pytest.fixture
def path(tmp_path):
    path = tmp_path / "broker.sqlite3"
    with closing(Store(path)) as store:
        migrate(store)
    return path


def _add(connection: sqlite3.Connection, table: str, **values) -> None:
    """Insert one request; each other required column gets a value without a meaning."""
    for row in connection.execute(f"PRAGMA table_info({table})").fetchall():
        _, name, kind, required, _, key = row
        if required or key:
            values.setdefault(name, 1 if kind == "INTEGER" else f"demo-{os.urandom(8).hex()}")
    marks = ", ".join("?" * len(values))
    connection.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({marks})", tuple(values.values()))


def _store(path: Path, table: str, **values) -> None:
    with closing(sqlite3.connect(path)) as connection, connection:
        _add(connection, table, **values)


def _dump(path: Path) -> list[str]:
    with closing(sqlite3.connect(path)) as connection:
        return [*connection.iterdump(), str(connection.execute("PRAGMA user_version").fetchone()[0])]


def _copy(path: Path, capfdbinary) -> Path:
    """Run ``backup`` and return its output as a file."""
    assert main(["backup", "--database", str(path)]) == 0
    captured = capfdbinary.readouterr()
    assert captured.err == b""
    copy = path.with_name("copy.sqlite3")
    copy.write_bytes(captured.out)
    return copy


def _refused(path: Path, capfdbinary, command: str) -> str:
    assert main([command, "--database", str(path)]) == 1
    captured = capfdbinary.readouterr()
    assert captured.out == b""
    return captured.err.decode()


#: One request, and whether it counts one second before, at and after its deadline.
PVE_STATES = {
    "pending": ({"status": "pending"}, (1, 1, 0)),
    "approved": ({"status": "approved"}, (1, 1, 0)),
    "picked_up": ({"status": "approved", "certificate_fetched": 1}, (0, 0, 0)),
    **{status: ({"status": status}, (0, 0, 0)) for status in ("denied", "cancelled", "expired")},
}
UNIFI_STATES = {
    "pending": ({"status": "pending"}, (1, 0, 0)),
    "approved": ({"status": "approved"}, (1, 0, 0)),
    "claimed": ({"status": "approved", "claimed_at": NOW - 90}, (1, 0, 0)),
    "with_result": ({"status": "approved", "claimed_at": NOW - 90, "result": "{}"}, (0, 0, 0)),
    **{status: ({"status": status}, (0, 0, 0)) for status in ("denied", "expired")},
}


@pytest.mark.parametrize(
    ("table", "values", "counts"),
    [
        pytest.param(table, values, counts, id=f"{provider}-{name}")
        for provider, table, states in (
            ("pve", "broker_requests", PVE_STATES),
            ("unifi", "unifi_broker_requests", UNIFI_STATES),
        )
        for name, (values, counts) in states.items()
    ],
)
def test_each_state_counts_only_until_its_deadline(path, table, values, counts) -> None:
    _store(path, table, expires_at=NOW, **values)
    for now, expected in zip((NOW - 1, NOW, NOW + 1), counts, strict=True):
        pair = (expected, 0) if table == "broker_requests" else (0, expected)
        assert in_progress(path, now) == pair, now


def test_claim_without_a_result_ends_with_its_grant(path) -> None:
    # An earlier release kept a deadline that is later than the end of the grant.
    _store(path, "unifi_broker_requests", status="approved", claimed_at=NOW - 90, expires_at=NOW + 3600)
    assert in_progress(path, NOW - 1) == (0, 1)
    assert in_progress(path, NOW) == (0, 0)


@pytest.mark.parametrize(
    ("table", "status"),
    [(None, 0), ("broker_requests", 3), ("unifi_broker_requests", 3)],
)
def test_status_of_in_progress(path, capfd, table, status) -> None:
    now = int(time.time())
    _store(path, "broker_requests", status="pending", expires_at=now - 10)
    if table:
        _store(path, table, status="pending", expires_at=now + 300)
    before = _dump(path)
    assert main(["in-progress", "--database", str(path)]) == status
    counts = f"{int(table == 'broker_requests')} PVE, {int(table == 'unifi_broker_requests')} UniFi"
    assert capfd.readouterr() == (f"in progress: {counts}\n", "")
    # The service writes the expiry; this command does not.
    assert _dump(path) == before


@pytest.mark.parametrize(
    ("schema", "number"),
    [*((name, 0) for name in UNNUMBERED), *((f"step-{number}", number) for number in range(1, LAST + 1))],
)
def test_database_of_each_release(tmp_path, capfdbinary, schema, number) -> None:
    path = _create(tmp_path / "broker.sqlite3", schema, number)
    _fill(path)
    before = _dump(path)
    unifi = 4 if "unifi_broker_requests" in (SCHEMAS / f"{schema}.sql").read_text() else 0
    assert in_progress(path, 900) == (4, unifi)
    assert in_progress(path, 2000) == (0, 0)
    assert _dump(_copy(path, capfdbinary)) == before
    assert _dump(path) == before


def test_changes_that_are_only_in_the_wal_file_and_a_held_write_lock(path, tmp_path, capfdbinary) -> None:
    with closing(Store(path)) as service:
        service.connection.execute("PRAGMA wal_autocheckpoint = 0")
        _add(service.connection, "broker_requests", request_id="in-wal", status="pending", expires_at=NOW)
        main_file = tmp_path / "main-file-only.sqlite3"
        main_file.write_bytes(path.read_bytes())
        assert in_progress(main_file, NOW) == (0, 0)
        with service.transaction():
            _add(service.connection, "broker_requests", request_id="open", status="pending", expires_at=NOW)
            assert in_progress(path, NOW) == (1, 0)
            copy = _copy(path, capfdbinary)
    with closing(sqlite3.connect(copy)) as connection:
        assert connection.execute("SELECT request_id FROM broker_requests").fetchall() == [("in-wal",)]


def test_backup_writes_the_rest_after_a_short_write(path, capfdbinary, monkeypatch) -> None:
    write = os.write
    monkeypatch.setattr(state_command.os, "write", lambda fd, data: write(fd, data[:1000]))
    assert _dump(_copy(path, capfdbinary)) == _dump(path)


def test_damaged_database_gives_no_copy(path, capfdbinary) -> None:
    _store(path, "broker_requests", request_id="demo-marker", status="denied", expires_at=NOW)
    # Change one of the copies of the key, so that the table and an index do not agree.
    # SQLite reads and copies the pages without an error; only the integrity check finds it.
    path.write_bytes(path.read_bytes().replace(b"demo-marker", b"demo-markex", 1))
    assert "damaged" in _refused(path, capfdbinary, "backup")


@pytest.mark.parametrize("command", ["in-progress", "backup"])
@pytest.mark.parametrize(
    ("content", "problem"),
    [
        (None, "--database cannot be used"),
        (b"", "not a database of the broker"),
        (b"not a database" * 100, "file is not a database"),
    ],
)
def test_file_that_is_no_database_of_the_broker_is_refused(tmp_path, capfdbinary, command, content, problem) -> None:
    path = tmp_path / "broker.sqlite3"
    if content is not None:
        path.write_bytes(content)
    assert problem in _refused(path, capfdbinary, command)
    assert path.exists() == (content is not None)


@pytest.mark.parametrize("command", ["in-progress", "backup"])
def test_newer_release_and_another_account_are_refused(path, monkeypatch, capfdbinary, command) -> None:
    owner = path.stat().st_uid
    with monkeypatch.context() as patch:
        patch.setattr(state_command.os, "geteuid", lambda: owner + 1)
        patch.setattr(state_command, "open_read_only", pytest.fail)
        assert f"runs as user ID {owner + 1}" in _refused(path, capfdbinary, command)
    with closing(sqlite3.connect(path)) as connection:
        connection.execute(f"PRAGMA user_version = {LAST + 1}")
    assert f"schema number {LAST + 1}" in _refused(path, capfdbinary, command)


def _run(path: Path, *prefix: str, **options) -> subprocess.CompletedProcess:
    command = [*prefix, sys.executable, "-m", "privilege_broker.core.state_command", "backup", "--database", str(path)]
    return subprocess.run(command, stderr=subprocess.PIPE, text=True, timeout=60, check=False, **options)


def test_output_without_a_reader_is_a_failure(path) -> None:
    reader, writer = os.pipe()
    os.close(reader)
    with open(writer, "wb") as output:
        result = _run(path, stdout=output)
    assert (result.returncode, result.stderr) == (1, "privilege-broker-state: the copy is not complete: Broken pipe\n")


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full")
def test_full_disk_is_a_failure(path) -> None:
    with open("/dev/full", "wb") as output:
        result = _run(path, stdout=output)
    assert result.returncode == 1
    assert "the copy is not complete: No space left" in result.stderr


def test_closed_standard_output_is_a_failure(path) -> None:
    result = _run(path, "sh", "-c", 'exec "$@" >&-', "sh")
    assert (result.returncode, result.stderr) == (1, "privilege-broker-state: the standard output is closed\n")


@pytest.mark.parametrize("number", [0, LAST - 1, LAST, LAST + 1])
def test_schema_shows_both_numbers_also_of_a_newer_release(path, capfd, number) -> None:
    with closing(sqlite3.connect(path)) as connection:
        connection.execute(f"PRAGMA user_version = {number}")
    before = _dump(path)
    assert main(["schema", "--database", str(path)]) == 0
    assert capfd.readouterr() == (f'{{"database": {number}, "release": {LAST}}}\n', "")
    assert _dump(path) == before


def test_schema_refuses_a_file_that_is_no_database_of_the_broker(tmp_path, capfdbinary) -> None:
    (tmp_path / "broker.sqlite3").touch()
    assert "not a database of the broker" in _refused(tmp_path / "broker.sqlite3", capfdbinary, "schema")

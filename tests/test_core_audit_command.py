"""The audit export: complete files, one history and no effect on the service."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shutil
import sqlite3
import time
from pathlib import Path

import pytest

from privilege_broker.core import audit_command
from privilege_broker.core.audit import MINIMUM_RETENTION_SECONDS, append_event, retention_job
from privilege_broker.core.audit_command import main
from privilege_broker.core.migrations import STEPS, migrate
from privilege_broker.core.store import Store


@pytest.fixture
def database(tmp_path: Path) -> Path:
    return tmp_path / "state" / "broker.sqlite3"


@pytest.fixture
def service(database: Path):
    """The open store of a service that runs, with three audit rows."""
    store = Store(database)
    migrate(store)
    _append(store, 3)
    yield store
    store.close()


@pytest.fixture
def copy(tmp_path: Path) -> Path:
    directory = tmp_path / "copy"
    directory.mkdir(mode=0o700)
    return directory


def _append(store: Store, count: int, summary: str = "synthetic zażółć\n") -> None:
    for _ in range(count):
        append_event(store, "synthetic-request", "request_created", summary, 1_000)


def _delete(store: Store, condition: str) -> None:
    store.connection.execute(f"DELETE FROM broker_audit_events WHERE {condition}")


def _run(database: Path, copy: Path) -> int:
    return main(["export", "--database", str(database), "--directory", str(copy)])


def _files(copy: Path) -> list[str]:
    return sorted(path.name for path in copy.iterdir())


def _ids(copy: Path) -> list[int]:
    rows = [json.loads(line) for name in _files(copy) for line in (copy / name).read_text().splitlines()[1:-1]]
    return [row["event_id"] for row in rows]


def _header(copy: Path, number: int = -1) -> dict:
    return json.loads((copy / _files(copy)[number]).read_text().splitlines()[0])


def test_the_first_run_writes_one_private_file_with_all_rows(service: Store, database: Path, copy: Path) -> None:
    assert _run(database, copy) == 0
    assert _files(copy) == ["audit-000000000001-000000000003.jsonl"]
    path = copy / _files(copy)[0]
    assert path.stat().st_mode & 0o777 == 0o600
    header, *rows, end = path.read_bytes().splitlines(keepends=True)
    assert json.loads(header) == {"format": "privilege-broker-audit/1", "first_id": 1, "last_id": 3, "missing": []}
    stored = service.connection.execute("SELECT * FROM broker_audit_events ORDER BY event_id").fetchall()
    assert [json.loads(row) for row in rows] == [dict(row) for row in stored]
    assert json.loads(end) == {"rows": 3, "sha256": hashlib.sha256(header + b"".join(rows)).hexdigest()}


def test_the_first_run_records_the_rows_before_the_oldest_one(service: Store, database: Path, copy: Path) -> None:
    _delete(service, "event_id < 3")
    assert _run(database, copy) == 3
    assert (_header(copy)["first_id"], _header(copy)["missing"], _ids(copy)) == (1, [[1, 2]], [3])
    assert _run(database, copy) == 0


def test_a_later_run_writes_only_new_rows(service: Store, database: Path, copy: Path) -> None:
    assert _run(database, copy) == 0
    assert _run(database, copy) == 0
    assert len(_files(copy)) == 1
    _append(service, 2)
    assert _run(database, copy) == 0
    assert len(_files(copy)) == 2
    assert _ids(copy) == [1, 2, 3, 4, 5]


@pytest.mark.parametrize("operation", ["fsync", "rename"])
def test_a_run_that_stops_early_leaves_no_final_file(
    service: Store, database: Path, copy: Path, operation: str, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(audit_command.os, operation, fail)
        assert _run(database, copy) == 1
    assert capsys.readouterr().err.endswith("the directory cannot be used: No space left on device\n")
    assert _files(copy) == ["export.tmp"]
    assert _run(database, copy) == 0
    assert _files(copy) == ["audit-000000000001-000000000003.jsonl"]


def test_a_left_temporary_link_is_removed_and_not_followed(
    service: Store, database: Path, copy: Path, tmp_path: Path
) -> None:
    other = tmp_path / "other"
    other.write_text("unchanged")
    (copy / "export.tmp").symlink_to(other)
    assert _run(database, copy) == 0
    assert other.read_text() == "unchanged"
    assert _ids(copy) == [1, 2, 3]


def test_a_second_run_at_the_same_time_is_refused(service: Store, database: Path, copy: Path, capsys) -> None:
    holder = os.open(copy, os.O_RDONLY)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        assert _run(database, copy) == 1
    finally:
        os.close(holder)
    assert "another run uses the directory" in capsys.readouterr().err
    assert _files(copy) == []
    assert _run(database, copy) == 0


def test_a_gap_is_recorded_and_reported_once(service: Store, database: Path, copy: Path, capsys) -> None:
    assert _run(database, copy) == 0
    _append(service, 5)
    _delete(service, "event_id IN (3, 4, 5, 7)")
    assert _run(database, copy) == 3
    assert "3 rows were deleted before this export" in capsys.readouterr().err
    header = _header(copy)
    assert (header["first_id"], header["last_id"], header["missing"]) == (4, 8, [[4, 5], [7, 7]])
    assert _run(database, copy) == 0
    _append(service, 1)
    assert _run(database, copy) == 0
    assert _header(copy)["missing"] == []
    assert _ids(copy) == [1, 2, 3, 6, 8, 9]


@pytest.mark.parametrize(
    ("deleted", "exported"),
    [("event_id = 6", [1, 2, 3, 4, 5]), ("event_id > 4", [1, 2, 3, 4]), ("event_id > 3", [1, 2, 3])],
)
def test_deleted_newest_rows_are_reported_until_a_file_records_them(
    service: Store, database: Path, copy: Path, deleted: str, exported: list[int], capsys
) -> None:
    assert _run(database, copy) == 0
    _append(service, 3)
    _delete(service, deleted)
    missing = [len(exported) + 1, 6]
    for _ in range(2):
        assert _run(database, copy) == 3
        assert f"rows {missing[0]}-6 were deleted before this export" in capsys.readouterr().err
        assert _ids(copy) == exported
    _append(service, 1)
    assert _run(database, copy) == 3
    assert _header(copy)["missing"] == [missing]
    assert _run(database, copy) == 0
    assert _ids(copy) == [*exported, 7]


def test_a_first_run_without_any_row_left_reports_them(service: Store, database: Path, copy: Path, capsys) -> None:
    _delete(service, "event_id > 0")
    assert _run(database, copy) == 3
    assert "rows 1-3 were deleted" in capsys.readouterr().err
    assert _files(copy) == []


def test_a_row_that_comes_after_the_read_of_the_sequence_is_no_finding(
    service: Store, database: Path, copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    highest_used_id = audit_command._highest_used_id

    def read_then_append(connection: sqlite3.Connection) -> int:
        number = highest_used_id(connection)
        _append(service, 1)
        return number

    monkeypatch.setattr(audit_command, "_highest_used_id", read_then_append)
    assert _run(database, copy) == 0
    assert _ids(copy) == [1, 2, 3, 4]


@pytest.mark.parametrize(
    "change",
    [
        pytest.param("UPDATE broker_audit_events SET summary = 'other' WHERE event_id = 1", id="a changed row"),
        pytest.param("DELETE FROM broker_audit_events WHERE event_id = 3", id="a smaller sequence"),
    ],
)
def test_another_history_is_refused(service: Store, database: Path, copy: Path, change: str, capsys) -> None:
    assert _run(database, copy) == 0
    service.connection.execute(change)
    if change.startswith("DELETE"):
        service.connection.execute("UPDATE sqlite_sequence SET seq = 2 WHERE name = 'broker_audit_events'")
    before = _files(copy)
    assert _run(database, copy) == 1
    assert "keep this directory and start a new one" in capsys.readouterr().err
    assert _files(copy) == before


def test_a_restored_backup_that_grew_past_the_copy_is_refused(
    service: Store, database: Path, copy: Path, tmp_path: Path
) -> None:
    backup = tmp_path / "backup" / "broker.sqlite3"
    backup.parent.mkdir()
    with sqlite3.connect(backup) as target:
        service.connection.backup(target)
    target.close()
    _append(service, 2)
    assert _run(database, copy) == 0
    restored = Store(backup)
    _append(restored, 4, "after the restore")
    # Only a comparison of every row finds this: the last exported row is gone.
    _delete(restored, "event_id = 5")
    try:
        assert _run(backup, copy) == 1
    finally:
        restored.close()
    assert len(_files(copy)) == 1


def test_a_copy_without_a_row_in_the_database_is_refused(service: Store, database: Path, copy: Path, capsys) -> None:
    assert _run(database, copy) == 0
    _append(service, 1)
    _delete(service, "event_id <= 3")
    assert _run(database, copy) == 1
    assert "keep this directory and start a new one" in capsys.readouterr().err
    assert _ids(copy) == [1, 2, 3]


@pytest.mark.parametrize("damage", ["cut", "changed", "renamed", "empty"])
def test_a_damaged_last_file_stops_the_export(
    service: Store, database: Path, copy: Path, damage: str, capsys
) -> None:
    assert _run(database, copy) == 0
    path = copy / _files(copy)[0]
    content = path.read_bytes()
    if damage == "cut":
        path.write_bytes(content[: content.rindex(b"{")])
    elif damage == "changed":
        path.write_bytes(content.replace(b"request_created", b"request_approved", 1))
    elif damage == "renamed":
        path.rename(copy / "audit-000000000001-000000000002.jsonl")
    else:
        path.write_bytes(b"")
    before = _files(copy)
    _append(service, 1)
    assert _run(database, copy) == 1
    assert "is damaged" in capsys.readouterr().err
    assert _files(copy) == before


def test_the_service_writes_during_a_run(
    service: Store, database: Path, copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit_command, "ROWS_PER_FILE", 2)
    write_file = audit_command._write_file
    checkpoints = []

    def write_while_the_service_works(*args: object) -> None:
        if len(checkpoints) < 2:
            _append(service, 1)
        # An open read of the export would make this checkpoint busy.
        checkpoints.append(service.connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0])
        write_file(*args)

    service.connection.execute("PRAGMA busy_timeout = 0")
    monkeypatch.setattr(audit_command, "_write_file", write_while_the_service_works)
    assert _run(database, copy) == 0
    assert checkpoints == [0, 0, 0]
    assert _ids(copy) == [1, 2, 3, 4, 5]


def test_an_open_decision_does_not_stop_a_run_and_is_not_copied(service: Store, database: Path, copy: Path) -> None:
    with service.transaction():
        _append(service, 1)
        assert _run(database, copy) == 0
        assert _ids(copy) == [1, 2, 3]
    assert _run(database, copy) == 0
    assert _ids(copy) == [1, 2, 3, 4]


def test_a_run_does_not_write_the_database(service: Store, database: Path, copy: Path) -> None:
    def content() -> list[bytes]:
        return [database.read_bytes(), database.with_name(f"{database.name}-wal").read_bytes()]

    before = content()
    assert _run(database, copy) == 0
    assert content() == before


def test_a_stopped_service_starts_again_after_a_run(service: Store, database: Path, copy: Path) -> None:
    service.close()
    assert _run(database, copy) == 0
    again = Store(database)
    _append(again, 1)
    again.close()
    assert _run(database, copy) == 0
    assert _ids(copy) == [1, 2, 3, 4]


@pytest.mark.parametrize("mode", [0o750, 0o705, 0o770, 0o701])
def test_a_directory_with_access_for_others_is_refused(
    service: Store, database: Path, copy: Path, mode: int, capsys
) -> None:
    copy.chmod(mode)
    assert _run(database, copy) == 1
    assert "mode 0700" in capsys.readouterr().err
    assert _files(copy) == []


def test_a_directory_of_another_account_is_refused(
    service: Store, database: Path, copy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit_command.os, "geteuid", lambda: copy.stat().st_uid + 1)
    assert _run(database, copy) == 1
    assert _files(copy) == []


@pytest.mark.parametrize("missing", ["database", "directory"])
def test_a_missing_path_is_not_created(service: Store, database: Path, copy: Path, missing: str) -> None:
    paths = {"database": database, "directory": copy}
    paths[missing] = paths[missing].with_name("absent")
    assert _run(paths["database"], paths["directory"]) == 1
    assert not paths[missing].exists()
    assert _files(copy) == []


@pytest.mark.parametrize("number", [0, len(STEPS) + 1])
def test_an_unknown_schema_number_is_refused(
    service: Store, database: Path, copy: Path, number: int, capsys
) -> None:
    service.connection.execute(f"PRAGMA user_version = {number}")
    assert _run(database, copy) == 1
    assert f"schema number {number}" in capsys.readouterr().err
    assert _files(copy) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="file modes do not limit root")
@pytest.mark.parametrize(("mode", "running", "status"), [(0o500, True, 0), (0o500, False, 1), (0o000, True, 1)])
def test_an_account_without_write_access_to_the_database_directory(
    service: Store, database: Path, copy: Path, mode: int, running: bool, status: int
) -> None:
    if not running:
        service.close()
    database.parent.chmod(mode)
    try:
        assert _run(database, copy) == status
    finally:
        database.parent.chmod(0o700)
    assert len(_files(copy)) == (status == 0)


def test_the_path_of_the_database_is_not_read_as_options(service: Store, copy: Path, tmp_path: Path) -> None:
    service.close()
    odd = tmp_path / "state?mode=rwc#%41"
    shutil.move(service.directory, odd)
    assert _run(odd / "broker.sqlite3", copy) == 0
    assert _ids(copy) == [1, 2, 3]


def _verify(database: Path, copy: Path) -> int:
    return main(["verify", "--database", str(database), "--directory", str(copy)])


def test_verify_accepts_an_equal_copy_and_prints_a_recorded_gap(
    service: Store, database: Path, copy: Path, capsys
) -> None:
    assert _verify(database, copy) == 1
    assert _run(database, copy) == 0
    _append(service, 3)
    _delete(service, "event_id = 5")
    assert _run(database, copy) == 3
    assert _verify(database, copy) == 0
    output = capsys.readouterr().out
    assert "rows 5-5 were deleted before the export" in output
    assert output.endswith("compared 5 rows of 2 files, IDs 1-6\n")


def test_verify_and_export_accept_what_the_retention_deleted(
    service: Store, database: Path, copy: Path, capsys
) -> None:
    append_event(service, "synthetic-operator", "passkey_enrolled", "synthetic", 1_000)
    _append(service, 2)
    assert _run(database, copy) == 0
    retention_job(service, MINIMUM_RETENTION_SECONDS)(int(time.time()))
    capsys.readouterr()
    assert _verify(database, copy) == 0
    assert "FOUND" not in capsys.readouterr().out
    assert _run(database, copy) == 0
    assert _ids(copy) == [1, 2, 3, 4, 5, 6, 7]


def test_export_continues_after_retention_in_a_quiet_time(service: Store, database: Path, copy: Path) -> None:
    """All rows of the newest file are old, and nothing but the retention writes a row."""
    assert _run(database, copy) == 0
    job = retention_job(service, MINIMUM_RETENTION_SECONDS)
    now = int(time.time())
    for _ in range(2):
        job(now)
    assert _run(database, copy) == 0
    # A whole limit later, the event of the retention lets the last row of the first file go.
    job(now + MINIMUM_RETENTION_SECONDS + 1)
    assert _run(database, copy) == 0
    assert [row[0] for row in service.connection.execute("SELECT event_id FROM broker_audit_events")] == [4, 5]


def test_verify_reports_changed_and_missing_rows(service: Store, database: Path, copy: Path, capsys) -> None:
    append_event(service, "synthetic-operator", "passkey_enrolled", "synthetic", 1_000)
    append_event(service, "synthetic-request", "request_created", "synthetic", int(time.time()))
    append_event(service, "synthetic-operator", "passkey_adopted", "synthetic", int(time.time()))
    assert _run(database, copy) == 0
    _delete(service, "event_id = 1")  # old enough for retention
    assert _verify(database, copy) == 0
    service.connection.execute("UPDATE broker_audit_events SET summary = 'other' WHERE event_id IN (2, 3)")
    _delete(service, "event_id IN (4, 5, 6)")
    capsys.readouterr()
    assert _verify(database, copy) == 3
    found = [line.split(": ", 1)[1] for line in capsys.readouterr().out.splitlines() if line.startswith("FOUND")]
    assert found == [
        "IDs 4-6",
        "different in the database: 2-3",
        "identity events that are missing in the database: 4, 6",
        "missing in the database, but too young for retention: 5",
    ]


@pytest.mark.parametrize(
    "event",
    [
        "admin_added",
        "admin_recovered",
        "admin_removed",
        "enrollment_bootstrap_completed",
        "passkey_added",
        "passkey_adopted",
        "passkey_enrolled",
        "passkey_revoked",
    ],
)
def test_verify_reports_each_old_identity_event_that_is_missing(
    service: Store, database: Path, copy: Path, event: str, capsys
) -> None:
    append_event(service, "synthetic-operator", event, "synthetic", 1_000)
    _append(service, 1)
    assert _run(database, copy) == 0
    _delete(service, "event_id = 4")
    capsys.readouterr()
    assert _verify(database, copy) == 3
    assert ": identity events that are missing in the database: 4\n" in capsys.readouterr().out


def test_verify_reports_rows_before_the_first_id(service: Store, database: Path, copy: Path, capsys) -> None:
    assert _run(database, copy) == 0
    service.connection.execute(
        "INSERT INTO broker_audit_events (event_id, created_at, request_id, event, summary) "
        "VALUES (0, 1, 'other', 'request_created', ''), (-7, 1, 'other', 'request_created', '')"
    )
    capsys.readouterr()
    assert _verify(database, copy) == 3
    assert capsys.readouterr().out == (
        "FOUND the database has rows with an ID below 1, which the service never writes: 2 rows, lowest ID -7\n"
        "compared 3 rows of 1 files, IDs 1-3\n"
    )


def test_verify_reports_a_damaged_and_a_missing_file(service: Store, database: Path, copy: Path, capsys) -> None:
    for _ in range(3):
        assert _run(database, copy) == 0
        _append(service, 1)
    first, second, _ = _files(copy)
    (copy / first).write_bytes(b"")
    (copy / second).unlink()
    capsys.readouterr()
    assert _verify(database, copy) == 3
    output = capsys.readouterr().out
    assert f"FOUND {first} is damaged" in output
    assert ": IDs 4-4\n" in output and "compared 1 rows of 2 files" in output


def test_verify_reports_a_database_that_ends_before_the_copy(
    service: Store, database: Path, copy: Path, capsys
) -> None:
    append_event(service, "synthetic-operator", "passkey_enrolled", "synthetic", 1_000)
    assert _run(database, copy) == 0
    _delete(service, "event_id = 4")
    service.connection.execute("UPDATE sqlite_sequence SET seq = 3 WHERE name = 'broker_audit_events'")
    capsys.readouterr()
    assert _verify(database, copy) == 3
    assert capsys.readouterr().out == (
        "FOUND the database ends at ID 3, but the copy ends at ID 4\ncompared 3 rows of 1 files, IDs 1-4\n"
    )


@pytest.mark.parametrize("deleted", ["event_id = 6", "event_id > 3", "event_id > 2"])
def test_verify_reports_missing_newest_rows(
    service: Store, database: Path, copy: Path, deleted: str, capsys
) -> None:
    assert _run(database, copy) == 0
    _append(service, 3)
    assert _verify(database, copy) == 0  # Rows that wait for the next export are no finding.
    _delete(service, deleted)
    capsys.readouterr()
    assert _verify(database, copy) == 3
    first = {"event_id = 6": 6, "event_id > 3": 4, "event_id > 2": 3}[deleted]
    assert capsys.readouterr().out == (
        f"FOUND the newest rows are missing in the database: IDs {first}-6\ncompared 3 rows of 1 files, IDs 1-3\n"
    )


def test_verify_reports_a_database_without_a_common_row(service: Store, database: Path, copy: Path, capsys) -> None:
    assert _run(database, copy) == 0
    _append(service, 1)
    _delete(service, "event_id < 4")  # old enough for retention
    capsys.readouterr()
    assert _verify(database, copy) == 3
    assert "FOUND no row of the files is in the database" in capsys.readouterr().out


def test_verify_reports_files_with_the_same_ids(
    service: Store, database: Path, copy: Path, tmp_path: Path, monkeypatch, capsys
) -> None:
    _append(service, 1)
    assert _run(database, copy) == 0
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    monkeypatch.setattr(audit_command, "ROWS_PER_FILE", 2)
    assert _run(database, other) == 0
    (name,), short = _files(copy), _files(other)[0]
    (copy / short).write_bytes((other / short).read_bytes())
    capsys.readouterr()
    assert _verify(database, copy) == 3
    assert capsys.readouterr().out == (
        f"FOUND {name} has IDs that another file has too\ncompared 6 rows of 2 files, IDs 1-4\n"
    )


def test_verify_reports_a_gap_that_the_header_does_not_record(
    service: Store, database: Path, copy: Path, capsys
) -> None:
    _delete(service, "event_id = 2")
    assert _run(database, copy) == 3
    (name,) = _files(copy)
    header, *rows, end = (copy / name).read_bytes().splitlines(keepends=True)
    content = header.replace(b"[[2,2]]", b"[]") + b"".join(rows)
    assert content != header + b"".join(rows)
    digest = hashlib.sha256(content).hexdigest()
    (copy / name).write_bytes(content + end.replace(json.loads(end)["sha256"].encode(), digest.encode()))
    capsys.readouterr()
    assert _verify(database, copy) == 3
    assert f"FOUND {name} is damaged" in capsys.readouterr().out


def test_verify_reports_a_missing_first_file(service: Store, database: Path, copy: Path, capsys) -> None:
    assert _run(database, copy) == 0
    _append(service, 1)
    assert _run(database, copy) == 0
    first, second = _files(copy)
    (copy / first).unlink()
    capsys.readouterr()
    assert _verify(database, copy) == 3
    assert f"FOUND a file is missing before {second}: IDs 1-3\n" in capsys.readouterr().out


def test_verify_only_reads(service: Store, database: Path, copy: Path) -> None:
    assert _run(database, copy) == 0
    (copy / "export.tmp").write_bytes(b"the start of a file")
    copy.chmod(0o755)  # a copy on another host can have another mode
    before = {name: (copy / name).read_bytes() for name in _files(copy)}
    changes = service.connection.execute("PRAGMA data_version").fetchone()[0]
    assert _verify(database, copy) == 0
    assert {name: (copy / name).read_bytes() for name in _files(copy)} == before
    assert service.connection.execute("PRAGMA data_version").fetchone()[0] == changes

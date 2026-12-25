"""Command that copies new audit rows from the broker database to files, and compares them.

It only reads the database, also while the service runs. Each file needs
one short read, so no transaction stays open while a file is used.
``docs/configuration.md`` describes the files and the status codes.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager, suppress
from pathlib import Path
from typing import Any

from .audit import IDENTITY_EVENTS, MINIMUM_RETENTION_SECONDS
from .migrations import STEPS

FORMAT = "privilege-broker-audit/1"
ROWS_PER_FILE = 10_000

_FILE_NAME = re.compile(r"audit-([0-9]{12,19})-([0-9]{12,19})\.jsonl")
_TEMPORARY = "export.tmp"
_OPEN = os.O_CLOEXEC | os.O_NOFOLLOW

_FAILED = 1
_FOUND = 3


class AuditCommandError(RuntimeError):
    """The command cannot do its work. The message is for the deployer."""


class DamagedFileError(AuditCommandError):
    """A file of the copy is not complete, was changed or has another format."""


def _name(first: int, last: int) -> str:
    return f"audit-{first:012d}-{last:012d}.jsonl"


def _line(value: dict[str, Any]) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode("ascii") + b"\n"


@contextmanager
def _locked_directory(path: Path) -> Iterator[int]:
    """Give one descriptor for all file operations, so a replaced path cannot redirect them."""
    folder = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        status = os.fstat(folder)
        if status.st_uid != os.geteuid() or stat.S_IMODE(status.st_mode) & 0o077:
            raise AuditCommandError("the directory must belong to the account of this command and have mode 0700")
        try:
            fcntl.flock(folder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AuditCommandError("another run uses the directory") from None
        yield folder
    finally:
        os.close(folder)


def _open_database(path: Path) -> sqlite3.Connection:
    """Open read-only. ``Store`` is not used, because it creates the file and sets its mode."""
    connection = sqlite3.connect(f"{path.absolute().as_uri()}?mode=ro", uri=True, isolation_level=None)
    try:
        connection.row_factory = sqlite3.Row
        number = connection.execute("PRAGMA user_version").fetchone()[0]
        if not 1 <= number <= len(STEPS):
            raise AuditCommandError(f"the database has schema number {number}; this release knows 1 to {len(STEPS)}")
    except BaseException:
        connection.close()
        raise
    return connection


def _read_file(folder: int, name: str) -> tuple[dict[str, Any], dict[int, dict[str, Any]]]:
    """Return the header and the rows by ID, or refuse a file that is not complete."""
    with open(os.open(name, os.O_RDONLY | _OPEN, dir_fd=folder), "rb") as file:
        lines = file.readlines()
    try:
        header, *rows, end = (json.loads(line) for line in lines)
        digest = hashlib.sha256(b"".join(lines[:-1])).hexdigest()
        if (
            header["format"] == FORMAT
            and name == _name(header["first_id"], header["last_id"])
            and header["missing"] == _missing_ranges(header["first_id"], rows)
            and end == {"rows": len(rows), "sha256": digest}
        ):
            return header, {row["event_id"]: row for row in rows}
    except (KeyError, TypeError, ValueError):
        pass
    raise DamagedFileError(f"{name} is damaged or has an unknown format")


def _exported_files(folder: int) -> list[tuple[int, int, str]]:
    """Return the first ID, the last ID and the name of each file, in the order of the IDs."""
    names = filter(None, map(_FILE_NAME.fullmatch, os.listdir(folder)))
    return sorted((int(match[1]), int(match[2]), match[0]) for match in names)


def _stored_rows(connection: sqlite3.Connection, first: int, last: int) -> dict[int, dict[str, Any]]:
    rows = connection.execute(
        "SELECT event_id, created_at, request_id, event, summary FROM broker_audit_events "
        "WHERE event_id BETWEEN ? AND ?",
        (first, last),
    ).fetchall()
    return {row["event_id"]: dict(row) for row in rows}


def _highest_used_id(connection: sqlite3.Connection) -> int:
    """Return the highest ID that was ever used, also when its row is deleted."""
    row = connection.execute("SELECT seq FROM sqlite_sequence WHERE name = 'broker_audit_events'").fetchone()
    return 0 if row is None else row["seq"]


def _last_exported(connection: sqlite3.Connection, folder: int) -> int:
    """Return the last ID in the directory, or 0, after a check that the database has the same history."""
    files = _exported_files(folder)
    if not files:
        return 0
    first, last, name = files[-1]
    _, exported = _read_file(folder, name)
    stored = _stored_rows(connection, first, last)
    if (
        not stored
        or _highest_used_id(connection) < last
        or any(exported.get(key) != row for key, row in stored.items())
    ):
        raise AuditCommandError(
            f"the history of {name} is not in the database, for example because a backup was restored; "
            "keep this directory and start a new one"
        )
    return last


def _missing_ranges(first: int, rows: list[Any]) -> list[list[int]]:
    missing = []
    for row in rows:
        if row["event_id"] > first:
            missing.append([first, row["event_id"] - 1])
        first = row["event_id"] + 1
    return missing


def _write_file(folder: int, name: str, lines: list[bytes]) -> None:
    """Give the file its final name only when its content is on the disk."""
    descriptor = os.open(_TEMPORARY, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _OPEN, 0o600, dir_fd=folder)
    with open(descriptor, "wb") as file:
        file.writelines(lines)
        file.flush()
        os.fsync(file.fileno())
    os.rename(_TEMPORARY, name, src_dir_fd=folder, dst_dir_fd=folder)
    os.fsync(folder)


def export(database: Path, directory: Path) -> bool:
    """Copy each row after the last exported one. Return whether rows were missing."""
    found = False
    with _locked_directory(directory) as folder, closing(_open_database(database)) as connection:
        with suppress(FileNotFoundError):
            os.unlink(_TEMPORARY, dir_fd=folder)
        last = _last_exported(connection, folder)
        # Read before the rows: a row that the service adds during this run has a higher ID.
        used = _highest_used_id(connection)
        while rows := connection.execute(
            "SELECT event_id, created_at, request_id, event, summary FROM broker_audit_events "
            "WHERE event_id > ? ORDER BY event_id LIMIT ?",
            (last, ROWS_PER_FILE),
        ).fetchall():
            first = last + 1
            last = rows[-1]["event_id"]
            missing = _missing_ranges(first, rows)
            lines = [_line({"format": FORMAT, "first_id": first, "last_id": last, "missing": missing})]
            lines += [_line(dict(row)) for row in rows]
            lines.append(_line({"rows": len(rows), "sha256": hashlib.sha256(b"".join(lines)).hexdigest()}))
            name = _name(first, last)
            _write_file(folder, name, lines)
            print(f"{name}: {len(rows)} rows")
            if missing:
                found = True
                count = last - first + 1 - len(rows)
                print(f"{name}: {count} rows were deleted before this export; see its first line", file=sys.stderr)
        if last < used:
            found = True
            print(f"rows {last + 1}-{used} were deleted before this export; the next file records it", file=sys.stderr)
    return found


def _ranges(numbers: list[int]) -> str:
    """Show ascending IDs as ``1-3, 7``."""
    ranges: list[list[int]] = []
    for number in numbers:
        if ranges and number == ranges[-1][1] + 1:
            ranges[-1][1] = number
        else:
            ranges.append([number, number])
    return ", ".join(str(first) if first == last else f"{first}-{last}" for first, last in ranges)


def _compare(exported: dict[int, dict[str, Any]], stored: dict[int, dict[str, Any]], now: float) -> Iterator[str]:
    """Report each difference that retention cannot explain."""
    different = sorted(key for key, row in stored.items() if exported.get(key) != row)
    missing = [row for key, row in exported.items() if key not in stored]
    identity = [row["event_id"] for row in missing if row["event"] in IDENTITY_EVENTS]
    young = [
        row["event_id"]
        for row in missing
        if row["event"] not in IDENTITY_EVENTS and row["created_at"] > now - MINIMUM_RETENTION_SECONDS
    ]
    for ids, text in (
        (different, "different in the database"),
        (identity, "identity events that are missing in the database"),
        (young, "missing in the database, but too young for retention"),
    ):
        if ids:
            yield f"{text}: {_ranges(ids)}"


def verify(database: Path, directory: Path) -> bool:
    """Compare all files with the database and print each finding. Return whether there was one."""
    found = False

    def report(finding: str) -> None:
        nonlocal found
        found = True
        print(f"FOUND {finding}")

    # The copy can belong to another account or be read-only, because nothing is written.
    folder = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with closing(_open_database(database)) as connection:
            files = _exported_files(folder)
            if not files:
                raise AuditCommandError("the directory has no exported file")
            expected, compared, common = 1, 0, 0
            used = _highest_used_id(connection)
            newest = connection.execute(
                "SELECT COALESCE(MAX(event_id), 0) FROM broker_audit_events WHERE event_id > 0"
            ).fetchone()[0]
            strange, lowest = connection.execute(
                "SELECT COUNT(*), MIN(event_id) FROM broker_audit_events WHERE event_id < 1"
            ).fetchone()
            if strange:
                report(
                    "the database has rows with an ID below 1, which the service never writes: "
                    f"{strange} rows, lowest ID {lowest}"
                )
            if newest < used:
                report(f"the newest rows are missing in the database: IDs {newest + 1}-{used}")
            for first, last, name in files:
                if first > expected:
                    report(f"a file is missing before {name}: IDs {expected}-{first - 1}")
                elif first < expected:
                    report(f"{name} has IDs that another file has too")
                expected = max(expected, last + 1)
                try:
                    header, exported = _read_file(folder, name)
                except DamagedFileError as exc:
                    report(f"{exc}; its rows are not compared")
                    continue
                for start, end in header["missing"]:
                    print(f"{name}: rows {start}-{end} were deleted before the export")
                # Rows after the end of the database are one finding below, not one for each row.
                known = {key: row for key, row in exported.items() if key <= used}
                stored = _stored_rows(connection, first, last)
                for finding in _compare(known, stored, time.time()):
                    report(f"{name}: {finding}")
                compared += len(known)
                common += len(stored)
            if compared and not common:
                report("no row of the files is in the database, so its history cannot be compared")
            if used < expected - 1:
                report(f"the database ends at ID {used}, but the copy ends at ID {expected - 1}")
    finally:
        os.close(folder)
    print(f"compared {compared} rows of {len(files)} files, IDs {files[0][0]}-{expected - 1}")
    return found


def main(argv: list[str] | None = None) -> int:
    """Return 0 without a finding, 1 when the command cannot do its work, 3 with a finding."""
    parser = argparse.ArgumentParser(
        prog="privilege-broker-audit", description="Copy the audit log of the broker and check the copy."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, action, text in (
        ("export", export, "copy new audit rows to new files"),
        ("verify", verify, "compare the files with the database"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("--database", type=Path, required=True, help="the database of the service; only read")
        command.add_argument("--directory", type=Path, required=True, help="an existing directory for the files")
        command.set_defaults(action=action)
    options = parser.parse_args(argv)
    try:
        return _FOUND if options.action(options.database, options.directory) else 0
    except AuditCommandError as exc:
        message = str(exc)
    except sqlite3.Error as exc:
        message = f"the database cannot be read: {exc}"
    except OSError as exc:
        message = f"the directory cannot be used: {exc.strerror or type(exc).__name__}"
    print(f"privilege-broker-audit: {message}", file=sys.stderr)
    return _FAILED


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

"""Command that copies new audit rows from the broker database to files.

It only reads the database, also while the service runs. Each file comes from
one short read, so no transaction stays open while a file is written.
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
from collections.abc import Iterator
from contextlib import closing, contextmanager, suppress
from pathlib import Path
from typing import Any

from .migrations import STEPS

FORMAT = "privilege-broker-audit/1"
ROWS_PER_FILE = 10_000

_FILE_NAME = re.compile(r"audit-([0-9]{12,19})-([0-9]{12,19})\.jsonl")
_TEMPORARY = "export.tmp"
_OPEN = os.O_CLOEXEC | os.O_NOFOLLOW

_FAILED = 1
_FOUND = 3


class ExportError(RuntimeError):
    """The command cannot do its work. The message is for the deployer."""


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
            raise ExportError("the directory must belong to the account that runs this command and have mode 0700")
        try:
            fcntl.flock(folder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ExportError("another run uses the directory") from None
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
            raise ExportError(f"the database has schema number {number}, but this release knows 1 to {len(STEPS)}")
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
            and end == {"rows": len(rows), "sha256": digest}
        ):
            return header, {row["event_id"]: row for row in rows}
    except (KeyError, TypeError, ValueError):
        pass
    raise ExportError(f"{name} is damaged or has an unknown format")


def _highest_used_id(connection: sqlite3.Connection) -> int:
    """Return the highest ID that was ever used, also when its row is deleted."""
    row = connection.execute("SELECT seq FROM sqlite_sequence WHERE name = 'broker_audit_events'").fetchone()
    return 0 if row is None else row["seq"]


def _last_exported(connection: sqlite3.Connection, folder: int) -> int:
    """Return the last ID in the directory, or 0, after a check that the database has the same history."""
    names = [match for match in map(_FILE_NAME.fullmatch, os.listdir(folder)) if match]
    if not names:
        return 0
    name = max(names, key=lambda match: int(match[2]))[0]
    header, exported = _read_file(folder, name)
    stored = connection.execute(
        "SELECT event_id, created_at, request_id, event, summary FROM broker_audit_events "
        "WHERE event_id BETWEEN ? AND ?",
        (header["first_id"], header["last_id"]),
    ).fetchall()
    if (
        not stored
        or _highest_used_id(connection) < header["last_id"]
        or any(exported.get(row["event_id"]) != dict(row) for row in stored)
    ):
        raise ExportError(
            f"the history of {name} is not in the database, for example because a backup was restored; "
            "keep this directory and start a new one"
        )
    return header["last_id"]


def _missing_ranges(first: int, rows: list[sqlite3.Row]) -> list[list[int]]:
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


def main(argv: list[str] | None = None) -> int:
    """Return 0 for a complete copy, 1 when the command cannot do its work, 3 when rows were missing."""
    parser = argparse.ArgumentParser(prog="privilege-broker-audit", description="Copy the audit log of the broker.")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("export", help="copy new audit rows to new files")
    command.add_argument("--database", type=Path, required=True, help="the database of the service; only read")
    command.add_argument("--directory", type=Path, required=True, help="an existing private directory for the files")
    options = parser.parse_args(argv)
    try:
        return _FOUND if export(options.database, options.directory) else 0
    except ExportError as exc:
        message = str(exc)
    except sqlite3.Error as exc:
        message = f"the database cannot be read: {exc}"
    except OSError as exc:
        message = f"the directory cannot be used: {exc.strerror or type(exc).__name__}"
    print(f"privilege-broker-audit: {message}", file=sys.stderr)
    return _FAILED


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

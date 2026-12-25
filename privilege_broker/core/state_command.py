"""Command for the broker host that finds work in progress and copies the database.

It only reads the database, also while the service runs, and never migrates it.
``docs/database.md`` describes the commands and their status codes.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from .migrations import SchemaVersionError, schema_number
from .pickup import pve_expired, unifi_expired, unifi_grant_deadline
from .store import DatabaseRefusedError, check_owner, has_table, open_read_only

_FAILED = 1
_IN_PROGRESS = 3


class StateCommandError(RuntimeError):
    """The command cannot do its work. The message is for the deployer."""


def _open_database(path: Path) -> sqlite3.Connection:
    """Open the database of this or an earlier release, only as its owner."""
    check_owner(path, "--database")
    connection = open_read_only(path)
    try:
        schema_number(connection)
        if not has_table(connection, "broker_requests"):
            raise StateCommandError("--database is not a database of the broker")
    except BaseException:
        connection.close()
        raise
    return connection


def _pve_in_progress(row: sqlite3.Row, now: int) -> bool:
    """A request that waits for its decision or for its pickup, until that deadline."""
    picked_up = bool(row["certificate_fetched"])
    waits = row["status"] == "pending" or (row["status"] == "approved" and not picked_up)
    return waits and not pve_expired(row["status"], row["expires_at"], now, picked_up=picked_up)


def _unifi_in_progress(row: sqlite3.Row, now: int) -> bool:
    """The same, and a grant without a result until its deadline."""
    if row["claimed_at"] is not None:
        return row["result"] is None and now < unifi_grant_deadline(row["expires_at"], row["claimed_at"])
    waits = row["status"] in ("pending", "approved")
    return waits and not unifi_expired(row["status"], row["expires_at"], now, claimed=False)


def in_progress(database: Path, now: int | None = None) -> tuple[int, int]:
    """Return how many PVE and UniFi requests have a deadline that is not over."""
    now = int(time.time()) if now is None else now
    with closing(_open_database(database)) as connection:
        rows = connection.execute("SELECT status, expires_at, certificate_fetched FROM broker_requests").fetchall()
        unifi_rows = []
        # A database of the first releases has no UniFi table.
        if has_table(connection, "unifi_broker_requests"):
            query = "SELECT status, expires_at, claimed_at, result FROM unifi_broker_requests"
            unifi_rows = connection.execute(query).fetchall()
    return (
        sum(_pve_in_progress(row, now) for row in rows),
        sum(_unifi_in_progress(row, now) for row in unifi_rows),
    )


def backup(database: Path) -> bytes:
    """Return a complete copy that passed the integrity check.

    The copy is in memory, so a failure leaves no file behind. SQLite includes
    the changes of the WAL file.
    """
    with closing(_open_database(database)) as source, closing(sqlite3.connect(":memory:")) as copy:
        source.backup(copy)
        if [row[0] for row in copy.execute("PRAGMA integrity_check")] != ["ok"]:
            raise StateCommandError("the database is damaged: its copy does not pass the integrity check")
        return copy.serialize()


def _write_output(data: bytes) -> None:
    """Write all of *data* without a buffer, so that each failure comes before the status."""
    rest = memoryview(data)
    try:
        while rest:
            rest = rest[os.write(sys.stdout.fileno(), rest) :]
    except OSError as exc:
        raise StateCommandError(f"the copy is not complete: {exc.strerror}") from exc


def main(argv: list[str] | None = None) -> int:
    """Return 0 for success, 1 when the command cannot do its work, 3 with work in progress."""
    parser = argparse.ArgumentParser(
        prog="privilege-broker-state", description="Find work in progress of the broker and copy its database."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("in-progress", "end with status 3 while a deadline is not over"),
        ("backup", "write a checked copy of the database to the standard output"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("--database", type=Path, required=True, help="the database of the service; only read")
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "backup":
            # Without it, SQLite puts /dev/null in its place, and the copy would be lost without an error.
            if sys.stdout is None:
                raise StateCommandError("the standard output is closed")
            _write_output(backup(arguments.database))
            return 0
        pve, unifi = in_progress(arguments.database)
        print(f"in progress: {pve} PVE, {unifi} UniFi")
        return _IN_PROGRESS if pve or unifi else 0
    except (StateCommandError, DatabaseRefusedError, SchemaVersionError) as exc:
        message = str(exc)
    except sqlite3.Error as exc:
        message = f"the database cannot be read: {exc}"
    print(f"privilege-broker-state: {message}", file=sys.stderr)
    return _FAILED


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

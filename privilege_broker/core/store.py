"""The SQLite connection of the broker, its lock, its write transaction and the openings of a host command."""

from __future__ import annotations

import os
import sqlite3
import stat
import threading
from contextlib import contextmanager
from pathlib import Path


class DatabaseRefusedError(RuntimeError):
    """A host command does not use this database."""


def check_owner(path: Path, name: str) -> None:
    """Refuse a database that is missing or belongs to another account. *name* names the path in the message.

    Another account, also root, could leave files next to the database that the
    service cannot open.
    """
    try:
        status = path.stat()
    except OSError as exc:
        raise DatabaseRefusedError(f"{name} cannot be used: {exc.strerror}") from exc
    if not stat.S_ISREG(status.st_mode):
        raise DatabaseRefusedError(f"{name} is not a file")
    if status.st_uid != os.geteuid():
        raise DatabaseRefusedError(
            f"the database belongs to user ID {status.st_uid}, but this command runs as user ID {os.geteuid()}; "
            "run it as the account of the service"
        )


def open_read_only(path: Path) -> sqlite3.Connection:
    """Open an existing database for reads only. :class:`Store` creates the file and sets its mode."""
    connection = sqlite3.connect(f"{path.absolute().as_uri()}?mode=ro", uri=True, isolation_level=None)
    connection.row_factory = sqlite3.Row
    return connection


def has_table(connection: sqlite3.Connection, name: str) -> bool:
    """Return whether the database has this table. One of an earlier release can miss it."""
    query = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?"
    return connection.execute(query, (name,)).fetchone() is not None


def _python_lower(value: object) -> str | None:
    """``str.lower`` for SQL. The ``lower()`` of SQLite changes only ASCII letters."""
    return None if value is None else str(value).lower()


class Store:
    """One thread-safe SQLite connection for the whole process.

    Two processes can share a database for a short time, so every decision
    belongs in :meth:`transaction`. The lock alone protects only one process.

    Opening a store does not create or change the schema, so a host command can
    read a database of an earlier release. ``core.migrations.migrate`` does it.
    """

    def __init__(self, database: Path) -> None:
        database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._directory = database.parent
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(database, check_same_thread=False, isolation_level=None)
        try:
            # Passkeys, challenges and audit must remain private under any umask.
            os.chmod(database, 0o600)
            self._connection.row_factory = sqlite3.Row
            self._connection.create_function("python_lower", 1, _python_lower, deterministic=True)
        except Exception:
            self._connection.close()
            raise

    @property
    def lock(self) -> threading.RLock:
        """The re-entrant lock for a group of reads on the shared connection."""
        return self._lock

    @property
    def directory(self) -> Path:
        """The directory of the database, its WAL and its shared-memory file."""
        return self._directory

    @property
    def connection(self) -> sqlite3.Connection:
        """The shared connection; hold :attr:`lock` or a transaction to use it."""
        return self._connection

    def has_table(self, name: str) -> bool:
        """Return whether the database has this table. One of an earlier release can miss it."""
        with self._lock:
            return has_table(self._connection, name)

    def close(self) -> None:
        """Release the owned SQLite connection after its users have stopped."""
        with self._lock:
            self._connection.close()

    @contextmanager
    def transaction(self):
        """Take the lock and the SQLite writer before a fresh authority decision.

        Audit and consumption commit together; refusal rolls back without
        releasing authority.
        """
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                yield
                self._connection.execute("COMMIT")
            except BaseException:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise

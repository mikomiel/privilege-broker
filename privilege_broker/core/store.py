"""The SQLite connection of the broker, its lock and its write transaction."""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path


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
            query = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?"
            return self._connection.execute(query, (name,)).fetchone() is not None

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

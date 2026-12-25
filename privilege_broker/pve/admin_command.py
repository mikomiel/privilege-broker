"""Command for the broker host that shows the admins, their passkeys and their sessions.

It works on the database file and has no network route. It never migrates the
database, so it can also read one that only an earlier release opened.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import stat
import sys
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from ..core.migrations import SchemaVersionError, schema_number
from ..core.passkeys import BrokerPasskey
from ..core.store import Store
from ..core.text import visible_text
from .environment import ConfigurationError, Environment, absolute_path

try:
    from webauthn.helpers import decode_credential_public_key
except ModuleNotFoundError as exc:
    raise ModuleNotFoundError(
        f"privilege-broker-admin needs the server extra ({exc.name} is not installed); see docs/configuration.md",
        name=exc.name,
    ) from exc

#: Names from the COSE registry, for each algorithm that a release can have enrolled.
_ALGORITHMS = {
    -7: "ES256",
    -8: "EdDSA",
    -35: "ES384",
    -36: "ES512",
    -37: "PS256",
    -38: "PS384",
    -39: "PS512",
    -48: "ML-DSA-44",
    -49: "ML-DSA-65",
    -50: "ML-DSA-87",
    -257: "RS256",
    -258: "RS384",
    -259: "RS512",
}

# A passkey without a record or an active admin is in the list too, because an earlier release accepts it.
_PASSKEYS = """
    SELECT p.credential_id, p.public_key, COALESCE(a.display_name, p.operator) AS operator,
           a.admin_id, r.name, r.created_at, r.last_used_at
    FROM broker_passkeys p
    LEFT JOIN broker_passkey_records r ON r.credential_id = p.credential_id AND r.revoked_at IS NULL
    LEFT JOIN broker_admins a ON a.admin_id = r.admin_id AND a.removed_at IS NULL
    ORDER BY operator, p.rowid
"""
_SESSIONS = """
    SELECT s.session_id, s.credential_id, COALESCE(a.display_name, s.operator) AS operator, s.created_at, s.expires_at
    FROM broker_operator_sessions s LEFT JOIN broker_admins a ON a.admin_id = s.admin_id
    ORDER BY s.created_at
"""


class RefusedDatabaseError(RuntimeError):
    """The command must not open this database."""


def open_database(path: Path) -> Store:
    """Open the existing database of the broker without a migration.

    Only its owner can do this. Another account, also root, could leave files
    next to the database that the service cannot open.
    """
    try:
        status = path.stat()
    except OSError as exc:
        raise RefusedDatabaseError(f"PVE_BROKER_DATABASE cannot be used: {exc.strerror}") from exc
    if not stat.S_ISREG(status.st_mode):
        raise RefusedDatabaseError("PVE_BROKER_DATABASE is not a file")
    if status.st_uid != os.geteuid():
        raise RefusedDatabaseError(
            f"the database belongs to user ID {status.st_uid}, but this command runs as user ID {os.geteuid()}; "
            "run it as the account of the service"
        )
    store = Store(path)
    try:
        schema_number(store.connection)
        if not _has_table(store, "broker_passkeys"):
            raise RefusedDatabaseError("PVE_BROKER_DATABASE is not a database of the broker")
    except BaseException:
        store.close()
        raise
    return store


def _has_table(store: Store, name: str) -> bool:
    query = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?"
    return store.connection.execute(query, (name,)).fetchone() is not None


def algorithm_name(public_key: bytes) -> str:
    """Name the algorithm of a stored key, or return ``unknown``: a damaged key must stay in the list."""
    try:
        return _ALGORITHMS.get(decode_credential_public_key(public_key).alg, "unknown")
    except Exception:
        return "unknown"


def _time(seconds: int | None) -> str:
    try:
        return "unknown" if seconds is None else f"{datetime.fromtimestamp(seconds, UTC):%Y-%m-%d %H:%M:%S} UTC"
    except (OSError, OverflowError, TypeError, ValueError):
        # A damaged value must not hide the other lines.
        return visible_text(str(seconds))


def _reference(credential_id: str) -> str:
    return BrokerPasskey(credential_id, "", b"", 0).reference


def describe(store: Store) -> Iterator[str]:
    """Return the lines of ``list``. Each value has its own line, so a name cannot imitate another value."""
    execute = store.connection.execute
    present = _has_table(store, "broker_admins")
    if present:
        for row in execute("SELECT * FROM broker_admins WHERE removed_at IS NULL ORDER BY display_name"):
            yield f"Admin: {visible_text(row['display_name'])}"
            yield f"  Created: {_time(row['created_at'])}"
    else:
        yield "An earlier release wrote this database. It stores no separate admins, passkey names or session IDs."

    passkeys = execute(_PASSKEYS if present else "SELECT * FROM broker_passkeys ORDER BY operator, rowid").fetchall()
    for row in passkeys:
        yield f"Passkey: {_reference(row['credential_id'])}"
        yield f"  Admin: {visible_text(row['operator'])}"
        if present and row["admin_id"] is None:
            yield "  Status: no active admin has this passkey, but an earlier release accepts it"
        elif present:
            yield f"  Name: {visible_text(row['name'])}"
            yield f"  Created: {_time(row['created_at'])}"
            yield f"  Last used: {_time(row['last_used_at'])}"
        yield f"  Algorithm: {algorithm_name(row['public_key'])}"
    if not passkeys:
        yield "No passkey"

    query = _SESSIONS if present else "SELECT * FROM broker_operator_sessions ORDER BY created_at"
    sessions = execute(query).fetchall() if _has_table(store, "broker_operator_sessions") else []
    for row in sessions:
        session_id = row["session_id"] if present else None
        yield f"Session: {visible_text(session_id or 'without an ID')}"
        yield f"  Admin: {visible_text(row['operator'])}"
        if present and row["credential_id"]:
            yield f"  Passkey: {_reference(row['credential_id'])}"
        yield f"  Created: {_time(row['created_at'])}"
        yield f"  Expires: {_time(row['expires_at'])}"
    if not sessions:
        yield "No session"


def _list(store: Store) -> None:
    with store.lock:
        store.connection.execute("PRAGMA query_only = ON")
        # One read transaction: the service can change the database at the same time.
        store.connection.execute("BEGIN")
        lines = list(describe(store))
        store.connection.execute("COMMIT")
    print("\n".join(lines))


def main(argv: list[str] | None = None) -> int:
    """Run one command; return 2 for a wrong configuration and 1 for a database that cannot be used."""
    parser = argparse.ArgumentParser(
        prog="privilege-broker-admin",
        description="Show the admins of the broker. PVE_BROKER_DATABASE gives the path of the database.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="show the admins, their passkeys and their sessions")
    parser.parse_args(argv)
    try:
        env = Environment(os.environ)
        path = env.read("PVE_BROKER_DATABASE", absolute_path, "an absolute path")
        env.check()
        with closing(open_database(Path(path))) as store:
            _list(store)
    except ConfigurationError as exc:
        print(f"privilege-broker-admin: {exc}", file=sys.stderr)
        return 2
    except (RefusedDatabaseError, SchemaVersionError) as exc:
        print(f"privilege-broker-admin: {exc}", file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error) as exc:
        print(f"privilege-broker-admin: the database cannot be read: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

"""Command for the broker host that shows the admins, revokes a passkey and ends sessions.

It works on the database file and has no network route. It never migrates the
database, so it also works on one that only an earlier release opened.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import stat
import sys
import time
from collections.abc import Iterator, Sequence
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from ..core.admins import revoke_on_host, sign_out_on_host
from ..core.migrations import SchemaVersionError, schema_number
from ..core.passkeys import BrokerPasskey, PasskeyStore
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


class CommandRefusedError(RuntimeError):
    """The command does not open this database, or does not make this change."""


def open_database(path: Path) -> PasskeyStore:
    """Open the existing database of the broker without a migration.

    Only its owner can do this. Another account, also root, could leave files
    next to the database that the service cannot open.
    """
    try:
        status = path.stat()
    except OSError as exc:
        raise CommandRefusedError(f"PVE_BROKER_DATABASE cannot be used: {exc.strerror}") from exc
    if not stat.S_ISREG(status.st_mode):
        raise CommandRefusedError("PVE_BROKER_DATABASE is not a file")
    if status.st_uid != os.geteuid():
        raise CommandRefusedError(
            f"the database belongs to user ID {status.st_uid}, but this command runs as user ID {os.geteuid()}; "
            "run it as the account of the service"
        )
    store = PasskeyStore(path)
    try:
        schema_number(store.connection)
        if not store.has_table("broker_passkeys"):
            raise CommandRefusedError("PVE_BROKER_DATABASE is not a database of the broker")
    except BaseException:
        store.close()
        raise
    return store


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


def describe(store: PasskeyStore) -> Iterator[str]:
    """Return the lines of ``list``. Each value has its own line, so a name cannot imitate another value."""
    execute = store.connection.execute
    present = store.has_table("broker_admins")
    if present:
        for row in execute("SELECT * FROM broker_admins WHERE removed_at IS NULL ORDER BY display_name"):
            yield f"Admin: {visible_text(row['display_name'])}"
            yield f"  Created: {_time(row['created_at'])}"
    else:
        yield "An earlier release wrote this database. It stores no separate admins, passkey names or session IDs."

    passkeys = _passkeys(store)
    # The service adopts such a passkey only while the database never had an admin.
    adopts = present and execute("SELECT 1 FROM broker_admins LIMIT 1").fetchone() is None
    accepted = "the next service start gives it one" if adopts else "an earlier release accepts it"
    for row in passkeys:
        yield f"Passkey: {_reference(row['credential_id'])}"
        yield f"  Admin: {visible_text(row['operator'])}"
        if present and row["admin_id"] is None:
            yield f"  Status: no active admin has this passkey, but {accepted}"
        elif present:
            yield f"  Name: {visible_text(row['name'])}"
            yield f"  Created: {_time(row['created_at'])}"
            yield f"  Last used: {_time(row['last_used_at'])}"
        yield f"  Algorithm: {algorithm_name(row['public_key'])}"
    if not passkeys:
        yield "No passkey"

    query = _SESSIONS if present else "SELECT * FROM broker_operator_sessions ORDER BY created_at"
    sessions = execute(query).fetchall() if store.has_table("broker_operator_sessions") else []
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


def _passkeys(store: PasskeyStore) -> list[sqlite3.Row]:
    present = store.has_table("broker_admins")
    query = _PASSKEYS if present else "SELECT * FROM broker_passkeys ORDER BY operator, rowid"
    return store.connection.execute(query).fetchall()


def _list(store: PasskeyStore) -> None:
    with store.lock:
        store.connection.execute("PRAGMA query_only = ON")
        # One read transaction: the service can change the database at the same time.
        store.connection.execute("BEGIN")
        lines = list(describe(store))
        store.connection.execute("COMMIT")
    print("\n".join(lines))


def _select(values: Sequence[str], text: str, what: str) -> str:
    """Return the only value that starts with *text*."""
    # An empty variable of a shell script must not select anything.
    if not text:
        raise CommandRefusedError(f"the {what} is empty")
    matches = [value for value in values if value.startswith(text)]
    if len(matches) != 1:
        raise CommandRefusedError(
            f"more than one {what} starts with this text" if matches else f"no {what} starts with this text"
        )
    return matches[0]


def _is_last(row: sqlite3.Row, others: list[sqlite3.Row]) -> bool:
    """Return whether the admin of *row* has no other passkey."""
    if "admin_id" not in row.keys():
        return all(other["operator"] != row["operator"] for other in others)
    if row["admin_id"] is None:
        # It gives no authority here, so it is the last one only if no other passkey does.
        return all(other["admin_id"] is None for other in others)
    return all(other["admin_id"] != row["admin_id"] for other in others)


def _revoke(store: PasskeyStore, text: str, last: bool) -> str:
    with store.transaction():
        passkeys = {_reference(row["credential_id"]): row for row in _passkeys(store)}
        reference = _select(list(passkeys), text, "passkey reference")
        row = passkeys.pop(reference)
        if not last and _is_last(row, list(passkeys.values())):
            raise CommandRefusedError(
                f"this is the last passkey of {visible_text(row['operator'])}, who then cannot sign in or approve. "
                "If no other admin has a passkey, recovery on this host is the only way back, and this release has "
                "no recovery command. To revoke the passkey, add --last"
            )
        ended = revoke_on_host(store, row["credential_id"], int(time.time()))
    return f"Revoked passkey {reference} of {visible_text(row['operator'])}. Ended sessions: {ended}"


def _sign_out(store: PasskeyStore, text: str | None) -> str:
    with store.transaction():
        session_id = None
        if text is not None:
            # A session of an earlier release has no ID.
            named = store.has_table("broker_admins")
            query = "SELECT session_id FROM broker_operator_sessions WHERE session_id IS NOT NULL"
            sessions = [row["session_id"] for row in store.connection.execute(query)] if named else []
            session_id = _select(sessions, text, "session ID")
        ended = sign_out_on_host(store, session_id, int(time.time()))
    return f"Ended sessions: {ended}"


def main(argv: list[str] | None = None) -> int:
    """Run one command; return 2 for a wrong configuration and 1 for a database that cannot be used."""
    parser = argparse.ArgumentParser(
        prog="privilege-broker-admin",
        description="Show the admins of the broker, revoke a passkey or end sessions. "
        "PVE_BROKER_DATABASE gives the path of the database.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="show the admins, their passkeys and their sessions")
    revoke = commands.add_parser("revoke", help="revoke one passkey and end its sessions", allow_abbrev=False)
    revoke.add_argument("reference", help="the reference of the passkey, or its first characters")
    revoke.add_argument("--last", action="store_true", help="also revoke the last passkey of an admin")
    sign_out = commands.add_parser("sign-out", help="end one session, or all with --all", allow_abbrev=False)
    # An empty variable without quotes gives no value, and that must not end all sessions.
    sessions = sign_out.add_mutually_exclusive_group(required=True)
    sessions.add_argument("session", nargs="?", help="the ID of one session, or its first characters")
    sessions.add_argument("--all", action="store_true", help="end all sessions")
    arguments = parser.parse_args(argv)
    try:
        env = Environment(os.environ)
        path = env.read("PVE_BROKER_DATABASE", absolute_path, "an absolute path")
        env.check()
        with closing(open_database(Path(path))) as store:
            if arguments.command == "revoke":
                print(_revoke(store, arguments.reference, arguments.last))
            elif arguments.command == "sign-out":
                print(_sign_out(store, arguments.session))
            else:
                _list(store)
    except ConfigurationError as exc:
        print(f"privilege-broker-admin: {exc}", file=sys.stderr)
        return 2
    except (CommandRefusedError, SchemaVersionError) as exc:
        print(f"privilege-broker-admin: {exc}", file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error) as exc:
        print(f"privilege-broker-admin: the database cannot be used: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

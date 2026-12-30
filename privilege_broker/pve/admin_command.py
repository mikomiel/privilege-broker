"""Command for the broker host that shows the admins, revokes a passkey, ends sessions and recovers an admin.

It works on the database file and has no network route. It never migrates the
database, so it also works on one that only an earlier release opened. Only the
recovery needs the schema of this release.
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time
from collections.abc import Iterator, Sequence
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from ..core.admins import revoke_on_host, sign_out_on_host
from ..core.ceremony import CeremonyError
from ..core.migrations import STEPS, SchemaVersionError, schema_number
from ..core.passkeys import STORED_PASSKEYS, BrokerPasskey, PasskeyStore
from ..core.store import DatabaseRefusedError, check_owner
from ..core.text import visible_text
from .environment import ConfigurationError, Environment, absolute_path, https_origin

try:
    from ..core.algorithms import algorithm_name
    from ..core.registrations import (
        LIFETIME_SECONDS,
        RegistrationPurpose,
        finish_recovery,
        open_invitations,
        open_recovery,
    )
except ModuleNotFoundError as exc:
    raise ModuleNotFoundError(
        f"privilege-broker-admin needs the server extra ({exc.name} is not installed); see docs/configuration.md",
        name=exc.name,
    ) from exc

_SESSIONS = """
    SELECT s.session_id, s.credential_id, COALESCE(a.display_name, s.operator) AS operator, s.created_at, s.expires_at
    FROM broker_operator_sessions s LEFT JOIN broker_admins a ON a.admin_id = s.admin_id
    ORDER BY s.created_at
"""


class CommandRefusedError(DatabaseRefusedError):
    """The command does not open this database, or does not make this change."""


def open_database(path: Path) -> PasskeyStore:
    """Open the existing database of the broker without a migration. Only its owner can do this."""
    check_owner(path, "PVE_BROKER_DATABASE")
    store = PasskeyStore(path)
    try:
        schema_number(store.connection)
        if not store.has_table("broker_passkeys"):
            raise CommandRefusedError("PVE_BROKER_DATABASE is not a database of the broker")
    except BaseException:
        store.close()
        raise
    return store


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

    for row in open_invitations(store, int(time.time())) if store.has_table("broker_registrations") else ():
        yield f"Invitation: {row['registration_id']}"
        yield f"  Name: {visible_text(row['name'])}"
        yield f"  Invited by: {visible_text(row['invited_by'] or 'unknown')}"
        yield f"  Status: waits for the {'confirmation of an admin' if row['registered'] else 'invited person'}"
        yield f"  Expires: {_time(row['expires_at'])}"


def _passkeys(store: PasskeyStore) -> list[sqlite3.Row]:
    present = store.has_table("broker_admins")
    query = STORED_PASSKEYS if present else "SELECT * FROM broker_passkeys ORDER BY operator, rowid"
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
                "If no other admin has a passkey, 'recover start' on this host is the only way back. "
                "To revoke the passkey, add --last"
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


def _require_present_schema(store: PasskeyStore) -> None:
    if schema_number(store.connection) != len(STEPS):
        raise CommandRefusedError(
            "this release did not open the database yet, and a recovery needs its present schema; "
            "start the service of this release one time"
        )


def _find_admin(store: PasskeyStore, name: str) -> str:
    """Return the ID of the active admin with this name, as ``list`` shows it, or else of the only removed one."""
    for state in ("removed_at IS NULL", "removed_at IS NOT NULL"):
        rows = store.connection.execute(f"SELECT admin_id, display_name FROM broker_admins WHERE {state}")
        matches = [row["admin_id"] for row in rows if visible_text(row["display_name"]) == name]
        if len(matches) > 1:
            raise CommandRefusedError("more than one admin has this name; use --new-admin with another name")
        if matches:
            return matches[0]
    raise CommandRefusedError("no admin has this name; 'list' shows the names, and --new-admin creates an admin")


def _start_recovery(store: PasskeyStore, origin: str, admin: str | None, new_admin: str | None) -> str:
    _require_present_schema(store)
    now = int(time.time())
    with store.transaction():
        admin_id = None if admin is None else _find_admin(store, admin)
        key = open_recovery(store, now, admin_id=admin_id, name=new_admin)
    return (
        f"Link: {origin}/v1/broker/register#{key.token}\n"
        f"Valid until: {_time(now + LIFETIME_SECONDS[RegistrationPurpose.RECOVERY])}\n"
        "The link is shown only now and works one time. An earlier recovery link is not valid any more.\n"
        "Next: open the link in a browser while the service runs and is not closed, and register the new passkey.\n"
        "Then run 'recover finish --code CODE' with the code from the page, before the same time. "
        "Until then, the new passkey has no authority."
    )


def _finish_recovery(store: PasskeyStore, code: str, remove_others: bool) -> str:
    _require_present_schema(store)
    try:
        passkey, removed = finish_recovery(store, code, int(time.time()), remove_others=remove_others)
    except CeremonyError as exc:
        raise CommandRefusedError(
            f"{exc}. No admin, passkey or session changed. If the code is correct but another person used the link, "
            "or if the time is over, run 'recover start' again. If another admin blocks the name or the limit, "
            "add --remove-others"
        ) from None
    return (
        f"Recovered admin: {visible_text(passkey.operator)}\n"
        f"New passkey: {passkey.reference}\n"
        "The earlier passkeys and sessions of this admin are not valid any more.\n"
        + (f"Removed other admins: {removed}. All sessions ended.\n" if remove_others else "")
        + "Next: sign in one time with the new passkey. Then run 'list' and check each admin and passkey. "
        "Then check the approvals that are not picked up: they stay valid until their deadline, "
        "or until an admin withdraws them in the console."
    )


def main(argv: list[str] | None = None) -> int:
    """Run one command; return 2 for a wrong configuration and 1 for a database that cannot be used."""
    parser = argparse.ArgumentParser(
        prog="privilege-broker-admin",
        description="Show the admins of the broker, revoke a passkey, end sessions or recover an admin. "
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
    recover = commands.add_parser("recover", help="register a new passkey for an admin who has none that is usable")
    steps = recover.add_subparsers(dest="step", required=True)
    start = steps.add_parser("start", help="print a link that registers a passkey", allow_abbrev=False)
    target = start.add_mutually_exclusive_group(required=True)
    target.add_argument("--admin", metavar="NAME", help="an admin that is present, or that was removed")
    target.add_argument("--new-admin", metavar="NAME", help="the name of a new admin")
    finish = steps.add_parser("finish", help="give authority to the registered passkey", allow_abbrev=False)
    finish.add_argument("--code", required=True, help="the comparison code that the page showed")
    finish.add_argument(
        "--remove-others", action="store_true", help="also remove all other admins and passkeys, and end all sessions"
    )
    arguments = parser.parse_args(argv)
    starts = arguments.command == "recover" and arguments.step == "start"
    try:
        env = Environment(os.environ)
        path = env.read("PVE_BROKER_DATABASE", absolute_path, "an absolute path")
        if starts:
            origin = env.read(
                "PVE_BROKER_ORIGIN", https_origin, "an https:// origin without a path (http:// only for localhost)"
            )
        env.check()
        with closing(open_database(Path(path))) as store:
            if arguments.command == "revoke":
                print(_revoke(store, arguments.reference, arguments.last))
            elif arguments.command == "sign-out":
                print(_sign_out(store, arguments.session))
            elif starts:
                print(_start_recovery(store, origin, arguments.admin, arguments.new_admin))
            elif arguments.command == "recover":
                print(_finish_recovery(store, arguments.code, arguments.remove_others))
            else:
                _list(store)
    except ConfigurationError as exc:
        print(f"privilege-broker-admin: {exc}", file=sys.stderr)
        return 2
    except (CeremonyError, DatabaseRefusedError, SchemaVersionError) as exc:
        print(f"privilege-broker-admin: {exc}", file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error) as exc:
        print(f"privilege-broker-admin: the database cannot be used: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

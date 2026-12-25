"""Changes of the admins and their passkeys: propose, confirm with a passkey, apply.

The host command makes its changes without a session and a passkey, see
:func:`revoke_on_host`.

A session proposes one change. The broker stores it as a canonical document and
applies exactly this document, after a passkey of the same admin confirms its
digest. The rules of a change run in the transaction that applies it. The
proposal runs the same rules and rolls them back.
"""

from __future__ import annotations

import json
import sqlite3
import time
import unicodedata
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, NamedTuple

from .audit import append_event
from .canonical import b64decode, b64encode, canonical_json, sha256
from .ceremony import AssertionVerifier, Ceremony, CeremonyError, Purpose, begin, decision
from .codes import Code, RefusedError
from .passkeys import ACTIVE_SESSIONS, CHALLENGE_TTL_SECONDS, BrokerPasskey, PasskeyStore
from .text import visible_text

if TYPE_CHECKING:
    from .registrations import RegistrationKey

DOCUMENT_SCHEMA = "privilege-broker/identity-change/v1"
MAX_NAME_LENGTH = 100
MAX_ADMINS = 20
MAX_PASSKEYS = 10
#: The actor of a change that the host command makes. No admin has this ID.
HOST = "host"
_NO_CANDIDATE = "registration has no open candidate"


@dataclass(frozen=True)
class Proposal:
    """A stored change that waits for a passkey of its admin."""

    change_id: str
    #: The canonical document. The admin confirms its digest.
    document: str
    challenge: bytes
    #: The passkeys that can confirm this change.
    passkeys: list[BrokerPasskey]


class Applied(NamedTuple):
    revision: int
    #: The token of a new invitation. This is the only copy: the database has its hash.
    token: str | None = None


def propose_change(
    store: PasskeyStore, session_id: str, kind: str, params: dict[str, Any], *, origin: str, now: int | None = None
) -> Proposal:
    """Store a change for the admin of *session_id*. It replaces the earlier one of this session."""
    checked_at = now if now is not None else int(time.time())
    # The admin is not known if the session ended.
    change_id, actor = str(uuid.uuid4()), "unknown"
    execute = store.connection.execute
    try:
        with store.transaction():
            actor = session_admin(store, session_id, checked_at)
            params = _run_rules(store, kind, session_id, actor, params, checked_at)
            passkeys = [key for key in store.list_passkeys() if key.admin_id == actor and _can_sign(key, kind, params)]
            document = canonical_json(
                {
                    "actor": actor,
                    "change_id": change_id,
                    "expires_at": checked_at + CHALLENGE_TTL_SECONDS,
                    "kind": kind,
                    "origin": origin,
                    "params": params,
                    "revision": revision(store),
                    "schema": DOCUMENT_SCHEMA,
                    "session": session_id,
                }
            )
            execute("DELETE FROM broker_identity_pending WHERE expires_at < ?", (checked_at,))
            execute(
                "INSERT OR REPLACE INTO broker_identity_pending (session_id, change_id, document, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (session_id, change_id, document, checked_at + CHALLENGE_TTL_SECONDS),
            )
            _, challenge = begin(
                store,
                Purpose.IDENTITY_CHANGE,
                change_id,
                sha256(document.encode()),
                now=checked_at,
                expires_at=checked_at + CHALLENGE_TTL_SECONDS,
            )
    except RefusedError as exc:
        append_event(store, change_id, "identity_proposal_refused", f"admin {actor}: {exc}", checked_at)
        raise
    return Proposal(change_id, document, challenge, passkeys)


def apply_change(
    store: PasskeyStore,
    session_id: str,
    change_id: str,
    credential: dict[str, Any],
    verifier: AssertionVerifier,
    now: int | None = None,
) -> Applied:
    """Apply a proposed change with its event and its audit row, or nothing."""
    with decision(store, Purpose.IDENTITY_CHANGE, change_id, credential, now) as ceremony:
        checked_at = now if now is not None else int(time.time())
        actor = session_admin(store, session_id, checked_at)
        row = store.connection.execute(
            "SELECT document FROM broker_identity_pending WHERE session_id = ? AND change_id = ?",
            (session_id, change_id),
        ).fetchone()
        if row is None:
            raise CeremonyError("identity change is not pending", Code.REQUEST_STATE_CONFLICT)
        document, digest = json.loads(row["document"]), sha256(row["document"].encode())
        passkey = ceremony.verify(store, credential, digest, verifier)
        if not (passkey.admin_id == actor == document["actor"]):
            raise CeremonyError("passkey does not belong to the admin of the session")
        if document["revision"] != revision(store):
            raise CeremonyError("another identity change was applied", Code.REQUEST_STATE_CONFLICT)
        if not _can_sign(passkey, document["kind"], document["params"]):
            raise CeremonyError("another passkey must confirm this revocation")
        change = _CHANGES[document["kind"]]
        result = _change(store, change, actor, document["params"], checked_at)
        target, token = (result, None) if isinstance(result, str) else (result.registration_id, result.token)
        store.connection.execute("DELETE FROM broker_identity_pending WHERE session_id = ?", (session_id,))
        _store_event(store, ceremony, passkey, credential, row["document"], target, checked_at)
        summary = f"admin {actor}, passkey {passkey.reference[:16]}, target {target[:36]}, digest {digest}"
        change.audit(store, change_id, summary, checked_at)
        return Applied(revision(store), token)


def revision(store: PasskeyStore) -> int:
    """Return the number of the last applied change, or 0. Each change makes all open proposals stale."""
    with store.lock:
        row = store.connection.execute("SELECT COALESCE(MAX(sequence), 0) FROM broker_identity_events").fetchone()
    return row[0]


def normalized_name(value: Any) -> str:
    """Return a new name as the broker stores it, or refuse it. An earlier name can break these rules."""
    name = unicodedata.normalize("NFC", value).strip(" ") if isinstance(value, str) else ""
    if not 1 <= len(name) <= MAX_NAME_LENGTH:
        raise CeremonyError(f"name must contain 1 to {MAX_NAME_LENGTH} characters", Code.INVALID_REQUEST)
    if visible_text(name) != name:
        raise CeremonyError("name contains a hidden character", Code.INVALID_REQUEST)
    return name


def _name_key(name: str) -> str:
    """Return the value to compare. Names that differ only in case, width or spaces are the same."""
    return " ".join(unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", name).casefold()).split())


def free_admin_name(store: PasskeyStore, value: Any, admin_id: str = "") -> str:
    """Return a new name for *admin_id*, or for a new admin, or refuse one that another active admin has."""
    name = normalized_name(value)
    others = store.connection.execute(
        "SELECT display_name FROM broker_admins WHERE removed_at IS NULL AND admin_id != ?", (admin_id,)
    )
    _require_free_name(name, others.fetchall())
    return name


def _require_free_name(name: str, others: list[Any]) -> None:
    if _name_key(name) in {_name_key(row[0]) for row in others}:
        raise CeremonyError("name is already in use", Code.REQUEST_STATE_CONFLICT)


def session_admin(store: PasskeyStore, session_id: str, now: int) -> str:
    """Return the admin of a session whose admin and passkey are active."""
    with store.lock:
        row = store.connection.execute(
            f"{ACTIVE_SESSIONS} WHERE s.session_id = ? AND s.expires_at > ?", (session_id, now)
        ).fetchone()
    if row is None:
        raise CeremonyError("operator session is not active", Code.AUTHENTICATION_REQUIRED)
    return row["admin_id"]


def _can_sign(passkey: BrokerPasskey, kind: str, params: dict[str, Any]) -> bool:
    """Refuse a passkey that confirms its own revocation. Thus a working passkey remains."""
    return kind != "passkey.revoke" or passkey.reference != params["passkey"]


def _change(
    store: PasskeyStore, change: _Change, actor: str, params: dict[str, Any], now: int
) -> str | RegistrationKey:
    """Apply *change* in the transaction of the caller, then check the state that it leaves.

    The host can have taken the last passkey of an admin before. That does not
    stop a later change of another admin.
    """
    before = {key.admin_id for key in store.list_passkeys()}
    result = change.apply(store, actor, params, now)
    after = {key.admin_id for key in store.list_passkeys()}
    if any(_is_active_admin(store, admin_id) for admin_id in before - after):
        raise CeremonyError("the last passkey of an admin cannot be revoked", Code.REQUEST_STATE_CONFLICT)
    if not after:
        raise CeremonyError("the last admin with a passkey cannot be removed", Code.REQUEST_STATE_CONFLICT)
    return result


def _run_rules(
    store: PasskeyStore, kind: str, session_id: str, actor: str, params: dict[str, Any], now: int
) -> dict[str, Any]:
    """Apply the change, roll it back and return its canonical parameters."""
    change = _CHANGES.get(kind)
    if change is None or set(params) != change.params or not all(isinstance(value, str) for value in params.values()):
        raise CeremonyError("identity change is not valid", Code.INVALID_REQUEST)
    if "name" in params:
        params = params | {"name": normalized_name(params["name"])}
    if change.complete is not None:
        params = change.complete(store, session_id, params, now)
    store.connection.execute("SAVEPOINT identity_rules")
    try:
        _change(store, change, actor, params, now)
    finally:
        store.connection.execute("ROLLBACK TO identity_rules")
        store.connection.execute("RELEASE identity_rules")
    return params


def _store_event(
    store: PasskeyStore,
    ceremony: Ceremony,
    passkey: BrokerPasskey,
    credential: dict[str, Any],
    document: str,
    target: str,
    now: int,
) -> None:
    """Store the change with everything that a later check of the signature needs, except the public key.

    The key is in the record of the passkey. Only this table has the raw evidence.
    """
    response = credential["response"]
    store.connection.execute(
        """
        INSERT INTO broker_identity_events (
            created_at, kind, actor, target, document, digest, purpose, nonce, passkey,
            authenticator_data, client_data, signature, actor_name
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            now,
            json.loads(document)["kind"],
            passkey.admin_id,
            target,
            document,
            sha256(document.encode()),
            ceremony.purpose,
            ceremony.nonce,
            passkey.reference,
            *(b64decode(response[name]) for name in ("authenticatorData", "clientDataJSON", "signature")),
            # The name before the change, which can be a new name of the actor.
            passkey.operator,
        ),
    )


def _rename_admin(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> str:
    """Give the actor a new name. The identity, the passkeys and earlier records do not change."""
    name, execute = free_admin_name(store, params["name"], actor), store.connection.execute
    execute("UPDATE broker_admins SET display_name = ? WHERE admin_id = ?", (name, actor))
    # An earlier release shows this copy.
    execute(
        "UPDATE broker_passkeys SET operator = ? "
        "WHERE credential_id IN (SELECT credential_id FROM broker_passkey_records WHERE admin_id = ?)",
        (name, actor),
    )
    return actor


def _rename_passkey(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> str:
    """Give a new name to an active passkey of the actor."""
    name, execute = normalized_name(params["name"]), store.connection.execute
    passkey = _active_passkey(store, params["passkey"])
    if passkey.admin_id != actor:
        raise CeremonyError("passkey belongs to another admin", Code.ACCESS_DENIED)
    _require_free_passkey_name(store, name, actor, passkey.credential_id)
    execute("UPDATE broker_passkey_records SET name = ? WHERE credential_id = ?", (name, passkey.credential_id))
    return passkey.reference


def _require_free_passkey_name(store: PasskeyStore, name: str, admin_id: str, credential_id: str = "") -> None:
    others = store.connection.execute(
        "SELECT name FROM broker_passkey_records WHERE admin_id = ? AND revoked_at IS NULL AND credential_id != ?",
        (admin_id, credential_id),
    )
    _require_free_name(name, others.fetchall())


def require_passkey_slot(store: PasskeyStore, admin_id: str) -> None:
    """Refuse one more passkey for an admin who has the permitted number."""
    if sum(key.admin_id == admin_id for key in store.list_passkeys()) >= MAX_PASSKEYS:
        raise CeremonyError(f"an admin can have at most {MAX_PASSKEYS} passkeys", Code.REQUEST_STATE_CONFLICT)


def open_candidate(store: PasskeyStore, registration_id: str, now: int) -> sqlite3.Row:
    """Return the row of a registration with a new passkey that has no authority yet, or refuse."""
    row = store.connection.execute(
        "SELECT * FROM broker_registrations "
        "WHERE registration_id = ? AND expires_at >= ? AND credential_id IS NOT NULL",
        (registration_id, now),
    ).fetchone()
    if row is None:
        raise CeremonyError(_NO_CANDIDATE, Code.REQUEST_STATE_CONFLICT)
    return row


def _describe_candidate(store: PasskeyStore, session_id: str, params: dict[str, Any], now: int) -> dict[str, Any]:
    """Add the hash and the algorithm of the new passkey, which this session registered, to the document."""
    # Only a registration needs the packages of the ``server`` extra.
    from .algorithms import algorithm_name

    row = open_candidate(store, params["registration"], now)
    if row["purpose"] != "add" or row["session_id"] != session_id:
        raise CeremonyError(_NO_CANDIDATE, Code.REQUEST_STATE_CONFLICT)
    return params | {"algorithm": algorithm_name(row["public_key"]), "candidate": _candidate_hash(row)}


def _candidate_hash(row: sqlite3.Row) -> str:
    document = {"credential_id": row["credential_id"], "public_key": b64encode(row["public_key"])}
    return sha256(canonical_json(document).encode())


def _add_passkey(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> str:
    """Give authority to exactly the candidate whose hash the actor confirmed, and close its registration."""
    row = open_candidate(store, params["registration"], now)
    if row["admin_id"] != actor or _candidate_hash(row) != params["candidate"]:
        raise CeremonyError(_NO_CANDIDATE, Code.REQUEST_STATE_CONFLICT)
    name, execute = normalized_name(params["name"]), store.connection.execute
    _require_free_passkey_name(store, name, actor)
    require_passkey_slot(store, actor)
    operator = execute("SELECT display_name FROM broker_admins WHERE admin_id = ?", (actor,)).fetchone()[0]
    passkey = BrokerPasskey(row["credential_id"], operator, row["public_key"], row["sign_count"])
    store.add_passkey(passkey, created_at=now)
    execute("UPDATE broker_passkey_records SET name = ? WHERE credential_id = ?", (name, passkey.credential_id))
    execute("DELETE FROM broker_registrations WHERE registration_id = ?", (params["registration"],))
    return passkey.reference


def _require_new_admin(store: PasskeyStore, name: str) -> None:
    """Refuse one more active admin with a name that is in use, or above the limit."""
    others = store.connection.execute("SELECT display_name FROM broker_admins WHERE removed_at IS NULL").fetchall()
    _require_free_name(name, others)
    if len(others) >= MAX_ADMINS:
        raise CeremonyError("too many admins are active", Code.REQUEST_STATE_CONFLICT)


def _create_invitation(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> RegistrationKey:
    """Open the registration of a new admin. Its token gives only the right to propose a passkey."""
    from .registrations import open_invitation

    # Before a person registers a passkey that cannot be used.
    _require_new_admin(store, params["name"])
    algorithms = [int(number) for number in params["algorithms"].split(",")]
    return open_invitation(store, actor, params["name"], algorithms, now)


def _describe_invitation(store: PasskeyStore, session_id: str, params: dict[str, Any], now: int) -> dict[str, Any]:
    """Add the name of the invited person to the document. It stays there after the invitation ends."""
    row = store.connection.execute(
        "SELECT name FROM broker_registrations "
        "WHERE registration_id = ? AND purpose = 'invitation' AND expires_at >= ?",
        (params["invitation"], now),
    ).fetchone()
    if row is None:
        raise CeremonyError("invitation is not open", Code.REQUEST_STATE_CONFLICT)
    return params | {"name": row["name"]}


def _cancel_invitation(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> str:
    """End an invitation of any admin, with its passkey if one is registered."""
    from .registrations import RegistrationPurpose, end_registration

    end_registration(store, RegistrationPurpose.INVITATION, params["invitation"], now)
    return params["invitation"]


def _describe_invited(store: PasskeyStore, session_id: str, params: dict[str, Any], now: int) -> dict[str, Any]:
    """Check the comparison code, and put the exact passkey in the document instead of it.

    Only the code shows that the invited person registered the passkey, and not a
    person who took the link. So nothing stores the code. A wrong code changes
    nothing: it has 60 bits, so nobody can guess it.
    """
    from .algorithms import algorithm_name
    from .registrations import require_candidate

    registration_id = params["invitation"]
    row = _invited_candidate(store, registration_id, now)
    require_candidate(store, registration_id, now, params["code"])
    return {
        "algorithm": algorithm_name(row["public_key"]),
        "candidate": _candidate_hash(row),
        "invitation": registration_id,
        "name": row["name"],
    }


def _invited_candidate(store: PasskeyStore, registration_id: str, now: int) -> sqlite3.Row:
    row = open_candidate(store, registration_id, now)
    if row["purpose"] != "invitation":
        raise CeremonyError(_NO_CANDIDATE, Code.REQUEST_STATE_CONFLICT)
    return row


def _add_admin(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> str:
    """Make the invited person an admin with exactly the passkey whose hash the actor confirmed."""
    row = _invited_candidate(store, params["invitation"], now)
    if _candidate_hash(row) != params["candidate"]:
        raise CeremonyError(_NO_CANDIDATE, Code.REQUEST_STATE_CONFLICT)
    _require_new_admin(store, row["name"])
    passkey = BrokerPasskey(
        row["credential_id"], row["name"], row["public_key"], row["sign_count"], user_handle=row["user_handle"]
    )
    # The event has the admin who confirmed, who can be another one than the inviting admin.
    admin_id = store.add_passkey(passkey, created_at=now, created_by=row["created_by"])
    store.connection.execute("DELETE FROM broker_registrations WHERE registration_id = ?", (params["invitation"],))
    return admin_id


def _revoke_passkey(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> str:
    """End the authority of one passkey of any admin, and the sessions that it opened."""
    passkey = _active_passkey(store, params["passkey"])
    _revoke(store, actor, "credential_id", passkey.credential_id, now)
    return passkey.reference


def _remove_admin(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> str:
    """Remove an admin, who can be the actor, with all passkeys, sessions and open registrations.

    A recovery stays, because only the host can end it.
    """
    admin_id = _active_admin(store, params["admin"])
    store.connection.execute("UPDATE broker_admins SET removed_at = ? WHERE admin_id = ?", (now, admin_id))
    _end_access(store, actor, admin_id, now)
    return admin_id


def _end_access(store: PasskeyStore, actor: str, admin_id: str, now: int) -> None:
    """Revoke the passkeys of an admin and end the sessions, open registrations and created invitations."""
    store.connection.execute(
        "DELETE FROM broker_registrations WHERE (admin_id = ? OR created_by = ?) AND purpose != 'recovery'",
        (admin_id, admin_id),
    )
    _revoke(store, actor, "admin_id", admin_id, now)


def _revoke(store: PasskeyStore, actor: str, column: str, value: str, now: int) -> int:
    """Revoke the passkeys whose *column* is *value*, and return the number of ended sessions.

    The record stays with its public key, so earlier evidence can be verified.
    The row for the present passkeys goes, so an earlier release refuses them too.
    """
    execute = store.connection.execute
    execute(
        f"DELETE FROM broker_passkeys WHERE credential_id IN "
        f"(SELECT credential_id FROM broker_passkey_records WHERE {column} = ?)",
        (value,),
    )
    execute(
        f"UPDATE broker_passkey_records SET revoked_at = ?, revoked_by = ? WHERE {column} = ? AND revoked_at IS NULL",
        (now, actor, value),
    )
    # A session of an earlier release does not name its passkey, so it ends too.
    return _end_sessions(store, f"{column} = ? OR admin_id IS NULL", value)


def _end_session(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> str:
    if not _end_sessions(store, "session_id = ?", params["session"]):
        raise CeremonyError("session does not exist", Code.REQUEST_STATE_CONFLICT)
    return params["session"]


def _sign_out_admin(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> str:
    admin_id = _active_admin(store, params["admin"])
    _end_sessions(store, "admin_id = ?", admin_id)
    return admin_id


def _sign_out_all(store: PasskeyStore, actor: str, params: dict[str, Any], now: int) -> str:
    _end_sessions(store, "TRUE")
    return "all"


def _end_sessions(store: PasskeyStore, condition: str, *values: str) -> int:
    """Delete the sessions with their proposed changes, and return their number."""
    execute = store.connection.execute
    # Only the host command works on a database without this table.
    if store.has_table("broker_identity_pending"):
        execute(
            "DELETE FROM broker_identity_pending WHERE session_id IN "
            f"(SELECT session_id FROM broker_operator_sessions WHERE {condition})",
            values,
        )
    return execute(f"DELETE FROM broker_operator_sessions WHERE {condition}", values).rowcount


def _active_passkey(store: PasskeyStore, reference: str) -> BrokerPasskey:
    for passkey in store.list_passkeys():
        if passkey.reference == reference:
            return passkey
    raise CeremonyError("passkey is not active", Code.REQUEST_STATE_CONFLICT)


def _is_active_admin(store: PasskeyStore, admin_id: str) -> bool:
    query = "SELECT 1 FROM broker_admins WHERE admin_id = ? AND removed_at IS NULL"
    return store.connection.execute(query, (admin_id,)).fetchone() is not None


def _active_admin(store: PasskeyStore, admin_id: str) -> str:
    if not _is_active_admin(store, admin_id):
        raise CeremonyError("admin is not active", Code.REQUEST_STATE_CONFLICT)
    return admin_id


@dataclass(frozen=True)
class _Change:
    """One kind of change. ``apply`` checks its own rules and returns the target.

    Only a new invitation returns its key instead, because its token must reach the admin.
    ``audit`` gives the event name as text, because a test reads all names from the source.
    ``complete`` adds what the broker knows to the parameters of a session, before the admin sees them.
    """

    params: frozenset[str]
    apply: Callable[[PasskeyStore, str, dict[str, Any], int], str | RegistrationKey]
    audit: Callable[[PasskeyStore, str, str, int], None]
    complete: Callable[[PasskeyStore, str, dict[str, Any], int], dict[str, Any]] | None = None


_CHANGES = {
    "admin.rename": _Change(
        frozenset({"name"}),
        _rename_admin,
        lambda store, change, summary, now: append_event(store, change, "admin_renamed", summary, now),
    ),
    "passkey.rename": _Change(
        frozenset({"name", "passkey"}),
        _rename_passkey,
        lambda store, change, summary, now: append_event(store, change, "passkey_renamed", summary, now),
    ),
    "passkey.add": _Change(
        frozenset({"name", "registration"}),
        _add_passkey,
        lambda store, change, summary, now: append_event(store, change, "passkey_added", summary, now),
        _describe_candidate,
    ),
    "passkey.revoke": _Change(
        frozenset({"passkey"}),
        _revoke_passkey,
        lambda store, change, summary, now: append_event(store, change, "passkey_revoked", summary, now),
    ),
    "invitation.create": _Change(
        # The caller gives the algorithms, because only the deployment knows them.
        frozenset({"algorithms", "name"}),
        _create_invitation,
        lambda store, change, summary, now: append_event(store, change, "invitation_created", summary, now),
    ),
    "invitation.cancel": _Change(
        frozenset({"invitation"}),
        _cancel_invitation,
        lambda store, change, summary, now: append_event(store, change, "invitation_cancelled", summary, now),
        _describe_invitation,
    ),
    "admin.add": _Change(
        frozenset({"code", "invitation"}),
        _add_admin,
        lambda store, change, summary, now: append_event(store, change, "admin_added", summary, now),
        _describe_invited,
    ),
    "admin.remove": _Change(
        frozenset({"admin"}),
        _remove_admin,
        lambda store, change, summary, now: append_event(store, change, "admin_removed", summary, now),
    ),
    "session.end": _Change(
        frozenset({"session"}),
        _end_session,
        lambda store, change, summary, now: append_event(store, change, "session_ended", summary, now),
    ),
    "admin.sign-out": _Change(
        frozenset({"admin"}),
        _sign_out_admin,
        lambda store, change, summary, now: append_event(store, change, "admin_signed_out", summary, now),
    ),
    "session.end-all": _Change(
        frozenset(),
        _sign_out_all,
        lambda store, change, summary, now: append_event(store, change, "all_sessions_ended", summary, now),
    ),
}


# -- Changes of the host command ---------------------------------------------
#
# A person with access to the database file already has this authority. The
# command works on the database of each release, and uses only its tables. Only
# a recovery needs the present schema. The caller holds the transaction.


def revoke_on_host(store: PasskeyStore, credential_id: str, now: int) -> int:
    """Revoke one passkey, also the last one, and return the number of ended sessions.

    A passkey without a record loses its row too, because an earlier release accepts it.
    """
    execute = store.connection.execute
    execute("DELETE FROM broker_passkeys WHERE credential_id = ?", (credential_id,))
    _close_bootstrap(store, now)
    if store.has_table("broker_passkey_records"):
        ended = _revoke(store, HOST, "credential_id", credential_id, now)
    else:
        # A session of an earlier release does not name its passkey.
        ended = _end_sessions(store, "TRUE") if store.has_table("broker_operator_sessions") else 0
    target = BrokerPasskey(credential_id, "", b"", 0).reference
    summary, total = _store_host_event(store, "passkey.revoke", target, now)
    append_event(store, HOST, "passkey_revoked", summary, now, total=total)
    return ended


def recover_on_host(store: PasskeyStore, passkey: BrokerPasskey, now: int, *, remove_others: bool) -> int:
    """Make *passkey* the only one of its admin, and return the number of the other admins that were removed.

    Without an ID in *passkey*, the admin is new. A removed admin is active again
    with the same identity. The name and the limit are checked after the removal
    of the others, so that a hostile admin cannot block the recovery with them.
    """
    execute, admin_id = store.connection.execute, passkey.admin_id
    removed = _remove_others(store, admin_id, now) if remove_others else 0
    if not _is_active_admin(store, admin_id):
        _require_new_admin(store, passkey.operator)
        execute("UPDATE broker_admins SET removed_at = NULL WHERE admin_id = ?", (admin_id,))
    if admin_id:
        _end_access(store, HOST, admin_id, now)
    _close_bootstrap(store, now)
    admin_id = store.add_passkey(passkey, created_at=now, created_by=HOST)
    summary, total = _store_host_event(store, "admin.recover", admin_id, now)
    append_event(
        store, HOST, "admin_recovered", f"{summary}, passkey {passkey.reference[:16]}", now, total=total
    )
    return removed


def _remove_others(store: PasskeyStore, admin_id: str, now: int) -> int:
    """Remove each admin except *admin_id*, each passkey without an admin, all sessions and all registrations."""
    execute = store.connection.execute
    others = execute("SELECT admin_id FROM broker_admins WHERE removed_at IS NULL AND admin_id != ?", (admin_id,))
    removed = [_remove_admin(store, HOST, {"admin": row["admin_id"]}, now) for row in others.fetchall()]
    for target in removed:
        _CHANGES["admin.remove"].audit(store, HOST, _store_host_event(store, "admin.remove", target, now)[0], now)
    query = (
        "SELECT credential_id FROM broker_passkeys "
        "WHERE credential_id NOT IN (SELECT credential_id FROM broker_passkey_records WHERE admin_id = ?)"
    )
    # An earlier release accepts them.
    for row in execute(query, (admin_id,)).fetchall():
        revoke_on_host(store, row["credential_id"], now)
    execute("DELETE FROM broker_registrations WHERE purpose != 'recovery'")
    _end_sessions(store, "TRUE")
    return len(removed)


def _close_bootstrap(store: PasskeyStore, now: int) -> None:
    """Close the bootstrap enrollment, which would else be open while there is no passkey."""
    store.connection.execute("INSERT OR IGNORE INTO broker_bootstrap_state VALUES ('consumed', ?)", (now,))


def sign_out_on_host(store: PasskeyStore, session_id: str | None, now: int) -> int:
    """End one session, or all with ``None``, and return their number."""
    if not store.has_table("broker_operator_sessions"):
        return 0
    if session_id is None:
        ended = _end_sessions(store, "TRUE")
        if ended:
            summary, total = _store_host_event(store, "session.end-all", "all", now)
            append_event(store, HOST, "all_sessions_ended", summary, now, total=total)
    else:
        ended = _end_sessions(store, "session_id = ?", session_id)
        if ended:
            summary, total = _store_host_event(store, "session.end", session_id, now)
            append_event(store, HOST, "session_ended", summary, now, total=total)
    return ended


def _store_host_event(store: PasskeyStore, kind: str, target: str, now: int) -> tuple[str, bool]:
    """Store the event, which has no evidence. Return the audit summary and whether the database has totals."""
    if store.has_table("broker_identity_events"):
        store_plain_event(store, kind, HOST, target, now)
    return f"{HOST}, target {target[:36]}", store.has_table("broker_event_totals")


def store_plain_event(store: PasskeyStore, kind: str, actor: str, target: str, now: int) -> None:
    """Store the event of a change without a session and an assertion. The caller holds the transaction."""
    store.connection.execute(
        "INSERT INTO broker_identity_events (created_at, kind, actor, target) VALUES (?, ?, ?, ?)",
        (now, kind, actor, target),
    )

"""Registrations of new passkeys. The result is a candidate, which has no authority.

A candidate is only a row of ``broker_registrations``. Sign-in and approval read
``ACTIVE_PASSKEYS``, which does not know this table. A later, authorized change
gives the authority. Only the bootstrap enrollment does both in one transaction,
because nobody can authorize it yet. The host command opens and finishes a
recovery, and the Security page opens one for an added passkey. A confirmed
change opens an invitation. This module needs the ``server`` extra.

The functions that open or end a registration, and `require_candidate`, run in
the transaction of the caller, together with the decision that permits them.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .admins import (
    HOST,
    free_admin_name,
    normalized_name,
    open_candidate,
    recover_on_host,
    require_passkey_slot,
    session_admin,
    store_plain_event,
)
from .algorithms import PASSKEY_ALGORITHMS, algorithm_name
from .audit import append_event
from .canonical import b64encode, canonical_json, sha256
from .ceremony import CeremonyError, Purpose, begin, decision
from .codes import Code
from .maintenance import Job
from .passkeys import CHALLENGE_TTL_SECONDS, BrokerPasskey, PasskeyStore, RegistrationVerifier

#: The refusal of a bootstrap that can never be used again.
BOOTSTRAP_CLOSED = "enrollment bootstrap is unavailable"
MAX_OPEN_INVITATIONS = 5
#: Crockford base32: no I, L, O and U. `_same_code` reads the first three as the digits they look like.
_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CODE_LENGTH = 12
_LOOKALIKES = str.maketrans("OIL", "011", "- ")


class RegistrationPurpose(StrEnum):
    """Why a passkey is registered. ``core.admins`` knows the text of ``recovery``."""

    BOOTSTRAP = "bootstrap"
    ADD = "add"
    INVITATION = "invitation"
    RECOVERY = "recovery"


#: The time for the registration and its confirmation together.
LIFETIME_SECONDS = {
    RegistrationPurpose.BOOTSTRAP: CHALLENGE_TTL_SECONDS,
    # One challenge for the new passkey, and then one for the change that confirms it.
    RegistrationPurpose.ADD: 2 * CHALLENGE_TTL_SECONDS,
    RegistrationPurpose.INVITATION: 24 * 60 * 60,
    RegistrationPurpose.RECOVERY: 15 * 60,
}


@dataclass(frozen=True)
class RegistrationKey:
    """What a caller must show to use a registration.

    That is the token for an invitation and a recovery, the ID and the session
    for an added passkey, and the ID for the bootstrap.
    """

    registration_id: str = ""
    session_id: str | None = None
    #: The database has only its SHA-256.
    token: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class RegistrationStart:
    """The values for the WebAuthn options of one attempt."""

    challenge: bytes
    user_handle: bytes
    name: str
    purpose: RegistrationPurpose
    algorithms: list[int]
    #: The active passkeys of all admins.
    exclude: list[BrokerPasskey]


# -- Open and end ------------------------------------------------------------


def open_bootstrap(store: PasskeyStore, name: str, now: int) -> RegistrationKey:
    """Open the registration of the first admin. The caller has checked the enrollment key and that it is unused."""
    name = free_admin_name(store, name)
    key = _open(store, RegistrationPurpose.BOOTSTRAP, "bootstrap", now, name=name)
    append_event(store, key.registration_id, "passkey_enrollment_started", f"enrollment for {name}", now)
    return key


def open_addition(store: PasskeyStore, session_id: str, algorithms: Sequence[int], now: int) -> RegistrationKey:
    """Open the registration of one more passkey for the admin of an active session."""
    admin_id = session_admin(store, session_id, now)
    # Before the authenticator creates a passkey that cannot be used.
    require_passkey_slot(store, admin_id)
    return _open(
        store, RegistrationPurpose.ADD, admin_id, now, algorithms, session_id=session_id, admin_id=admin_id
    )


def open_invitation(
    store: PasskeyStore, actor: str, name: str, algorithms: Sequence[int], now: int
) -> RegistrationKey:
    """Open the registration of a new admin, for the active admin *actor*."""
    name = free_admin_name(store, name)
    return _open(store, RegistrationPurpose.INVITATION, actor, now, algorithms, name=name)


def open_recovery(
    store: PasskeyStore, now: int, *, admin_id: str | None = None, name: str | None = None
) -> RegistrationKey:
    """Open a recovery on the host, for a present or removed admin or for a new one with *name*.

    A name that is in use is not refused here: the end of the recovery can remove its admin.
    """
    if (admin_id is None) == (name is None):
        raise CeremonyError("a recovery needs an admin or a name", Code.INVALID_REQUEST)
    name = None if name is None else normalized_name(name)
    return _open(store, RegistrationPurpose.RECOVERY, HOST, now, admin_id=admin_id, name=name)


def end_registration(store: PasskeyStore, purpose: RegistrationPurpose, registration_id: str, now: int) -> None:
    """Delete a registration with its candidate. Another *purpose* is refused, so a page cannot end a recovery."""
    query = "DELETE FROM broker_registrations WHERE registration_id = ? AND purpose = ?"
    if not store.connection.execute(query, (registration_id, purpose)).rowcount:
        raise CeremonyError("registration is not open", Code.REQUEST_STATE_CONFLICT)
    append_event(store, registration_id, "passkey_registration_ended", purpose, now)


def open_invitations(store: PasskeyStore, now: int) -> list[sqlite3.Row]:
    """Return what a person can see of each invitation: no token, no code and no key."""
    query = """
        SELECT r.registration_id, r.name, a.display_name AS invited_by, r.expires_at,
               r.credential_id IS NOT NULL AS registered
        FROM broker_registrations r LEFT JOIN broker_admins a ON a.admin_id = r.created_by
        WHERE r.purpose = ? AND r.expires_at >= ? ORDER BY r.expires_at
    """
    with store.lock:
        return store.connection.execute(query, (RegistrationPurpose.INVITATION, now)).fetchall()


def expiry_job(store: PasskeyStore) -> Job:
    """Delete the expired registrations. Their number is small, so one step is enough."""

    def expire(now: int) -> bool:
        with store.transaction():
            _delete_expired(store, now)
        return False

    return expire


def _open(
    store: PasskeyStore,
    purpose: RegistrationPurpose,
    created_by: str,
    now: int,
    algorithms: Sequence[int] = PASSKEY_ALGORITHMS,
    *,
    session_id: str | None = None,
    admin_id: str | None = None,
    name: str | None = None,
) -> RegistrationKey:
    """Store a registration. Except for an invitation, it replaces the earlier one of its purpose and session."""
    execute = store.connection.execute
    _delete_expired(store, now)
    user_handle = secrets.token_bytes(64)
    if admin_id is not None:
        admin = execute("SELECT user_handle FROM broker_admins WHERE admin_id = ?", (admin_id,)).fetchone()
        if admin is None:
            raise CeremonyError("admin does not exist", Code.REQUEST_STATE_CONFLICT)
        user_handle = admin["user_handle"]
    if purpose is not RegistrationPurpose.INVITATION:
        execute("DELETE FROM broker_registrations WHERE purpose = ? AND session_id IS ?", (purpose, session_id))
    elif (
        execute("SELECT COUNT(*) FROM broker_registrations WHERE purpose = ?", (purpose,)).fetchone()[0]
        >= MAX_OPEN_INVITATIONS
    ):
        raise CeremonyError("too many invitations are open", Code.REQUEST_STATE_CONFLICT)
    linked = purpose in (RegistrationPurpose.INVITATION, RegistrationPurpose.RECOVERY)
    key = RegistrationKey(str(uuid.uuid4()), session_id, b64encode(secrets.token_bytes(32)) if linked else None)
    execute(
        """
        INSERT INTO broker_registrations (
            registration_id, purpose, created_by, session_id, admin_id, name, user_handle, token_hash,
            algorithms, expires_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            key.registration_id,
            purpose,
            created_by,
            session_id,
            admin_id,
            name,
            user_handle,
            None if key.token is None else sha256(key.token.encode()),
            json.dumps([int(algorithm) for algorithm in algorithms]),
            now + LIFETIME_SECONDS[purpose],
        ),
    )
    append_event(store, key.registration_id, "passkey_registration_opened", f"{purpose} by {created_by}", now)
    return key


def _delete_expired(store: PasskeyStore, now: int) -> None:
    store.connection.execute("DELETE FROM broker_registrations WHERE expires_at < ?", (now,))


# -- Register ----------------------------------------------------------------


def begin_registration(store: PasskeyStore, key: RegistrationKey, now: int | None = None) -> RegistrationStart:
    """Start one attempt. A refused attempt uses up its challenge, but not the registration."""
    with store.lock:
        checked_at = now if now is not None else int(time.time())
        row = _find(store, key, checked_at)
        with store.transaction():
            _, challenge = begin(
                store,
                Purpose.REGISTRATION,
                row["registration_id"],
                _digest(row),
                now=checked_at,
                expires_at=min(checked_at + CHALLENGE_TTL_SECONDS, row["expires_at"]),
            )
            name = row["name"]
            if name is None:
                query = "SELECT display_name FROM broker_admins WHERE admin_id = ?"
                name = store.connection.execute(query, (row["admin_id"],)).fetchone()[0]
            return RegistrationStart(
                challenge,
                row["user_handle"],
                name,
                RegistrationPurpose(row["purpose"]),
                json.loads(row["algorithms"]),
                store.list_passkeys(),
            )


def accept_registration(
    store: PasskeyStore,
    key: RegistrationKey,
    credential: dict[str, Any],
    verifier: RegistrationVerifier,
    now: int | None = None,
) -> str:
    """Store the new passkey as the candidate of its registration and return the comparison code.

    The first success closes the registration for another passkey, and its token is used.
    """
    with _new_candidate(store, key, credential, verifier, now) as (row, checked_at):
        reference = BrokerPasskey(row["credential_id"], "", b"", 0).reference[:16]
        summary = f"{row['purpose']}: passkey {reference}, algorithm {algorithm_name(row['public_key'])}"
        append_event(store, row["registration_id"], "passkey_candidate_registered", summary, checked_at)
        return _comparison_code(row["registration_id"], row["credential_id"], row["public_key"])


def complete_bootstrap(
    store: PasskeyStore,
    key: RegistrationKey,
    credential: dict[str, Any],
    verifier: RegistrationVerifier,
    enrollment_key: str,
    now: int | None = None,
) -> BrokerPasskey:
    """Accept the first passkey and give it authority with its admin, all in one transaction or not at all.

    There is no assertion: the one-time bootstrap permits it.
    """
    with _new_candidate(store, key, credential, verifier, now) as (row, checked_at):
        if not store.consume_bootstrap(enrollment_key):
            raise CeremonyError(BOOTSTRAP_CLOSED, Code.REQUEST_STATE_CONFLICT)
        passkey = BrokerPasskey(
            row["credential_id"], row["name"], row["public_key"], row["sign_count"], user_handle=row["user_handle"]
        )
        admin_id = store.add_passkey(passkey, created_at=checked_at, created_by=row["created_by"])
        store_plain_event(store, "admin.bootstrap", row["created_by"], admin_id, checked_at)
        registration_id = row["registration_id"]
        store.connection.execute("DELETE FROM broker_registrations WHERE registration_id = ?", (registration_id,))
        summary = f"passkey enrolled for {passkey.operator}"
        append_event(store, registration_id, "passkey_enrolled", summary, checked_at)
        summary = f"bootstrap completed for {passkey.operator}"
        append_event(store, registration_id, "enrollment_bootstrap_completed", summary, checked_at)
        return passkey


@contextmanager
def _new_candidate(
    store: PasskeyStore,
    key: RegistrationKey,
    credential: dict[str, Any],
    verifier: RegistrationVerifier,
    now: int | None,
) -> Iterator[tuple[sqlite3.Row, int]]:
    """Store a candidate, and give its row and the time to the block, which runs in the same transaction."""
    with store.lock:
        registration_id = _find(store, key, now if now is not None else int(time.time()))["registration_id"]
    with decision(store, Purpose.REGISTRATION, registration_id, credential, now) as ceremony:
        checked_at = now if now is not None else int(time.time())
        row = _find(store, key, checked_at)
        new = ceremony.verify_registration(credential, _digest(row), verifier, json.loads(row["algorithms"]))
        _delete_expired(store, checked_at)
        execute = store.connection.execute
        candidates = execute("SELECT 1 FROM broker_registrations WHERE credential_id = ?", (new.credential_id,))
        if store.was_accepted(new.credential_id) or candidates.fetchone():
            raise CeremonyError("passkey is already registered")
        execute(
            "UPDATE broker_registrations SET credential_id = ?, public_key = ?, sign_count = ? "
            "WHERE registration_id = ?",
            (new.credential_id, new.public_key, new.sign_count, registration_id),
        )
        query = "SELECT * FROM broker_registrations WHERE registration_id = ?"
        yield execute(query, (registration_id,)).fetchone(), checked_at


def require_candidate(
    store: PasskeyStore, registration_id: str, now: int, code: str | None = None
) -> sqlite3.Row:
    """Return the row of an open candidate, or refuse.

    An invitation and a recovery need the comparison code, because another
    person could have used the link first.
    """
    row = open_candidate(store, registration_id, now)
    expected = _comparison_code(registration_id, row["credential_id"], row["public_key"])
    if (code is not None or row["token_hash"] is not None) and not _same_code(code or "", expected):
        raise CeremonyError("comparison code does not match")
    return row


def finish_recovery(
    store: PasskeyStore, code: str, now: int, *, remove_others: bool = False
) -> tuple[BrokerPasskey, int]:
    """Give authority to the candidate of the open recovery, if *code* is its comparison code.

    Return the passkey with the present name of its admin, and the number of
    removed admins. A refusal changes nothing, so the code can be entered again.
    """
    registration_id, execute = HOST, store.connection.execute
    try:
        with store.transaction():
            query = "SELECT registration_id FROM broker_registrations WHERE purpose = ? AND expires_at >= ?"
            opened = execute(query, (RegistrationPurpose.RECOVERY, now)).fetchone()
            if opened is None:
                raise CeremonyError("no recovery is open", Code.REQUEST_STATE_CONFLICT)
            registration_id = opened["registration_id"]
            row = require_candidate(store, registration_id, now, code)
            name = row["name"]
            if row["admin_id"] is not None:
                query = "SELECT display_name FROM broker_admins WHERE admin_id = ?"
                name = execute(query, (row["admin_id"],)).fetchone()[0]
            passkey = BrokerPasskey(
                row["credential_id"],
                name,
                row["public_key"],
                row["sign_count"],
                row["admin_id"] or "",
                row["user_handle"],
            )
            removed = recover_on_host(store, passkey, now, remove_others=remove_others)
            execute("DELETE FROM broker_registrations WHERE registration_id = ?", (registration_id,))
            return passkey, removed
    except CeremonyError as exc:
        append_event(store, registration_id, "passkey_registration_refused", f"recovery: {exc}", now)
        raise


def _find(store: PasskeyStore, key: RegistrationKey, now: int) -> sqlite3.Row:
    """Return the registration that *key* opens and that has no candidate yet.

    A used or expired one leaves an audit event. An unknown one does not, so
    that a caller without a key cannot fill the audit log.
    """
    with store.lock:
        if key.token is not None:
            condition, values = "token_hash = ?", (sha256(key.token.encode()),)
        else:
            condition = "registration_id = ? AND session_id IS ? AND token_hash IS NULL"
            values = (key.registration_id, key.session_id)
        row = store.connection.execute(f"SELECT * FROM broker_registrations WHERE {condition}", values).fetchone()
        if row is None:
            raise CeremonyError("registration is not open", Code.REQUEST_STATE_CONFLICT)
        if row["session_id"] is not None:
            session_admin(store, row["session_id"], now)
        if row["expires_at"] < now or row["credential_id"] is not None:
            reason = "registration is expired" if row["expires_at"] < now else "registration is already used"
            append_event(store, row["registration_id"], "passkey_registration_refused", reason, now)
            raise CeremonyError(reason, Code.REQUEST_STATE_CONFLICT)
    return row


def _digest(row: sqlite3.Row) -> str:
    """Return the digest that binds a challenge to the content of the registration."""
    document = {name: row[name] for name in ("registration_id", "purpose", "admin_id", "name", "algorithms")}
    return sha256(canonical_json(document | {"user_handle": b64encode(row["user_handle"])}).encode())


def _comparison_code(registration_id: str, credential_id: str, public_key: bytes) -> str:
    """Return the first 60 bits of a hash as 12 characters."""
    document = {
        "credential_id": credential_id,
        "public_key": b64encode(public_key),
        "registration_id": registration_id,
        "schema": "privilege-broker/comparison-code/v1",
    }
    number = int.from_bytes(hashlib.sha256(canonical_json(document).encode()).digest()[:8], "big") >> 4
    return "".join(_CODE_ALPHABET[number >> 5 * place & 31] for place in reversed(range(_CODE_LENGTH)))


def _same_code(typed: str, expected: str) -> bool:
    """Compare in constant time. Case, spaces, hyphens and similar characters do not matter."""
    return secrets.compare_digest(typed.upper().translate(_LOOKALIKES).encode(), expected.encode())

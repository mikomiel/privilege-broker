"""One passkey ceremony for every decision: begin, consume, verify, refuse.

A challenge belongs to one purpose, one subject and the digest of the document
that the operator decides on. The first attempt uses it up, also if it fails.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
import time
import uuid
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal, Protocol

from .audit import append_event
from .canonical import b64decode, b64encode, canonical_json
from .codes import Code, RefusedError
from .passkeys import BrokerPasskey, PasskeyStore, RegistrationResult, RegistrationVerifier

_LOG = logging.getLogger(__name__)

#: Open approvals of one request. One more replaces the oldest.
MAX_OPEN_CEREMONIES = 20


class Purpose(StrEnum):
    """What a passkey decides, or that it is new. The database does not check this list."""

    SIGN_IN = "sign-in"
    PVE_APPROVAL = "pve-approval"
    UNIFI_APPROVAL = "unifi-approval"
    IDENTITY_CHANGE = "identity-change"
    REGISTRATION = "registration"


class CeremonyError(RefusedError):
    """A refusal with a fixed text, which is safe for the browser and the audit log.

    Each failure of the passkey check itself has the same code.
    """

    def __init__(self, detail: str, code: Code = Code.PASSKEY_REFUSED) -> None:
        super().__init__(detail, code)


class AssertionVerifier(Protocol):
    """Verifies a WebAuthn assertion for an existing passkey."""

    def verify(self, credential: dict[str, Any], challenge: bytes, passkey: BrokerPasskey) -> tuple[str, int]: ...


@dataclass
class Ceremony:
    purpose: Purpose
    subject: str
    nonce: bytes
    expires_at: int
    #: Set by verify() and verify_registration(). Without it, decision() does not commit.
    verified: bool = field(default=False, init=False)

    def challenge(self, digest: str) -> bytes:
        """Return the challenge for the document with *digest*."""
        document = {
            "deadline": self.expires_at,
            "digest": digest,
            "nonce": b64encode(self.nonce),
            "purpose": self.purpose,
            "subject": self.subject,
        }
        return hashlib.sha256(canonical_json(document).encode("ascii")).digest()

    def require_open(self, now: int | None = None) -> None:
        """Refuse after the deadline."""
        if self.expires_at < _time(now):
            raise CeremonyError("challenge is expired or missing")

    def verify(
        self, store: PasskeyStore, credential: dict[str, Any], digest: str, verifier: AssertionVerifier
    ) -> BrokerPasskey:
        """Verify the assertion in the transaction of the decision and store the new counter.

        *digest* is the digest of the document as it is now, so an assertion for
        an earlier content of the document fails.
        """
        credential_id = credential.get("id")
        passkey = store.get_passkey(credential_id) if isinstance(credential_id, str) else None
        if passkey is None:
            raise CeremonyError("credential is not registered")
        if not _user_handle_matches(credential, passkey.user_handle):
            raise CeremonyError("user handle does not belong to the passkey")
        try:
            operator, sign_count = verifier.verify(credential, self.challenge(digest), passkey)
        except ValueError:
            raise CeremonyError("passkey assertion verification failed") from None
        if operator != passkey.operator:
            raise CeremonyError("credential operator mismatch")
        store.set_sign_count(passkey.credential_id, sign_count)
        self.verified = True
        return passkey

    def verify_registration(
        self, credential: dict[str, Any], digest: str, verifier: RegistrationVerifier, algorithms: Sequence[int]
    ) -> RegistrationResult:
        """Verify a new passkey, whose algorithm must be one of *algorithms*. This gives it no authority."""
        try:
            result = verifier.verify(credential, self.challenge(digest), algorithms)
        except RefusedError as exc:
            raise CeremonyError(str(exc), exc.code) from None
        except ValueError as exc:
            # Do not log the repr of the exception: a codec error has the complete text in it.
            _LOG.warning("passkey registration failed: %s: %r", type(exc).__name__, str(exc))
            raise CeremonyError("passkey registration verification failed") from None
        self.verified = True
        return result


def begin(
    store: PasskeyStore,
    purpose: Purpose,
    subject: str,
    digest: str,
    *,
    now: int,
    expires_at: int,
    limit: int = MAX_OPEN_CEREMONIES,
) -> tuple[str, bytes]:
    """Store a new ceremony in the transaction of the caller and return its ID and challenge."""
    ceremony = Ceremony(purpose, subject, secrets.token_bytes(32), expires_at)
    ceremony_id, challenge = str(uuid.uuid4()), ceremony.challenge(digest)
    execute = store.connection.execute
    execute("DELETE FROM broker_ceremonies WHERE expires_at < ?", (now,))
    execute(
        "INSERT INTO broker_ceremonies (ceremony_id, purpose, subject, challenge, nonce, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (ceremony_id, purpose, subject, challenge, ceremony.nonce, expires_at),
    )
    execute(
        """
        DELETE FROM broker_ceremonies WHERE sequence IN (
            SELECT sequence FROM broker_ceremonies WHERE purpose = ? AND subject = ?
            ORDER BY sequence DESC LIMIT -1 OFFSET ?
        )
        """,
        (purpose, subject, limit),
    )
    return ceremony_id, challenge


@contextmanager
def decision(
    store: PasskeyStore,
    purpose: Purpose,
    subject: str,
    credential: dict[str, Any],
    now: int | None = None,
    *,
    ceremony_id: str | None = None,
):
    """Use up the challenge, then run the decision in a second transaction.

    The challenge is the one with *ceremony_id*, or else the one that
    *credential* reports.

    The decision commits only if the block called `verify` with success and the
    deadline has not passed since. A refusal rolls the decision back and leaves
    its own audit event.

    A challenge that is unknown, or that belongs to another purpose or subject,
    is refused without a change: such an attempt must not use up the challenge
    of an operator or fill the audit log.
    """
    if ceremony_id is None:
        ceremony = _consume(store, purpose, subject, "challenge", _client_challenge(credential))
    else:
        ceremony = _consume(store, purpose, subject, "ceremony_id", ceremony_id)
    try:
        ceremony.require_open(now)
        with store.transaction():
            yield ceremony
            if not ceremony.verified:
                raise CeremonyError("no passkey was verified")
            # Verification and signing can outlast the deadline.
            ceremony.require_open(now)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, CeremonyError) else "the decision failed"
        append_event(store, subject, "passkey_ceremony_refused", f"{purpose}: {reason}", _time(now))
        raise


def _consume(
    store: PasskeyStore,
    purpose: Purpose,
    subject: str,
    column: Literal["challenge", "ceremony_id"],
    value: bytes | str,
) -> Ceremony:
    with store.transaction():
        row = store.connection.execute(
            f"SELECT * FROM broker_ceremonies WHERE {column} = ? AND purpose = ? AND subject = ?",
            (value, purpose, subject),
        ).fetchone()
        if row is None:
            raise CeremonyError("challenge is expired or missing")
        store.connection.execute("DELETE FROM broker_ceremonies WHERE sequence = ?", (row["sequence"],))
    return Ceremony(purpose, subject, row["nonce"], row["expires_at"])


def _client_challenge(credential: dict[str, Any]) -> bytes:
    """Return the challenge that the browser reports. It is only a lookup key."""
    try:
        client_data = json.loads(b64decode(credential["response"]["clientDataJSON"]))
        return b64decode(client_data["challenge"])
    except (KeyError, TypeError, ValueError, RecursionError):
        raise CeremonyError("credential client data is invalid") from None


def _user_handle_matches(credential: dict[str, Any], expected: bytes) -> bool:
    """Compare the user handle of the authenticator, if it returned one.

    A passkey that is not discoverable can return none, or an empty one.
    """
    response = credential.get("response")
    user_handle = response.get("userHandle") if isinstance(response, dict) else None
    if user_handle is None or user_handle == "":
        return True
    try:
        return b64decode(user_handle) == expected
    except (TypeError, ValueError, AttributeError):
        return False


def _time(now: int | None) -> int:
    return now if now is not None else int(time.time())

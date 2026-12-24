"""Registered passkeys, their counters and the one-time bootstrap enrollment."""

from __future__ import annotations

import logging
import secrets
import sqlite3
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .audit import append_event
from .codes import Code, RefusedError
from .store import Store

_LOG = logging.getLogger(__name__)

CHALLENGE_TTL_SECONDS = 300


@dataclass(frozen=True)
class BrokerPasskey:
    credential_id: str
    operator: str
    public_key: bytes
    sign_count: int


@dataclass(frozen=True)
class RegistrationResult:
    credential_id: str
    public_key: bytes
    sign_count: int


class RegistrationVerifier(Protocol):
    """Verifies a new WebAuthn credential registration."""

    def verify(self, credential: dict[str, Any], challenge: bytes) -> RegistrationResult: ...


def _passkey(row: sqlite3.Row) -> BrokerPasskey:
    return BrokerPasskey(row["credential_id"], row["operator"], row["public_key"], row["sign_count"])


class PasskeyStore(Store):
    """A store that also owns the passkey and enrollment tables."""

    def __init__(self, database: Path, enrollment_key: str = "") -> None:
        """*enrollment_key* is the configured bootstrap secret; empty disables bootstrap."""
        self._enrollment_key = enrollment_key
        super().__init__(database)

    def has_passkey(self) -> bool:
        """Return whether any broker passkey has been registered."""
        with self._lock:
            row = self._connection.execute("SELECT 1 FROM broker_passkeys LIMIT 1").fetchone()
        return row is not None

    def consume_bootstrap(self, enrollment_key: str) -> bool:
        """Atomically reserve the one-time enrollment bootstrap.

        *enrollment_key* must equal the key this store was configured with.
        The caller must have already completed WebAuthn verification.  When
        called inside a store transaction, its state change participates in
        that transaction so the bootstrap reservation and passkey creation
        commit together.
        """
        if not self._enrollment_key or not secrets.compare_digest(self._enrollment_key, enrollment_key):
            return False

        with self._lock:
            owns_transaction = not self._connection.in_transaction
            if owns_transaction:
                self._connection.execute("BEGIN IMMEDIATE")
            try:
                if self.has_passkey():
                    if owns_transaction:
                        self._connection.execute("COMMIT")
                    return False
                cursor = self._connection.execute(
                    "INSERT OR IGNORE INTO broker_bootstrap_state VALUES ('consumed', ?)",
                    (int(time.time()),),
                )
                if owns_transaction:
                    self._connection.execute("COMMIT")
                return cursor.rowcount == 1
            except Exception:
                if owns_transaction and self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise

    def audit_bootstrap_rejection(self, summary: str, now: int | None = None) -> None:
        """Record a rejected enrollment bootstrap without an enrollment ID."""
        with self._lock:
            append_event(
                self,
                "bootstrap",
                "enrollment_bootstrap_rejected",
                summary,
                now or int(time.time()),
            )

    def list_passkeys(self) -> list[BrokerPasskey]:
        with self._lock:
            rows = self._connection.execute("SELECT * FROM broker_passkeys").fetchall()
        return [_passkey(row) for row in rows]

    def get_passkey(self, credential_id: str) -> BrokerPasskey | None:
        """Return one registered passkey, or ``None``."""
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM broker_passkeys WHERE credential_id = ?", (credential_id,)
            ).fetchone()
        return None if row is None else _passkey(row)

    def set_sign_count(self, credential_id: str, sign_count: int) -> None:
        """Store the counter of an accepted assertion with the decision of the caller."""
        with self._lock:
            self._connection.execute(
                "UPDATE broker_passkeys SET sign_count = ? WHERE credential_id = ?",
                (sign_count, credential_id),
            )

    def get_pending_enrollment(self, enrollment_id: str, now: int | None = None) -> dict[str, Any]:
        """Return a pending, unexpired enrollment or raise ``ValueError``."""
        with self._lock:
            now = now if now is not None else int(time.time())
            row = self._connection.execute(
                "SELECT * FROM broker_enrollments WHERE enrollment_id = ?",
                (enrollment_id,),
            ).fetchone()
            if row is None or row["status"] != "pending" or row["expires_at"] < now:
                raise RefusedError("enrollment is not pending", Code.REQUEST_STATE_CONFLICT)
            return dict(row)

    def add_passkey(self, passkey: BrokerPasskey) -> None:
        """Insert or replace a passkey."""
        with self._lock:
            self._connection.execute(
                "INSERT OR REPLACE INTO broker_passkeys VALUES (?, ?, ?, ?)",
                (
                    passkey.credential_id,
                    passkey.operator,
                    passkey.public_key,
                    passkey.sign_count,
                ),
            )

    def begin_enrollment(self, operator: str, now: int | None = None) -> tuple[str, bytes, list[BrokerPasskey]]:
        """Start a passkey enrollment, returning (enrollment_id, challenge, existing_passkeys)."""
        normalized = operator.strip()
        if not 1 <= len(normalized) <= 100:
            raise RefusedError("operator must contain 1 to 100 characters", Code.INVALID_REQUEST)
        enrollment_id = str(uuid.uuid4())
        challenge = secrets.token_bytes(32)
        with self.transaction():
            now = now if now is not None else int(time.time())
            passkeys = self.list_passkeys()
            self._connection.execute(
                "INSERT INTO broker_enrollments VALUES (?, ?, ?, ?, 'pending')",
                (enrollment_id, normalized, challenge, now + CHALLENGE_TTL_SECONDS),
            )
            append_event(
                self,
                enrollment_id,
                "passkey_enrollment_started",
                f"enrollment for {normalized}",
                now,
            )
        return enrollment_id, challenge, passkeys

    def complete_enrollment(
        self,
        enrollment_id: str,
        credential: dict[str, Any],
        verifier: RegistrationVerifier,
        enrollment_key: str,
        now: int | None = None,
    ) -> BrokerPasskey:
        """Complete a passkey enrollment after WebAuthn registration."""
        with self._lock:
            checked_at = now if now is not None else int(time.time())
            enrollment = self._connection.execute(
                "SELECT * FROM broker_enrollments WHERE enrollment_id = ?",
                (enrollment_id,),
            ).fetchone()
            if enrollment is None or enrollment["status"] != "pending" or enrollment["expires_at"] < checked_at:
                raise RefusedError("enrollment is not pending", Code.REQUEST_STATE_CONFLICT)
            try:
                verified = verifier.verify(credential, enrollment["challenge"])
            except RefusedError:
                raise
            except ValueError as exc:
                # Do not log the repr of the exception: a codec error has the complete text in it.
                _LOG.warning("passkey registration failed: %s: %r", type(exc).__name__, str(exc))
                raise RefusedError("passkey registration verification failed", Code.PASSKEY_REFUSED) from None
            checked_at = now if now is not None else int(time.time())
            if enrollment["expires_at"] < checked_at:
                raise RefusedError("enrollment is not pending", Code.REQUEST_STATE_CONFLICT)
            passkey = BrokerPasskey(
                verified.credential_id,
                enrollment["operator"],
                verified.public_key,
                verified.sign_count,
            )
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                now = now if now is not None else int(time.time())
                if enrollment["expires_at"] < now:
                    raise RefusedError("enrollment is not pending", Code.REQUEST_STATE_CONFLICT)
                if self._connection.execute(
                    "SELECT 1 FROM broker_passkeys WHERE credential_id = ?",
                    (verified.credential_id,),
                ).fetchone():
                    raise RefusedError("passkey is already registered", Code.PASSKEY_REFUSED)
                if not self.consume_bootstrap(enrollment_key):
                    self._connection.execute(
                        "UPDATE broker_enrollments SET status = 'rejected' WHERE enrollment_id = ?",
                        (enrollment_id,),
                    )
                    append_event(
                        self,
                        enrollment_id,
                        "enrollment_bootstrap_rejected",
                        "bootstrap was already consumed or enrollment key was invalid",
                        now,
                    )
                    self._connection.execute("COMMIT")
                    raise RefusedError("enrollment bootstrap is unavailable", Code.REQUEST_STATE_CONFLICT)
                self._connection.execute(
                    "INSERT INTO broker_passkeys VALUES (?, ?, ?, ?)",
                    (
                        passkey.credential_id,
                        passkey.operator,
                        passkey.public_key,
                        passkey.sign_count,
                    ),
                )
                self._connection.execute(
                    "UPDATE broker_enrollments SET status = 'invalidated' WHERE status = 'pending'",
                )
                self._connection.execute(
                    "UPDATE broker_enrollments SET status = 'completed' WHERE enrollment_id = ?",
                    (enrollment_id,),
                )
                append_event(
                    self,
                    enrollment_id,
                    "passkey_enrolled",
                    f"passkey enrolled for {passkey.operator}",
                    now,
                )
                append_event(
                    self,
                    enrollment_id,
                    "enrollment_bootstrap_completed",
                    f"bootstrap completed for {passkey.operator}",
                    now,
                )
                self._connection.execute("COMMIT")
            except Exception:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise
        return passkey

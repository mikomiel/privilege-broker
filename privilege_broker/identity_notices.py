"""One notice for each applied change of the admins, with its delivery state in the event.

``broker_identity_events.notice`` is ``pending``, ``sent``, ``failed`` or
``disabled``. The change commits first, so no notice can delay or undo it.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from typing import Any

from .core.passkeys import BrokerPasskey
from .core.store import Store
from .notifications import Notifier, describe_error, identity_message

#: The pause doubles after each attempt, so the last one starts about two hours after the first.
ATTEMPTS = 7
#: Much longer than an attempt, because no other attempt of the same notice starts in this time.
RETRY_SECONDS = 120

_LOG = logging.getLogger("privilege_broker.identity_notices")


class IdentityNotices:
    """Send the pending notices. Without a *notifier*, they become ``disabled`` and are never sent."""

    def __init__(self, store: Store, origin: str, notifier: Notifier | None) -> None:
        self._store = store
        self._origin = origin
        self._notifier = notifier

    def send_first(self, sequence: int) -> None:
        """Make the first attempt for a new event, after the reply. Never raises: the maintenance task repeats it."""
        try:
            self.attempt(int(time.time()), sequence)
        except Exception as exc:  # noqa: BLE001 - the change is applied, and the reply is sent
            _LOG.warning("notice of identity change %d: %s; the next run tries again", sequence, type(exc).__name__)

    def attempt(self, now: int, sequence: int | None = None) -> bool:
        """Send one pending notice that is due, or only that of *sequence*, and return whether it was sent.

        The maintenance task calls this. A failure ends its run, so that a transport
        that does not answer blocks the other work only one time in each run.
        """
        row = self._claim(now, sequence)
        if row is None or self._notifier is None:
            return False
        number, attempt = row["sequence"], row["notice_attempts"] + 1
        try:
            # The database is not locked while the transport works.
            self._notifier.send(self._message(row))
        except Exception as exc:  # noqa: BLE001 - any failure means undelivered
            _LOG.warning(
                "notice of identity change %d failed, attempt %d of %d: %s",
                number, attempt, ATTEMPTS, describe_error(exc),
            )
            return False
        with self._store.transaction():
            self._store.connection.execute(
                "UPDATE broker_identity_events SET notice = 'sent' WHERE sequence = ?", (number,)
            )
        return True

    def _claim(self, now: int, sequence: int | None) -> sqlite3.Row | None:
        """Reserve one attempt in the database before it starts, so that no other thread or process makes it too.

        After a crash, the notice is due again at the end of the pause. The last
        attempt is ``failed`` from its start, and only a success changes that.
        """
        execute = self._store.connection.execute
        with self._store.transaction():
            if self._notifier is None:
                execute("UPDATE broker_identity_events SET notice = 'disabled' WHERE notice = 'pending'")
                return None
            row = execute(
                "SELECT * FROM broker_identity_events WHERE notice = 'pending' AND notice_due <= ? "
                "AND sequence = COALESCE(?, sequence) ORDER BY notice_attempts, sequence LIMIT 1",
                (now, sequence),
            ).fetchone()
            if row is not None:
                attempts = row["notice_attempts"] + 1
                execute(
                    "UPDATE broker_identity_events SET notice = ?, notice_attempts = ?, notice_due = ? "
                    "WHERE sequence = ?",
                    (
                        "pending" if attempts < ATTEMPTS else "failed",
                        attempts,
                        now + (RETRY_SECONDS << (attempts - 1)),
                        row["sequence"],
                    ),
                )
            return row

    def _message(self, row: sqlite3.Row) -> str:
        plain = self._notifier is not None and self._notifier.backend == "ntfy"
        return identity_message(**describe_change(self._store, row), origin=self._origin, plain=plain)


def describe_change(store: Store, row: sqlite3.Row) -> dict[str, Any]:
    """Return what a person sees of an event: a notice and the Security page show the same."""
    subject, target, owner = row["kind"].partition(".")[0], row["target"], None
    if target == "all":
        text = "all sessions"
    else:
        name, owner = target_name(store, subject, target)
        if subject == "invitation":
            # Its row is deleted, but the document has the name of the invited person.
            name = json.loads(row["document"])["params"]["name"]
        # A session is deleted, and a passkey without a record has no name.
        text = f"{subject} {name or target[:16]}"
    return {
        "kind": row["kind"],
        # The host and the bootstrap have no name.
        "actor": f"admin {row['actor_name']}" if row["actor_name"] else row["actor"],
        "target": text,
        "owner": owner,
        "created_at": row["created_at"],
    }


def target_name(store: Store, subject: str, target: str) -> tuple[str | None, str | None]:
    """Return the present name of an admin or a passkey, and the admin who owns the passkey.

    The rows of a removed admin and a revoked passkey stay, so they have a name too.
    """
    with store.lock:
        execute = store.connection.execute
        if subject == "admin":
            row = execute("SELECT display_name FROM broker_admins WHERE admin_id = ?", (target,)).fetchone()
            return (row[0] if row else None), None
        if subject == "passkey":
            query = (
                "SELECT r.credential_id, r.name, a.display_name "
                "FROM broker_passkey_records r JOIN broker_admins a ON a.admin_id = r.admin_id"
            )
            for credential_id, name, owner in execute(query):
                if BrokerPasskey(credential_id, "", b"", 0).reference == target:
                    return name, owner
    return None, None

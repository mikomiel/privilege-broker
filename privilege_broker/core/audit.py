"""The audit log: one event for each decision, in the transaction of the caller."""

from __future__ import annotations

from contextlib import nullcontext
from typing import Any

from .store import Store

#: Every name that the broker writes. The metrics show one total for each.
EVENTS = frozenset(
    {
        "admin_removed",
        "admin_renamed",
        "admin_signed_out",
        "all_sessions_ended",
        "approval_challenge_created",
        "certificate_gate_checked",
        "certificate_issued",
        "enrollment_bootstrap_completed",
        "enrollment_bootstrap_rejected",
        "execution_report_conflict",
        "execution_reported",
        "identity_proposal_refused",
        "lease_fetched",
        "notification_failed",
        "notification_sent",
        "operator_session_created",
        "passkey_adopted",
        "passkey_candidate_registered",
        "passkey_ceremony_refused",
        "passkey_enrolled",
        "passkey_enrollment_started",
        "passkey_registration_ended",
        "passkey_registration_opened",
        "passkey_registration_refused",
        "passkey_renamed",
        "passkey_revoked",
        "passkey_without_admin",
        "request_approved",
        "request_cancelled",
        "request_created",
        "request_denied",
        "request_expired",
        "session_ended",
        "unifi_execution_claimed",
        "unifi_execution_result",
        "unifi_request_approved",
        "unifi_request_created",
        "unifi_request_denied",
        "unifi_requests_pruned",
    }
)

#: The events that change who can approve. They are never deleted.
IDENTITY_EVENTS = frozenset(
    {
        "admin_removed",
        "enrollment_bootstrap_completed",
        "passkey_adopted",
        "passkey_enrolled",
        "passkey_revoked",
    }
)

#: No setting permits the deletion of a younger event.
MINIMUM_RETENTION_SECONDS = 90 * 24 * 60 * 60


def append_event(store: Store, request_id: str, event: str, summary: str, now: int, *, total: bool = True) -> None:
    """Append one event and add it to the total of its name.

    Both commit with the decision of the caller, or together in a transaction
    of their own when the caller has none. *total* is false only for the
    database of an earlier release, which has no totals. The migration counts
    the events that are present.
    """
    # Serialize the shared connection even for callers without a larger
    # transition; authority paths already hold the reentrant store lock.
    with store.lock, nullcontext() if store.connection.in_transaction else store.transaction():
        store.connection.execute(
            "INSERT INTO broker_audit_events (created_at, request_id, event, summary) VALUES (?, ?, ?, ?)",
            (now, request_id, event, summary[:500]),
        )
        if total:
            store.connection.execute(
                "INSERT INTO broker_event_totals (event, total) VALUES (?, 1) "
                "ON CONFLICT (event) DO UPDATE SET total = total + 1",
                (event,),
            )


def event_totals(store: Store) -> dict[str, int]:
    """Return the total of each stored name. A deletion of old events does not change it."""
    with store.lock:
        return {
            row["event"]: row["total"]
            for row in store.connection.execute("SELECT event, total FROM broker_event_totals")
        }


def list_events(store: Store, request_id: str) -> list[dict[str, Any]]:
    """Return all audit events for a request, ordered chronologically."""
    with store.lock:
        rows = store.connection.execute(
            "SELECT created_at, event, summary FROM broker_audit_events WHERE request_id = ? ORDER BY event_id",
            (request_id,),
        ).fetchall()
    return [dict(r) for r in rows]

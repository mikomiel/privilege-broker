"""The audit log: one event for each decision, in the transaction of the caller."""

from __future__ import annotations

from contextlib import nullcontext
from typing import Any

from .maintenance import Job
from .store import Store

#: Every name that the broker writes. The metrics show one total for each.
EVENTS = frozenset(
    {
        "admin_added",
        "admin_recovered",
        "admin_removed",
        "admin_renamed",
        "admin_signed_out",
        "all_sessions_ended",
        "approval_challenge_created",
        "approval_not_picked_up",
        "approval_withdrawn",
        "audit_rows_pruned",
        "certificate_gate_checked",
        "certificate_issued",
        "enrollment_bootstrap_completed",
        "enrollment_bootstrap_rejected",
        "execution_report_conflict",
        "execution_reported",
        "identity_proposal_refused",
        "invitation_cancelled",
        "invitation_created",
        "lease_fetched",
        "notification_failed",
        "notification_sent",
        "operator_session_created",
        "passkey_added",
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
        "pve_execution_claimed",
        "pve_execution_result",
        "pve_execution_result_conflict",
        "pve_execution_uncertain",
        "pve_outcome_checked",
        "pve_requests_pruned",
        "request_approved",
        "request_cancelled",
        "request_created",
        "request_denied",
        "request_expired",
        "session_ended",
        "unifi_execution_claimed",
        "unifi_approval_not_picked_up",
        "unifi_approval_withdrawn",
        "unifi_execution_result",
        "unifi_execution_uncertain",
        "unifi_outcome_checked",
        "unifi_request_approved",
        "unifi_request_created",
        "unifi_request_denied",
        "unifi_request_expired",
        "unifi_requests_pruned",
    }
)

#: The events that change who can approve. They are never deleted.
IDENTITY_EVENTS = frozenset(
    {
        "admin_added",
        "admin_recovered",
        "admin_removed",
        "enrollment_bootstrap_completed",
        "passkey_added",
        "passkey_adopted",
        "passkey_enrolled",
        "passkey_revoked",
    }
)

#: No setting permits the deletion of a younger event.
MINIMUM_RETENTION_SECONDS = 90 * 24 * 60 * 60
_RETENTION_BATCH_ROWS = 100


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


def retention_job(store: Store, retention_seconds: int) -> Job:
    """Delete old rows that no request needs, from one batch of the log in each step.

    A row is old enough only when the next row is older than the limit too. So the
    newest row stays. An export that was complete before the first deletion, and
    then runs more often than the limit, always finds the last row of its newest file.

    The position stays in memory. After the newest row, the job starts again at
    the first one, so it also finds the rows of a request that was deleted later.
    A run goes on while its steps delete rows. The caller refuses a retention
    below :data:`MINIMUM_RETENTION_SECONDS`.
    """
    position = 0

    def prune(now: int) -> bool:
        nonlocal position
        with store.transaction():
            rows = store.connection.execute(
                """
                SELECT event_id, event,
                    created_at < :cutoff
                    AND (
                        SELECT n.created_at FROM broker_audit_events AS n
                        WHERE n.event_id > a.event_id ORDER BY n.event_id LIMIT 1
                    ) < :cutoff
                    AND NOT EXISTS (SELECT 1 FROM broker_requests AS r WHERE r.request_id = a.request_id)
                    AND NOT EXISTS (SELECT 1 FROM unifi_broker_requests AS u WHERE u.request_id = a.request_id)
                    AS unused
                FROM broker_audit_events AS a WHERE event_id > :position ORDER BY event_id LIMIT :batch
                """,
                {"cutoff": max(now - retention_seconds, 0), "position": position, "batch": _RETENTION_BATCH_ROWS},
            ).fetchall()
            ids = [row["event_id"] for row in rows if row["unused"] and row["event"] not in IDENTITY_EVENTS]
            if ids:
                store.connection.executemany(
                    "DELETE FROM broker_audit_events WHERE event_id = ?", [(number,) for number in ids]
                )
                summary = f"deleted {len(ids)} audit row(s), first ID {ids[0]}, last ID {ids[-1]}"
                append_event(store, "audit-retention", "audit_rows_pruned", summary, now)
        # Only after the commit: a failed step reads the same rows again.
        position = rows[-1]["event_id"] if len(rows) == _RETENTION_BATCH_ROWS else 0
        return bool(ids) and position > 0

    return prune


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

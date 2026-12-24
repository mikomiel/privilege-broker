"""The audit log: one event for each decision, in the transaction of the caller."""

from __future__ import annotations

from typing import Any

from .store import Store


def append_event(store: Store, request_id: str, event: str, summary: str, now: int) -> None:
    """Append one event. Inside a transaction it commits with the decision."""
    # Serialize the shared connection even for callers without a larger
    # transition; authority paths already hold the reentrant store lock.
    with store.lock:
        store.connection.execute(
            "INSERT INTO broker_audit_events (created_at, request_id, event, summary) VALUES (?, ?, ?, ?)",
            (now, request_id, event, summary[:500]),
        )


def list_events(store: Store, request_id: str) -> list[dict[str, Any]]:
    """Return all audit events for a request, ordered chronologically."""
    with store.lock:
        rows = store.connection.execute(
            "SELECT created_at, event, summary FROM broker_audit_events WHERE request_id = ? ORDER BY event_id",
            (request_id,),
        ).fetchall()
    return [dict(r) for r in rows]

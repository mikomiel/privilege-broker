"""The withdrawal of an approval that nobody picked up, for both providers."""

from __future__ import annotations

from .audit import append_event
from .codes import Code, RefusedError
from .pickup import (
    PVE_EFFECTIVE_STATUS_SQL,
    PVE_NOT_PICKED_UP_SQL,
    UNIFI_EFFECTIVE_STATUS_SQL,
    UNIFI_NOT_PICKED_UP_SQL,
)
from .store import Store

#: Each table with the rules of its provider: the status with the expiry applied, and the missing pickup.
_TABLES = {
    "broker_requests": (PVE_EFFECTIVE_STATUS_SQL, PVE_NOT_PICKED_UP_SQL),
    "unifi_broker_requests": (UNIFI_EFFECTIVE_STATUS_SQL, UNIFI_NOT_PICKED_UP_SQL),
}


def withdraw_approval(store: Store, request_id: str, operator: str, now: int) -> None:
    """Cancel the approved request, or raise ``RefusedError``. The caller has a transaction.

    A pickup is a write transaction too, so only one of the two can change the request.
    """
    for table, (status, not_picked_up) in _TABLES.items():
        # An approval from before 0.7.0 has no pickup deadline of its own. Without one, the withdrawal would look
        # like a cancellation by the agent.
        withdrawn = store.connection.execute(
            f"UPDATE {table} SET status = 'cancelled', pickup_deadline = COALESCE(pickup_deadline, expires_at) "
            f"WHERE request_id = ? AND ({status}) = 'approved' AND {not_picked_up}",
            (request_id, now),
        ).rowcount
        if withdrawn:
            summary = f"operator {operator} withdrew the approval"
            if table == "broker_requests":
                append_event(store, request_id, "approval_withdrawn", summary, now)
            else:
                append_event(store, request_id, "unifi_approval_withdrawn", summary, now)
            return
        row = store.connection.execute(
            f"SELECT ({status}) AS status, {not_picked_up} AS unused FROM {table} WHERE request_id = ?",
            (now, request_id),
        ).fetchone()
        if row is not None:
            raise _refusal(row["status"], picked_up=not row["unused"])
    raise RefusedError("request not found", Code.REQUEST_NOT_FOUND)


def _refusal(status: str, *, picked_up: bool) -> RefusedError:
    if picked_up:
        text = "the approval was already picked up, so the operation can already run"
    elif status == "expired":
        return RefusedError("request has expired", Code.REQUEST_EXPIRED)
    elif status == "cancelled":
        text = "the request is already cancelled"
    else:
        text = "the request has no approval that can be withdrawn"
    return RefusedError(text, Code.REQUEST_STATE_CONFLICT)

"""Deadlines of a request, its pickup and its grant, and when to ask again.

The decision deadline limits how long an operator can decide. The pickup
deadline limits how long the approval stays usable. ``expires_at`` of a
stored request is always the deadline of its present phase: decision, then
pickup, then the UniFi grant. An earlier version reads only that column, so it
still refuses late use of a row that this version wrote.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

#: Minimum time to pick up a PVE approval. The packaged worker keeps a request
#: for 60 seconds after its decision deadline, so more could not be used.
PVE_PICKUP_WINDOW_SECONDS = 60
#: Minimum time to claim a pull-mode PVE approval. Matches UniFi pickup window.
PVE_PULL_PICKUP_WINDOW_SECONDS = 90
#: Time after a pull-mode PVE claim in which the executor can use its grant.
PVE_GRANT_SECONDS = 90
#: Longer than the slowest supported UniFi executor poll interval, 60 seconds.
UNIFI_PICKUP_WINDOW_SECONDS = 90
#: Time after a UniFi claim in which the executor can use its grant.
UNIFI_GRANT_SECONDS = 90
#: Time between two status calls of one request that waits for a decision or a
#: pickup. The status limit of an identity leaves room for this interval.
POLL_WAITING_SECONDS = 5
#: The same time while the operation runs, or while a report of its result is due.
POLL_EXECUTING_SECONDS = 15


def pve_pickup_deadline(decision_deadline: int, now: int, lease_expires_at: int) -> int:
    """Return the pickup deadline of a PVE request that is approved at *now*.

    An early approval stays usable until the decision deadline, because the
    worker runs one operation at a time and can be busy for minutes. A late
    approval gets the minimum window. The lease limits both.
    """
    return min(max(decision_deadline, now + PVE_PICKUP_WINDOW_SECONDS), lease_expires_at)


def pve_expired(status: str, expires_at: int, now: int, *, picked_up: bool) -> bool:
    """Return whether the decision or the pickup of a PVE request is over, after its last second."""
    return expires_at < now and (status == "pending" or (status == "approved" and not picked_up))


def pve_pull_expired(status: str, expires_at: int, now: int, *, claimed: bool) -> bool:
    """Return whether the decision or pickup of a pull-mode PVE request is over, from its last second on."""
    return not claimed and status in ("pending", "approved") and now >= expires_at


def pve_is_pull(row: Mapping[str, Any]) -> bool:
    """Return whether an executor claims this PVE request. A row of an earlier schema has no mode and uses SSH."""
    return dict(row).get("execution_mode") == "pull"


def pve_picked_up(row: Mapping[str, Any]) -> bool:
    """Return whether the worker fetched the certificate of a PVE request, or an executor claimed it."""
    return bool(row["certificate_fetched"]) or dict(row).get("claimed_at") is not None


#: SQLite expression for the opposite of :func:`pve_picked_up`. The first part is a term of
#: ``idx_broker_requests_waiting``, so a query must not write it in another form.
PVE_NOT_PICKED_UP_SQL = "(COALESCE(certificate_fetched, 0) = 0 AND claimed_at IS NULL)"


def pve_row_expired(row: Mapping[str, Any], now: int) -> bool:
    """Return whether the decision or the pickup of a stored PVE request is over, by the rule of its mode."""
    if pve_is_pull(row):
        return pve_pull_expired(row["status"], row["expires_at"], now, claimed=pve_picked_up(row))
    return pve_expired(row["status"], row["expires_at"], now, picked_up=pve_picked_up(row))


#: SQLite expression matching :func:`pve_row_expired` for the effective status of a ``broker_requests``
#: row; bind ``now`` (int unix seconds) as its single ``?`` parameter. A pull row ends one second earlier.
PVE_EFFECTIVE_STATUS_SQL = (
    "CASE WHEN expires_at < ? + (execution_mode IS 'pull') "
    f"AND (status = 'pending' OR (status = 'approved' AND {PVE_NOT_PICKED_UP_SQL})) "
    "THEN 'expired' ELSE status END"
)


def pve_claim_active(row: Mapping[str, Any], now: int) -> bool:
    """Return whether an executor claimed the PVE request, sent no result, and can still use its grant."""
    return (
        pve_is_pull(row)
        and row["claimed_at"] is not None
        and row["result_state"] is None
        and now < row["grant_expires_at"]
    )


def pve_execution_state(row: Mapping[str, Any], now: int) -> str:
    """Return what the broker knows about the operation. ``claimed`` does not say that it started."""
    if not pve_picked_up(row):
        return "not_executed"
    return row["result_state"] or ("claimed" if pve_claim_active(row, now) else "awaiting_report")


def pve_pull_grant_deadline(expires_at: int, claimed_at: int, *, pickup_deadline: int | None = None) -> int:
    """Return when the grant of a pull-mode PVE claim ends."""
    deadline = claimed_at + PVE_GRANT_SECONDS
    return min(expires_at, deadline) if pickup_deadline is None else deadline


def unifi_expired(status: str, expires_at: int, now: int, *, claimed: bool) -> bool:
    """Return whether the decision or the pickup of a UniFi request is over, from its last second on."""
    return not claimed and status in ("pending", "approved") and now >= expires_at


#: SQLite condition for a UniFi request that no executor claimed.
UNIFI_NOT_PICKED_UP_SQL = "claimed_at IS NULL"

#: SQLite expression matching :func:`unifi_expired` for the effective status of a
#: ``unifi_broker_requests`` row; bind ``now`` (int unix seconds) as its single ``?`` parameter.
UNIFI_EFFECTIVE_STATUS_SQL = (
    f"CASE WHEN {UNIFI_NOT_PICKED_UP_SQL} AND status IN ('pending', 'approved') AND expires_at <= ? "
    "THEN 'expired' ELSE status END"
)


def unifi_grant_deadline(expires_at: int, claimed_at: int) -> int:
    """Return when the grant of a claim ends."""
    return min(expires_at, claimed_at + UNIFI_GRANT_SECONDS)


def pickup_view(status: str, deadline: int | None, *, picked_up: bool) -> dict[str, Any]:
    """Return the additive pickup fields for one request.

    *status* is the effective status, with expiry already applied. A row that
    an earlier version approved has no *deadline*, and its state stays unknown
    (``None``) until it is picked up. ``picked_up`` is not execution evidence.
    An agent can cancel only a pending request, so a cancelled one with a
    *deadline* had an approval that an operator withdrew.
    """
    state = None
    if picked_up:
        state = "picked_up"
    elif deadline is not None:
        state = {"approved": "waiting", "expired": "expired_unused", "cancelled": "withdrawn"}.get(status)
    return {"pickup_state": state, "pickup_deadline": deadline}


def poll_after_seconds(
    status: str, execution_state: str, *, picked_up: bool, report_expected: bool = False
) -> int | None:
    """Return the advised time until the next status call, or ``None`` to stop.

    *status* is the effective status. Without *report_expected*, a missing
    report can stay missing, so the client does not have to wait. The value is
    advice for a client. It changes no deadline and no request limit.
    """
    if execution_state in ("executing", "claimed") or (execution_state == "awaiting_report" and report_expected):
        return POLL_EXECUTING_SECONDS
    if status == "pending" or (status == "approved" and not picked_up):
        return POLL_WAITING_SECONDS
    return None

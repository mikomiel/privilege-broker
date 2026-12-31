"""Deadlines of a request, its hold, its pickup and its grant, and when to ask again.

The decision deadline limits how long an operator can decide. The pickup
deadline limits how long the approval stays usable. ``expires_at`` of a
stored request is always the deadline of its present phase: decision, then
pickup, then the UniFi grant. An earlier version reads only that column, so it
still refuses late use of a row that this version wrote.

The approval of a sensitive operation starts with a hold, in which nobody can
pick it up and an admin can still withdraw it. The hold is no phase of its own:
the stored status is ``approved``, and ``expires_at`` is the pickup deadline.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

#: The hold after the approval of a sensitive operation, if no setting gives another time.
DEFAULT_APPROVAL_HOLD_SECONDS = 15
#: With more, a PVE request that is approved in its last second leaves the worker less than 30 seconds.
MAX_APPROVAL_HOLD_SECONDS = 30
#: Time to pick up a PVE approval after its hold, and the longest time after the decision deadline.
#: The packaged worker keeps a request for only 60 seconds after that deadline.
PVE_PICKUP_WINDOW_SECONDS = 60
#: Minimum time to claim a pull-mode PVE approval. Matches UniFi pickup window.
PVE_PULL_PICKUP_WINDOW_SECONDS = 90
#: Time after a pull-mode PVE claim in which the executor can use its grant.
PVE_GRANT_SECONDS = 90
#: Longer than the slowest supported UniFi executor poll interval, 60 seconds. It begins after the hold.
UNIFI_PICKUP_WINDOW_SECONDS = 90
#: Time after a UniFi claim in which the executor can use its grant.
UNIFI_GRANT_SECONDS = 90
#: The refusal of each pickup during a hold.
HELD_TEXT = "the approval is on hold, so nobody can pick it up yet"
#: Time between two status calls of one request that waits for a decision or a
#: pickup. The status limit of an identity leaves room for this interval.
POLL_WAITING_SECONDS = 5
#: The same time while the operation runs, or while a report of its result is due.
POLL_EXECUTING_SECONDS = 15


def hold_applies(severity: str, hold_seconds: int) -> bool:
    """Return whether the approval of an operation with this *severity* starts with a hold.

    Only ``info`` has none, so an operation with an unknown severity has one.
    """
    return hold_seconds > 0 and severity != "info"


def hold_end(severity: str, hold_seconds: int, now: int) -> int | None:
    """Return the first second in which a pickup is possible, or ``None`` without a hold.

    *now* has no fraction, so the approval can be almost one second later. The
    additional second makes the hold never shorter than the setting.
    """
    return now + hold_seconds + 1 if hold_applies(severity, hold_seconds) else None


def hold_summary(hold_until: int | None) -> str:
    """Return the part of the approval event that says that a hold applies."""
    return "" if hold_until is None else f", on hold until {hold_until}"


def approval_held(status: str, hold_until: int | None, now: int, *, picked_up: bool) -> bool:
    """Return whether the request is approved, but nobody can pick it up yet."""
    return status == "approved" and not picked_up and hold_until is not None and now < hold_until


def approval_held_sql(now: str) -> str:
    """Return the SQLite condition matching :func:`approval_held` for a request that an executor claims.

    *now* is the numbered parameter with the time in int unix seconds, for example ``?1``, which the query
    also uses for the deadline. The condition is for both providers and is never NULL.
    """
    return f"(status = 'approved' AND claimed_at IS NULL AND hold_until IS NOT NULL AND {now} < hold_until)"


def pve_pickup_deadline(
    decision_deadline: int, now: int, lease_expires_at: int, hold_until: int | None = None
) -> int:
    """Return the pickup deadline of a PVE request that is approved at *now*.

    An early approval stays usable until the decision deadline, because the
    worker runs one operation at a time and can be busy for minutes. A late
    approval gets the minimum window after its hold, but only as long as the
    worker still asks. The lease limits both.
    """
    start = now if hold_until is None else hold_until
    late = min(start + PVE_PICKUP_WINDOW_SECONDS, decision_deadline + PVE_PICKUP_WINDOW_SECONDS)
    return min(max(decision_deadline, late), lease_expires_at)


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


def pickup_view(status: str, deadline: int | None, *, picked_up: bool, held: bool = False) -> dict[str, Any]:
    """Return the additive pickup fields for one request.

    *status* is the effective status, with expiry already applied. A row that
    an earlier version approved has no *deadline*, and its state stays unknown
    (``None``) until it is picked up. ``picked_up`` is not execution evidence.
    A cancellation by the agent removes the *deadline*, so a cancelled request
    with one had an approval that an operator withdrew.
    """
    state = None
    if picked_up:
        state = "picked_up"
    elif held:
        state = "held"
    elif deadline is not None:
        state = {"approved": "waiting", "expired": "expired_unused", "cancelled": "withdrawn"}.get(status)
    return {"pickup_state": state, "pickup_deadline": deadline}


def agent_pickup_view(status: str, pickup: Mapping[str, Any], hold_until: int | None) -> dict[str, Any]:
    """Return the status and the pickup fields for the agent from its :func:`pickup_view`.

    During a hold, they are those of a pending request, because an earlier
    worker asks for the lease at once when it reads ``approved``, and takes the
    refusal as final. Only ``approval_held_until``, which no other reply has,
    shows the approval.
    """
    if pickup["pickup_state"] == "held":
        return {
            "status": "pending", "pickup_state": None, "pickup_deadline": None, "approval_held_until": hold_until
        }
    return {"status": status, "pickup_state": pickup["pickup_state"], "pickup_deadline": pickup["pickup_deadline"]}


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

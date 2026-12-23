"""Executor pickup window that starts when an operator approves a request.

The decision deadline limits how long an operator can decide. The pickup window
limits how long the approval stays usable by the executor. ``expires_at`` of a
stored request is always the deadline of its present phase: decision, then
pickup, then the UniFi grant. An earlier version reads only that column, so it
still refuses late use of a row that this version wrote.
"""

from __future__ import annotations

from typing import Any

#: The packaged PVE worker keeps a request for 60 seconds after its decision
#: deadline, so a longer window could not be used after a late approval.
PVE_PICKUP_WINDOW_SECONDS = 60
#: Longer than the slowest supported UniFi executor poll interval, 60 seconds.
UNIFI_PICKUP_WINDOW_SECONDS = 90


def pickup_view(status: str, deadline: int | None, *, picked_up: bool) -> dict[str, Any]:
    """Return the additive pickup fields for one request.

    *status* is the effective status, with expiry already applied. A row that
    an earlier version approved has no *deadline*, and its state stays unknown
    (``None``) until it is picked up. ``picked_up`` is not execution evidence.
    """
    state = None
    if picked_up:
        state = "picked_up"
    elif deadline is not None:
        state = {"approved": "waiting", "expired": "expired_unused"}.get(status)
    return {"pickup_state": state, "pickup_deadline": deadline}

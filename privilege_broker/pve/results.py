"""The result of a PVE operation, from the SSH worker or from the executor that claimed the request.

Nothing that gives or refuses authority reads a stored result.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator

from ..core.audit import append_event
from ..core.outcomes import open_case
from ..core.pickup import pve_is_pull
from ..core.request_body import InputError
from ..core.store import Store

#: The code that the broker stores after two different reports. No caller can send it.
CONFLICTING_REPORTS = "CONFLICTING_REPORTS"
CONFLICT_TEXT = "the report differs from an earlier report"


class ExecutionReport(BaseModel):
    """The result that a worker or an executor claims: one state and one short code, and no other text."""

    model_config = ConfigDict(extra="forbid")
    state: Literal["succeeded", "failed", "refused", "uncertain"]
    code: Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]

    @field_validator("code")
    @classmethod
    def check_code(cls, code: str) -> str:
        if code == CONFLICTING_REPORTS:
            raise InputError(f"the code {CONFLICTING_REPORTS} is reserved for the broker")
        return code


def record_result(store: Store, request: Mapping[str, Any], state: str, code: str, now: int) -> bool:
    """Store a result with its event, and return whether it conflicts with an earlier one.

    The same result again changes nothing. A different one makes the outcome ``uncertain`` for good. The caller
    has a transaction and checked the sender. It must commit before it refuses a conflict.
    """
    request_id, pull = request["request_id"], pve_is_pull(request)
    stored = (request["result_state"], request["result_code"])
    conflict = stored not in ((None, None), (state, code))
    result = ("uncertain", CONFLICTING_REPORTS) if conflict else (state, code)
    if result != stored:
        store.connection.execute(
            "UPDATE broker_requests SET result_state = ?, result_code = ?, reported_at = ?, result_verified = ? "
            "WHERE request_id = ?",
            (*result, now, 1 if pull else None, request_id),
        )
        summary = f"{stored[0]}: {stored[1]}, then {state}: {code}" if conflict else f"{state}: {code}"
        if pull and conflict:
            append_event(store, request_id, "pve_execution_result_conflict", summary, now)
        elif pull:
            append_event(store, request_id, "pve_execution_result", summary, now)
        elif conflict:
            append_event(store, request_id, "execution_report_conflict", summary, now)
        else:
            append_event(store, request_id, "execution_reported", summary, now)
    if result[0] == "uncertain":
        open_case(store, "pve", request_id, f"the stored result is uncertain: {result[1]}", now)
    return conflict

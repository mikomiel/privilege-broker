"""What the worker can claim about one request, as a fixed state and code.

No unclear result becomes ``succeeded``, ``failed`` or ``refused``.
"""

from __future__ import annotations

import json

SUCCEEDED = {"state": "succeeded", "code": "OPERATION_SUCCEEDED"}
FAILED = {"state": "failed", "code": "OPERATION_FAILED"}
DISPATCHER_REFUSED = {"state": "refused", "code": "DISPATCHER_REFUSED"}
TARGET_NOT_FOUND = {"state": "refused", "code": "TARGET_NOT_FOUND"}
DISPATCHER_UNKNOWN = {"state": "uncertain", "code": "DISPATCHER_UNKNOWN"}
NO_VALID_REPLY = {"state": "uncertain", "code": "NO_VALID_REPLY"}
WORKER_STOPPED = {"state": "uncertain", "code": "WORKER_STOPPED"}
WORKER_ERROR = {"state": "uncertain", "code": "WORKER_ERROR"}

REPORTS = (
    SUCCEEDED,
    FAILED,
    DISPATCHER_REFUSED,
    TARGET_NOT_FOUND,
    DISPATCHER_UNKNOWN,
    NO_VALID_REPLY,
    WORKER_STOPPED,
    WORKER_ERROR,
)


def dispatch_report(returncode: int, stdout: str, lease_id: object) -> dict[str, str]:
    """Classify the complete output of the dispatcher that answered for this lease."""
    try:
        reply = json.loads(stdout)
    except (ValueError, RecursionError):
        return NO_VALID_REPLY
    if not isinstance(reply, dict):
        return NO_VALID_REPLY
    if reply.get("outcome") == "unknown":
        return DISPATCHER_UNKNOWN
    exit_code = reply.get("exit_code")
    # The system keeps only the low byte of an exit code.
    if type(exit_code) is not int or exit_code & 0xFF != returncode:
        return NO_VALID_REPLY
    if reply == {"error": "not_on_this_node", "exit_code": 3}:
        return TARGET_NOT_FOUND
    if reply.keys() == {"error", "exit_code"} and isinstance(reply["error"], str) and exit_code == 1:
        return DISPATCHER_REFUSED
    if (
        "error" in reply
        or "outcome" in reply
        or not isinstance(lease_id, str)
        or reply.get("lease_id") != lease_id
        or not isinstance(reply.get("stdout"), str)
        or not isinstance(reply.get("stderr"), str)
    ):
        return NO_VALID_REPLY
    if returncode == 0:
        return SUCCEEDED if exit_code == 0 else NO_VALID_REPLY
    return FAILED


def stored_report(result: object) -> dict[str, str] | None:
    """Return the report of a stored local result; ``None`` when a person decided against the request."""
    if isinstance(result, dict):
        if result.get("status") in ("denied", "cancelled"):
            return None
        if result.get("report") in REPORTS:
            return result["report"]
    return WORKER_ERROR

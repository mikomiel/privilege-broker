"""The key that lets a client repeat a create call without a second request."""

from __future__ import annotations

from uuid import UUID

from fastapi import Request

from .codes import Code
from .refusals import Refusal

IDEMPOTENCY_HEADER = "Idempotency-Key"
IDEMPOTENCY_CONFLICT = "the idempotency key belongs to a request with different input"


def idempotency_key(request: Request) -> str | None:
    """Return the key of a create call in lower case, or ``None`` without the header.

    Call this in the route and not as a dependency: only then the limit of the
    route also counts a call with a key that is not valid.
    """
    values = request.headers.getlist(IDEMPOTENCY_HEADER)
    if not values:
        return None
    key = values[0].lower()
    try:
        # UUID also accepts other notations, such as braces or no hyphens.
        valid = len(values) == 1 and str(UUID(key)) == key
    except ValueError:
        valid = False
    if not valid:
        raise Refusal(422, Code.INVALID_REQUEST, f"{IDEMPOTENCY_HEADER} must be one UUID")
    return key

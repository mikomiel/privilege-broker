"""The reasons of a refusal, without the web framework."""

from __future__ import annotations

from enum import StrEnum


class Code(StrEnum):
    """The reasons that a client can use. A published value never changes its meaning.

    ``docs/configuration.md`` has the same list. A code must not tell a caller
    more than the status and the text of the refusal.
    """

    ACCESS_DENIED = "access_denied"
    AUTHENTICATION_REQUIRED = "authentication_required"
    BODY_TOO_LARGE = "body_too_large"
    CAPABILITY_MISSING = "capability_missing"
    CERTIFICATE_ALREADY_FETCHED = "certificate_already_fetched"
    CONNECTION_CLOSED = "connection_closed"
    DIGEST_MISMATCH = "digest_mismatch"
    EXECUTION_MODE_MISMATCH = "execution_mode_mismatch"
    IDEMPOTENCY_CONFLICT = "idempotency_conflict"
    INTERNAL_ERROR = "internal_error"
    INVALID_REQUEST = "invalid_request"
    KEY_MISMATCH = "key_mismatch"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    NO_PASSKEY = "no_passkey"
    PASSKEY_REFUSED = "passkey_refused"
    PENDING_LIMIT_REACHED = "pending_limit_reached"
    POLICY_REFUSED = "policy_refused"
    RATE_LIMITED = "rate_limited"
    REQUEST_EXPIRED = "request_expired"
    REQUEST_NOT_FOUND = "request_not_found"
    REQUEST_STATE_CONFLICT = "request_state_conflict"
    RESULT_CONFLICT = "result_conflict"
    ROUTE_NOT_FOUND = "route_not_found"
    SERVICE_CLOSED = "service_closed"


class RefusedError(ValueError):
    """A refusal by the store or a provider. The route decides on the HTTP status."""

    def __init__(self, detail: str, code: Code) -> None:
        super().__init__(detail)
        self.code = code

"""Request limits that one caller cannot use up for another."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from typing import Any, NoReturn

from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address

from .codes import Code, RefusedError
from .identity import VerifiedClient
from .refusals import Refusal

#: Undecided requests that one mTLS identity can have at the same time.
MAX_PENDING_REQUESTS_PER_IDENTITY = 10

#: Set by the trusted frontend to the address of the browser it serves.
CLIENT_ADDRESS_HEADER = "X-Broker-Client-Address"


class PendingLimitError(RefusedError):
    """The caller already has the maximum number of undecided requests."""

    def __init__(self) -> None:
        # Clients of earlier releases know this case only by its text.
        super().__init__(
            "too many pending requests for this identity; wait for a decision or for expiry",
            Code.PENDING_LIMIT_REACHED,
        )


def bind_identity(request: Request, client: VerifiedClient) -> None:
    """Count the rest of this request against its verified mTLS identity."""
    request.state.rate_limit_identity = client.identity


def has_identity(request: Request) -> bool:
    return getattr(request.state, "rate_limit_identity", None) is not None


def identity_key(request: Request) -> str:
    """Return the verified identity, or the browser address without one."""
    return getattr(request.state, "rate_limit_identity", None) or client_address_key(request)


def agent_limit(limiter: Limiter, limit: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Give each identity one count for the complete route, for all request IDs.

    slowapi counts each URL path on its own, so a new request ID would start a
    new count. Browser routes keep that behaviour on purpose: browsers can share
    one address, and one count for the route would let a caller who opens unknown
    request IDs stop the approval of every request.
    """

    def decorate(route: Callable[..., Any]) -> Callable[..., Any]:
        scope = f"{route.__module__}.{route.__name__}"
        return limiter.shared_limit(limit, scope=scope, key_func=identity_key)(route)

    return decorate


def refusal(limiter: Limiter) -> Callable[[Request, str], NoReturn]:
    """Return the function that refuses a caller with the wrong role.

    A refused call has its own count, one for all routes, so it never uses the
    limit of a valid caller. Call this once for each limiter: a second call would
    count each refusal twice.
    """

    @limiter.shared_limit("60/minute", scope="refused", key_func=identity_key)
    def refuse(request: Request, detail: str) -> NoReturn:
        raise Refusal(403, Code.ACCESS_DENIED, detail)

    return refuse


def client_address_key(request: Request) -> str:
    """Return the address that a browser route counts against.

    The header is read only when the deployment enabled it and only from a
    loopback peer. A missing, repeated or invalid value falls back to the peer
    address, so an incorrect frontend gives one shared limit and not a free one.
    """
    peer = get_remote_address(request)
    if not getattr(request.app.state, "trust_client_address", False) or peer not in {"127.0.0.1", "::1"}:
        return peer
    values = request.headers.getlist(CLIENT_ADDRESS_HEADER)
    if len(values) != 1:
        return peer
    try:
        address = ipaddress.ip_address(values[0].strip())
    except ValueError:
        return peer
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        # One client usually controls a complete /64.
        return str(ipaddress.IPv6Network((int(address) >> 64 << 64, 64)))
    return str(address)

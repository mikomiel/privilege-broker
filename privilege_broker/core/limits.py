"""Request limits that one caller cannot use up for another."""

from __future__ import annotations

import ipaddress

from fastapi import Request
from slowapi.util import get_remote_address

from ..pve.authorization import VerifiedClient

#: Undecided requests that one mTLS identity can have at the same time.
MAX_PENDING_REQUESTS_PER_IDENTITY = 10

#: Set by the trusted frontend to the address of the browser it serves.
CLIENT_ADDRESS_HEADER = "X-Broker-Client-Address"


class PendingLimitError(ValueError):
    """The caller already has the maximum number of undecided requests."""

    def __init__(self) -> None:
        super().__init__("too many pending requests for this identity; wait for a decision or for expiry")


def bind_identity(request: Request, client: VerifiedClient) -> None:
    """Count the rest of this request against its verified mTLS identity."""
    request.state.rate_limit_identity = client.identity


def identity_key(request: Request) -> str:
    """Return the verified identity, or the browser address without one."""
    return getattr(request.state, "rate_limit_identity", None) or client_address_key(request)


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

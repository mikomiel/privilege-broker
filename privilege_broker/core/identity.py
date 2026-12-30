"""Verified identity of an agent, as reported by the mTLS frontend."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Protocol

from .canonical import unique_names


@dataclass(frozen=True)
class VerifiedClient:
    """Verified mTLS client identity — never constructed from caller-supplied fields.

    Real deployments bind *identity* to the authenticated mTLS certificate
    subject (e.g., CN or OU) and *source_ip* to the observed TCP connection.
    """

    identity: str
    source_ip: str


class MtlsIdentityExtractor(Protocol):
    """Protocol for extracting a verified mTLS client identity from a request.

    The extraction mechanism is injectable and not coupled to any particular web
    framework. Deployments provide their own implementation bound to real mTLS
    certificate verification (e.g., Uvicorn TLS, reverse-proxy headers).
    """

    def extract(self, request: object) -> VerifiedClient:
        """Extract the verified client identity from *request*.

        Raises ``PermissionError`` when the caller has no valid mTLS certificate.
        """
        ...


class RejectingExtractor:
    """Extractor that rejects every caller — used to test non-mTLS paths."""

    def extract(self, request: object = None) -> VerifiedClient:
        raise PermissionError("mTLS authentication required")


class TrustedProxyMtlsExtractor:
    """Accept certificate metadata only from the local TLS-terminating proxy."""

    _IDENTITY_HEADER = "x-pve-broker-mtls-identity"
    _SOURCE_HEADER = "x-pve-broker-mtls-source-ip"

    def __init__(self, expected_clients: dict[str, str | list[str]]) -> None:
        """Bind each accepted mTLS identity to explicit observed source addresses."""
        if not expected_clients:
            raise ValueError("at least one mTLS client identity is required")
        self._expected_clients = {
            identity: frozenset(
                str(ipaddress.ip_address(address)) for address in ([sources] if isinstance(sources, str) else sources)
            )
            for identity, sources in expected_clients.items()
        }
        empty = sorted(i for i, s in self._expected_clients.items() if not s)
        if empty:
            raise ValueError(f"mTLS client identities list no source address: {empty}")

    @property
    def identities(self) -> frozenset[str]:
        return frozenset(self._expected_clients)

    def extract(self, request: object) -> VerifiedClient:
        client = getattr(request, "client", None)
        if getattr(client, "host", None) not in {"127.0.0.1", "::1"}:
            raise PermissionError("mTLS metadata requires the local proxy")
        headers = getattr(request, "headers", {})
        # A repeated header is refused: the first value can be the one that the caller sent.
        # A plain mapping cannot repeat a name and has no getlist().
        repeatable = hasattr(headers, "getlist")
        identities = headers.getlist(self._IDENTITY_HEADER) if repeatable else [headers.get(self._IDENTITY_HEADER, "")]
        sources = headers.getlist(self._SOURCE_HEADER) if repeatable else [headers.get(self._SOURCE_HEADER, "")]
        identity = identities[0] if len(identities) == 1 else ""
        expected_sources = self._expected_clients.get(identity)
        if not expected_sources:
            raise PermissionError("unrecognized mTLS client identity")
        try:
            source_ip = str(ipaddress.ip_address(sources[0] if len(sources) == 1 else ""))
        except ValueError as exc:
            raise PermissionError("invalid mTLS client source address") from exc
        if source_ip not in expected_sources:
            raise PermissionError("mTLS client source address does not match identity")
        return VerifiedClient(identity=identity, source_ip=source_ip)


def extractor_from_json(raw: str) -> TrustedProxyMtlsExtractor:
    """Read a map of identities to addresses. The text of the ``ValueError`` follows the name of the setting."""
    try:
        expected = json.loads(raw, object_pairs_hook=unique_names)
    except (ValueError, RecursionError):
        raise ValueError("is invalid: it must be a JSON object without a duplicate name") from None

    # A value is one address or a list of them. The list form exists because
    # one identity can legitimately serve two hosts during a controller
    # handover -- see TrustedProxyMtlsExtractor. This validator has to allow
    # it too: it runs first, so a str-only check here would reject the list
    # before the extractor ever saw it and make that support unreachable.
    def _valid(sources: object) -> bool:
        if isinstance(sources, str):
            return True
        return isinstance(sources, list) and bool(sources) and all(isinstance(item, str) for item in sources)

    if not isinstance(expected, dict) or not all(_valid(sources) for sources in expected.values()):
        raise ValueError("must map identities to an IP or a non-empty list of IPs")
    if "" in expected:
        # The extractor uses an empty text for a missing or a repeated identity header.
        raise ValueError("is invalid: an identity must not be empty")
    try:
        return TrustedProxyMtlsExtractor(expected)
    except ValueError:
        raise ValueError("is invalid: it needs at least one identity, and only IP addresses") from None

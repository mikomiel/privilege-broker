"""Portable ``pve-grant-v1`` signing and verification for pull-mode PVE execution.

Depends only on the standard library and ``cryptography`` (via ``core.signing``)
so node executors can verify grants without installing the ``server`` extra.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any

from ..core.canonical import b64decode, b64encode, canonical_json
from ..core.pickup import PVE_GRANT_SECONDS
from ..core.signing import SigningKey, VerifyingKey, verify_signature

PVE_GRANT_SCHEMA = "pve-grant-v1"
PVE_GRANT_MAX_TTL_SECONDS = PVE_GRANT_SECONDS
SUPPORTED_POLICY_VERSIONS: frozenset[int] = frozenset({2, 3})

_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_CLAIM_KEYS: frozenset[str] = frozenset({
    "schema", "request_id", "approval_id", "request_digest", "arguments_digest",
    "executor", "policy_version", "policy_revision", "issued_at", "expires_at",
})


class GrantRefusal(StrEnum):
    """Why an executor refuses a grant or its proposal. The list is closed."""

    MALFORMED = "malformed"
    LIFETIME = "lifetime"
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    WRONG_EXECUTOR = "wrong_executor"
    WRONG_REQUEST = "wrong_request"
    WRONG_POLICY = "wrong_policy"
    DIGEST_MISMATCH = "digest_mismatch"
    BAD_SIGNATURE = "bad_signature"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    POLICY_REFUSED = "policy_refused"


class GrantError(ValueError):
    """A refused grant with its closed *reason*."""

    def __init__(self, reason: GrantRefusal, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _require_int(value: Any, name: str) -> int:
    if type(value) is not int:
        raise ValueError(f"grant {name} must be an integer")
    return value


def _require_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"grant {name} must be a non-empty string")
    return value


def _require_sha256_hex(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise ValueError(f"grant {name} must be a 64-character lowercase hex SHA-256 digest")
    return value


def _require_policy_version(value: Any, name: str = "policy_version") -> int:
    version = _require_int(value, name)
    if version not in SUPPORTED_POLICY_VERSIONS:
        raise ValueError(f"grant {name} must be 2 or 3")
    return version


@dataclass(frozen=True)
class PveGrant:
    """Signed ``pve-grant-v1`` envelope binding one pull claim to one executor."""

    request_id: str
    approval_id: str
    request_digest: str
    arguments_digest: str
    executor: str
    policy_version: int
    issued_at: int
    expires_at: int
    policy_revision: str | None = None
    schema: str = PVE_GRANT_SCHEMA
    signature: bytes = b""

    def to_claims(self) -> dict[str, Any]:
        """Return the exact ten signed fields (without ``signature``)."""
        return {
            "schema": self.schema, "request_id": self.request_id, "approval_id": self.approval_id,
            "request_digest": self.request_digest, "arguments_digest": self.arguments_digest,
            "executor": self.executor, "policy_version": self.policy_version,
            "policy_revision": self.policy_revision, "issued_at": self.issued_at, "expires_at": self.expires_at,
        }

    def to_canonical(self) -> str:
        """Return deterministic canonical JSON over the signed fields."""
        return canonical_json(self.to_claims())

    def to_envelope(self) -> dict[str, Any]:
        """Return the wire grant/signature object for a claim response."""
        if not self.signature:
            raise ValueError("grant is unsigned")
        return {"grant": self.to_claims(), "signature": b64encode(self.signature)}

    @classmethod
    def from_claims(cls, claims: dict[str, Any], signature: bytes | str) -> PveGrant:
        """Parse a closed ``pve-grant-v1`` claims mapping and signature."""
        if not isinstance(claims, dict) or frozenset(claims) != _CLAIM_KEYS:
            raise ValueError("grant claims keys do not match pve-grant-v1")
        if isinstance(signature, str):
            try:
                raw_sig = b64decode(signature)
            except ValueError as exc:
                raise ValueError("grant signature is not valid base64") from exc
            if b64encode(raw_sig) != signature:
                raise ValueError("grant signature encoding is not canonical")
        elif isinstance(signature, bytes):
            raw_sig = signature
        else:
            raise ValueError("grant signature must be bytes or base64 string")
        grant = cls(**claims, signature=raw_sig)
        _validate_claims(grant)
        return grant


def _validate_claims(grant: PveGrant) -> None:
    if grant.schema != PVE_GRANT_SCHEMA:
        raise ValueError("grant schema must be pve-grant-v1")
    for name in ("request_id", "approval_id", "executor"):
        _require_text(getattr(grant, name), name)
    for name in ("request_digest", "arguments_digest"):
        _require_sha256_hex(getattr(grant, name), name)
    _require_policy_version(grant.policy_version)
    if grant.policy_revision is not None:
        _require_sha256_hex(grant.policy_revision, "policy_revision")
    ttl = _require_int(grant.expires_at, "expires_at") - _require_int(grant.issued_at, "issued_at")
    if ttl <= 0 or ttl > PVE_GRANT_MAX_TTL_SECONDS:
        raise GrantError(GrantRefusal.LIFETIME, f"grant TTL must be between 1 and {PVE_GRANT_MAX_TTL_SECONDS} seconds")


def sign_grant(grant: PveGrant, signer: SigningKey) -> PveGrant:
    """Validate structural invariants and return *grant* with an Ed25519 signature."""
    _validate_claims(grant)
    return replace(grant, signature=signer.sign(grant.to_canonical().encode("ascii")))


def verify_grant(
    grant: PveGrant,
    public_key: VerifyingKey,
    *,
    expected_executor: str,
    expected_policy_version: int,
    now: int | None = None,
    expected_policy_revision: str | None = None,
    expected_request_id: str | None = None,
    expected_arguments_digest: str | None = None,
) -> dict[str, Any]:
    """Strictly verify *grant* and return its ten signed claims on success.

    Enforces schema, field formats, integer ``policy_version`` (2 or 3, no bool),
    TTL in ``(0, 90]``, half-open validity ``[issued_at, expires_at)``, caller
    bindings, and the Ed25519 signature. Raises ``ValueError`` on any failure; for a
    failed check of a well-formed grant, it is a ``GrantError``.
    """
    _validate_claims(grant)
    _require_text(expected_executor, "expected_executor")
    expected_ver = _require_policy_version(expected_policy_version, "expected_policy_version")
    if expected_policy_revision is not None:
        _require_sha256_hex(expected_policy_revision, "expected_policy_revision")
    checked_at = int(time.time()) if now is None else _require_int(now, "now")
    if checked_at < grant.issued_at:
        raise GrantError(GrantRefusal.NOT_YET_VALID, "grant is not yet valid")
    if checked_at >= grant.expires_at:
        raise GrantError(GrantRefusal.EXPIRED, "grant has expired")
    checks = (
        ("executor", expected_executor, GrantRefusal.WRONG_EXECUTOR),
        ("policy_version", expected_ver, GrantRefusal.WRONG_POLICY),
        ("policy_revision", expected_policy_revision, GrantRefusal.WRONG_POLICY),
        ("request_id", expected_request_id, GrantRefusal.WRONG_REQUEST),
        ("arguments_digest", expected_arguments_digest, GrantRefusal.DIGEST_MISMATCH),
    )
    for field, expected, reason in checks:
        if expected is not None and getattr(grant, field) != expected:
            raise GrantError(reason, f"grant {field} does not match expected {field}")
    if not isinstance(grant.signature, bytes) or len(grant.signature) != 64:
        raise GrantError(GrantRefusal.BAD_SIGNATURE, "grant signature is missing or malformed")
    if not verify_signature(public_key, grant.signature, grant.to_canonical().encode("ascii")):
        raise GrantError(GrantRefusal.BAD_SIGNATURE, "grant signature is invalid")
    return grant.to_claims()

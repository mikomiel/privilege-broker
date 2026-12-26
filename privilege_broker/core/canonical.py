"""JSON, SHA-256 and base64 helpers for signed and stored documents."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any


def canonical_json(value: dict[str, Any]) -> str:
    """Deterministic JSON: sorted keys, no whitespace."""
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True)


def unique_names(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """``object_pairs_hook`` for ``json.loads`` that refuses a duplicate name."""
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("duplicate name")
    return members


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

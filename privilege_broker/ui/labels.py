"""Optional deployer-owned display labels for UniFi and PVE approval views.

Labels never grant authority and never come from requester payloads. Every view
keeps raw IDs alongside friendly labels so operators can verify the exact bound
target.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

LabelText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]

_PVE_LABELS_KEYS = frozenset({"version", "containers"})
_POSITIVE_INT_KEY = re.compile(r"^[1-9][0-9]*$")


class UniFiDisplayLabels(BaseModel):
    """Deployer-configured names for UniFi site and zone UUIDs."""

    model_config = ConfigDict(extra="forbid")
    sites: dict[UUID, LabelText] = Field(default_factory=dict)
    zones: dict[UUID, LabelText] = Field(default_factory=dict)

    def site_label(self, site_id: str | UUID | None) -> str | None:
        if site_id is None:
            return None
        try:
            key = site_id if isinstance(site_id, UUID) else UUID(str(site_id))
        except ValueError:
            return None
        return self.sites.get(key)

    def zone_label(self, zone_id: str | UUID | None) -> str | None:
        if zone_id is None:
            return None
        try:
            key = zone_id if isinstance(zone_id, UUID) else UUID(str(zone_id))
        except ValueError:
            return None
        return self.zones.get(key)


class PveDisplayLabels(BaseModel):
    """Deployer-configured display names for PVE container IDs."""

    model_config = ConfigDict(extra="forbid")
    version: Literal[1] = 1
    containers: dict[int, LabelText] = Field(default_factory=dict)

    def ct_label(self, ct_id: int) -> str | None:
        return self.containers.get(ct_id)


def load_pve_labels(path: Path) -> PveDisplayLabels:
    """Read a version 1 PVE display-labels JSON file, failing closed on bad shape.

    Expected shape::

        {"version": 1, "containers": {"9001": "app-example"}}
    """
    try:
        raw = Path(path).read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"PVE labels file is unreadable: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("PVE labels file must be a JSON object")
    if set(data) != _PVE_LABELS_KEYS:
        raise ValueError(f"PVE labels keys must be exactly {sorted(_PVE_LABELS_KEYS)}")
    version = data.get("version")
    if type(version) is not int or version != 1:
        raise ValueError("PVE labels version must be integer 1")
    containers_raw = data.get("containers")
    if not isinstance(containers_raw, dict):
        raise ValueError("PVE labels containers must be an object mapping container IDs to strings")

    containers: dict[int, str] = {}
    for key, value in containers_raw.items():
        if not isinstance(key, str) or _POSITIVE_INT_KEY.fullmatch(key) is None:
            raise ValueError(f"PVE label key {key!r} must be a positive decimal integer string")
        if not isinstance(value, str):
            raise ValueError(f"PVE label value for container {key} must be a string")
        cleaned = value.strip()
        if not 1 <= len(cleaned) <= 128:
            raise ValueError(f"PVE label value for container {key} must be 1 to 128 characters")
        containers[int(key)] = cleaned

    return PveDisplayLabels(version=1, containers=containers)

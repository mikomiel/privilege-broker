"""PVE policy, permanent exclusions, and execution digest."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from ..core.canonical import (
    b64decode,  # noqa: F401 -- retained import path
    b64encode,  # noqa: F401 -- retained import path
    canonical_json,
    sha256,
    unique_names,
)

#: Every CT action the legacy SSH dispatcher can execute. Policy may only narrow this set.
TYPED_ACTIONS: frozenset[str] = frozenset(
    {"ct.start", "ct.stop", "ct.reboot", "ct.shutdown", "ct.snapshot", "ct.snapshot_prune"}
)
VM_MUTATION_ACTIONS: frozenset[str] = frozenset(
    {"vm.start", "vm.stop", "vm.reboot", "vm.shutdown", "vm.snapshot", "vm.snapshot_prune"}
)
CT_READ_ACTIONS: frozenset[str] = frozenset(
    {"ct.logs", "ct.docker_logs", "ct.service_status", "backup.verify", "backup.app_status"}
)
VM_READ_ACTIONS: frozenset[str] = frozenset()

#: Permanently excluded actions that cannot be granted by any policy file.
EXCLUDED_ACTIONS: frozenset[str] = frozenset(
    {
        "ct.exec", "ct.enter", "ct.push", "ct.pull", "vm.guest_exec",
        "ct.destroy", "ct.purge", "vm.destroy", "vm.purge",
        "security.revoke", "security.reconfigure",
        "iam.create", "iam.update", "iam.delete", "acl.modify", "token.create", "token.revoke",
    }
)
EXCLUDED_ACTION_PREFIXES: tuple[str, ...] = ("iam.", "acl.", "token.", "access.")


def is_excluded_action(action: str) -> bool:
    """Return True when *action* is permanently excluded regardless of policy."""
    return action in EXCLUDED_ACTIONS or action.startswith(EXCLUDED_ACTION_PREFIXES)


_V2_POLICY_KEYS = frozenset({"version", "grants", "snapshot_retention_days"})
_V3_POLICY_KEYS = frozenset({"version", "denied_targets", "mutations", "reads", "limits"})
_GUEST_KEYS = frozenset({"ct", "vm"})
_READ_KEYS = frozenset({"ct", "vm", "host_units"})
_LIMIT_CEILINGS: dict[str, int] = {
    "max_read_lines": 500, "max_read_line_chars": 2000, "max_diagnostic_bytes": 65536,
    "max_inventory_bytes": 262144, "read_timeout_seconds": 30, "backup_verify_timeout_seconds": 240,
}
_LIMIT_KEYS = frozenset({"snapshot_retention_days", *_LIMIT_CEILINGS})
_HOST_UNIT_RE = re.compile(r"\A[A-Za-z0-9_.@-]+\.(?:service|timer|socket)\Z")
_DENIED_HOST_UNITS = frozenset(
    {
        "sshd.service", "sshd.socket", "ssh.service", "ssh.socket",
        "systemd-logind.service", "auditd.service", "polkit.service", "dbus-org.freedesktop.login1.service",
    }
)


class PolicyError(ValueError):
    """The operate policy file is missing or malformed."""


def _sorted_grants(grants: Mapping[str, frozenset[int]]) -> dict[str, list[int]]:
    return {action: sorted(ids) for action, ids in sorted(grants.items()) if ids}


@dataclass(frozen=True)
class Policy:
    """Typed mutation and read policy shared by broker, dispatcher, executor, and read lane.

    ``load_policy`` validates; this class does not, so tests may construct refused shapes.
    ``grants`` and ``snapshot_retention_days`` stay first for v2 positional compatibility.
    """

    grants: Mapping[str, frozenset[int]]
    #: ``ct.snapshot_prune`` deletes broker snapshots older than this.
    snapshot_retention_days: int
    version: int = 2
    vm_grants: Mapping[str, frozenset[int]] = field(default_factory=dict)
    read_grants_ct: Mapping[str, frozenset[int]] = field(default_factory=dict)
    read_grants_vm: Mapping[str, frozenset[int]] = field(default_factory=dict)
    host_units: frozenset[str] = frozenset()
    denied_ct: frozenset[int] = frozenset()
    denied_vm: frozenset[int] = frozenset()
    limits: Mapping[str, int] = field(default_factory=dict)

    def allows(self, action: str, ct_id: int) -> bool:
        return self.allows_mutation("ct", action, ct_id)

    def allows_mutation(self, target_kind: str, action: str, target_id: int) -> bool:
        if is_excluded_action(action):
            return False
        if target_kind == "ct":
            return target_id not in self.denied_ct and target_id in self.grants.get(action, frozenset())
        if target_kind == "vm":
            return target_id not in self.denied_vm and target_id in self.vm_grants.get(action, frozenset())
        return False

    def allows_read(self, target_kind: str, action: str, target_id: int) -> bool:
        if is_excluded_action(action):
            return False
        if target_kind == "ct":
            return (
                action in CT_READ_ACTIONS
                and target_id not in self.denied_ct
                and target_id in self.read_grants_ct.get(action, frozenset())
            )
        if target_kind == "vm":
            return (
                action in VM_READ_ACTIONS
                and target_id not in self.denied_vm
                and target_id in self.read_grants_vm.get(action, frozenset())
            )
        return False

    def allows_host_unit(self, unit: str) -> bool:
        return unit in self.host_units and not _is_denied_host_unit(unit)

    def is_denied(self, target_kind: str, target_id: int) -> bool:
        if target_kind == "ct":
            return target_id in self.denied_ct
        return target_id in self.denied_vm if target_kind == "vm" else True

    def to_canonical_dict(self) -> dict[str, object]:
        """Return the canonical sorted representation used for ``policy_revision``."""
        limits = {"snapshot_retention_days": self.snapshot_retention_days, **self.limits}
        return {
            "version": self.version,
            "denied_targets": {"ct": sorted(self.denied_ct), "vm": sorted(self.denied_vm)},
            "mutations": {"ct": _sorted_grants(self.grants), "vm": _sorted_grants(self.vm_grants)},
            "reads": {
                "ct": _sorted_grants(self.read_grants_ct),
                "vm": _sorted_grants(self.read_grants_vm),
                "host_units": sorted(self.host_units),
            },
            "limits": {key: limits[key] for key in sorted(limits)},
        }

    @property
    def policy_revision(self) -> str:
        """SHA-256 digest of the canonicalized loaded policy structure."""
        return sha256(canonical_json(self.to_canonical_dict()).encode("ascii"))


def _positive_int(value: object) -> bool:
    # bool is an int subclass; `true` must not silently admit CT 1.
    return type(value) is int and value >= 1


def _require_exact_keys(data: object, expected: frozenset[str], label: str) -> dict[str, object]:
    if not isinstance(data, dict) or set(data) != expected:
        raise PolicyError(f"policy {label} keys must be exactly {sorted(expected)}")
    return data


def _parse_id_list(raw: object, label: str) -> frozenset[int]:
    if not isinstance(raw, list) or not all(_positive_int(item) for item in raw):
        raise PolicyError(f"policy {label} must be a list of positive integers")
    return frozenset(raw)


def _parse_action_grants(raw: object, *, allowed: frozenset[str], label: str) -> dict[str, frozenset[int]]:
    if not isinstance(raw, dict):
        raise PolicyError(f"policy {label} must map each action to a list of positive integers")
    grants = {action: _parse_id_list(ids, f"{label}.{action}") for action, ids in raw.items()}
    excluded = sorted(action for action in grants if is_excluded_action(action))
    if excluded:
        raise PolicyError(f"policy {label} names excluded actions: {excluded}")
    unknown = sorted(set(grants) - allowed)
    if unknown:
        raise PolicyError(f"policy {label} names unknown actions: {unknown}")
    return grants


def _is_denied_host_unit(unit: str) -> bool:
    """Return whether the unit, or the template of an instance such as ``sshd@1.service``, handles logins."""
    stem, _, suffix = unit.lower().rpartition(".")
    return f"{stem.split('@', 1)[0]}.{suffix}" in _DENIED_HOST_UNITS


def _validate_host_unit(unit: object) -> str:
    if (
        not isinstance(unit, str)
        or not _HOST_UNIT_RE.fullmatch(unit)
        or unit.startswith((".", "-"))
        or ".." in unit
    ):
        raise PolicyError(f"policy reads.host_units contains invalid unit name: {unit!r}")
    if _is_denied_host_unit(unit):
        raise PolicyError(f"policy reads.host_units denies auth/audit unit: {unit!r}")
    return unit


def _check_denied_overlap(denied: frozenset[int], grants: Mapping[str, frozenset[int]], label: str) -> None:
    for action, ids in sorted(grants.items()):
        overlap = sorted(denied & ids)
        if overlap:
            raise PolicyError(f"policy denied_targets overlaps {label}.{action}: {overlap}")


def _load_v2(data: dict[str, object]) -> Policy:
    _require_exact_keys(data, _V2_POLICY_KEYS, "root")
    grants = _parse_action_grants(data["grants"], allowed=TYPED_ACTIONS, label="grants")
    retention = data["snapshot_retention_days"]
    if not _positive_int(retention):
        raise PolicyError("policy snapshot_retention_days must be a positive integer")
    return Policy(
        grants=grants, snapshot_retention_days=retention, version=2, limits={"snapshot_retention_days": retention}
    )


def _load_v3(data: dict[str, object]) -> Policy:
    _require_exact_keys(data, _V3_POLICY_KEYS, "root")
    denied = _require_exact_keys(data["denied_targets"], _GUEST_KEYS, "denied_targets")
    denied_ct = _parse_id_list(denied["ct"], "denied_targets.ct")
    denied_vm = _parse_id_list(denied["vm"], "denied_targets.vm")
    mutations = _require_exact_keys(data["mutations"], _GUEST_KEYS, "mutations")
    ct_grants = _parse_action_grants(mutations["ct"], allowed=TYPED_ACTIONS, label="mutations.ct")
    vm_grants = _parse_action_grants(mutations["vm"], allowed=VM_MUTATION_ACTIONS, label="mutations.vm")
    reads = _require_exact_keys(data["reads"], _READ_KEYS, "reads")
    read_ct = _parse_action_grants(reads["ct"], allowed=CT_READ_ACTIONS, label="reads.ct")
    read_vm = _parse_action_grants(reads["vm"], allowed=VM_READ_ACTIONS, label="reads.vm")
    if not isinstance(reads["host_units"], list):
        raise PolicyError("policy reads.host_units must be a list of systemd unit names")
    host_units = frozenset(_validate_host_unit(unit) for unit in reads["host_units"])
    for d_ids, mapping, label in (
        (denied_ct, ct_grants, "mutations.ct"), (denied_ct, read_ct, "reads.ct"),
        (denied_vm, vm_grants, "mutations.vm"), (denied_vm, read_vm, "reads.vm"),
    ):
        _check_denied_overlap(d_ids, mapping, label)
    raw_limits = _require_exact_keys(data["limits"], _LIMIT_KEYS, "limits")
    limits: dict[str, int] = {}
    for key, value in raw_limits.items():
        if not _positive_int(value):
            raise PolicyError(f"policy limits.{key} must be a positive integer")
        if key in _LIMIT_CEILINGS and value > _LIMIT_CEILINGS[key]:
            raise PolicyError(f"policy limits.{key} exceeds hard ceiling {_LIMIT_CEILINGS[key]}")
        limits[key] = value
    return Policy(
        grants=ct_grants, snapshot_retention_days=limits["snapshot_retention_days"], version=3,
        vm_grants=vm_grants, read_grants_ct=read_ct, read_grants_vm=read_vm,
        host_units=host_units, denied_ct=denied_ct, denied_vm=denied_vm, limits=limits,
    )


def load_policy(path: Path) -> Policy:
    """Read a version 2 or version 3 policy file, failing closed on anything else."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_names)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise PolicyError(f"policy file {path} is unreadable: {exc}") from exc
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] not in (2, 3):
        raise PolicyError("policy must be an object with version 2 or 3")
    return _load_v2(data) if data["version"] == 2 else _load_v3(data)


def execution_arguments_digest(action: str, ct_id: int, version: str) -> str:
    """SHA-256 over deterministic JSON ``{"version","action","ct_id"}``."""
    return sha256(canonical_json({"version": version, "action": action, "ct_id": ct_id}).encode("ascii"))

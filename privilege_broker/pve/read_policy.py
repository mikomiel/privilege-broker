"""The decision on a typed PVE read: its risk tier and the grants of the target policy.

The modules ``read_*.py`` have no authority to change anything. They must not import, directly or
through another module, code that signs, approves or executes. A test checks this rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

from .common import CT_READ_ACTIONS, VM_READ_ACTIONS, Policy, is_excluded_action

#: Each R0 action and the kinds of target that it reads. Node actions name the node as the target.
#: For a read of one guest, the decision alone would show which guests are denied. So its reader first
#: looks for the guest, and gives the same refusal for a guest that does not exist.
METADATA_ACTIONS: dict[str, frozenset[str]] = {
    "node.status": frozenset({"node"}),
    "guest.list": frozenset({"node"}),
    "guest.status": frozenset({"ct", "vm"}),
    "guest.config": frozenset({"ct", "vm"}),
    "guest.snapshots": frozenset({"ct", "vm"}),
    "storage.list": frozenset({"node"}),
    "backup.list": frozenset({"node"}),
    "task.list": frozenset({"node"}),
}
#: Reads the journal of one unit. The target kind is ``host_unit`` and the target is the unit name.
HOST_LOG_ACTION = "host.logs"
_DIAGNOSTIC_ACTIONS = CT_READ_ACTIONS | VM_READ_ACTIONS | {HOST_LOG_ACTION}
_NODE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")


class ReadCode(StrEnum):
    """The closed failure codes of the read lane."""

    REFUSED = "PVE_READ_REFUSED"
    UNAVAILABLE = "PVE_READ_UNAVAILABLE"
    TRUNCATED = "PVE_READ_TRUNCATED"
    SENSITIVE_BLOCKED = "PVE_READ_SENSITIVE_BLOCKED"


class ReadError(Exception):
    """A read that returns no data. It has only the code, so it cannot disclose a target or its data."""

    def __init__(self, code: ReadCode) -> None:
        super().__init__(code.value)
        self.code = code


class RiskTier(StrEnum):
    R0 = "R0"  # Structural metadata.
    R1 = "R1"  # Diagnostics, only with a grant for the target.
    R2 = "R2"  # Not implemented. Every unknown action is here.
    R3 = "R3"  # Permanently excluded.


@dataclass(frozen=True)
class ReadRequest:
    """One typed read. A member with a wrong type becomes an empty text.

    No action, kind or target is empty, so ``authorize_read`` refuses such a request, and the audit log
    can still record it. An integer of more than 64 bits is also wrong, so that a record stays small.
    """

    action: str
    target_kind: str
    #: A guest ID, or the name of a node or of a systemd unit.
    target_id: int | str

    def __post_init__(self) -> None:
        target = self.target_id
        # A bool is an int, and True is equal to guest 1.
        is_target = isinstance(target, str) or (type(target) is int and target.bit_length() <= 64)
        for name, is_valid in (
            ("action", isinstance(self.action, str)),
            ("target_kind", isinstance(self.target_kind, str)),
            ("target_id", is_target),
        ):
            if not is_valid:
                object.__setattr__(self, name, "")

    @property
    def names_guest(self) -> bool:
        return self.target_kind in ("ct", "vm") and isinstance(self.target_id, int) and self.target_id >= 1

    @property
    def risk_tier(self) -> RiskTier:
        if is_excluded_action(self.action):
            return RiskTier.R3
        if self.action in METADATA_ACTIONS:
            return RiskTier.R0
        return RiskTier.R1 if self.action in _DIAGNOSTIC_ACTIONS else RiskTier.R2


def _is_permitted(policy: Policy, request: ReadRequest) -> bool:
    kind, target = request.target_kind, request.target_id
    if request.risk_tier is RiskTier.R0:
        if kind not in METADATA_ACTIONS[request.action]:
            return False
        if kind == "node":
            return isinstance(target, str) and _NODE_NAME.fullmatch(target) is not None
        return request.names_guest and not policy.is_denied(kind, target)
    if request.risk_tier is RiskTier.R1 and policy.version == 3:
        if request.action == HOST_LOG_ACTION:
            return kind == "host_unit" and isinstance(target, str) and policy.allows_host_unit(target)
        return request.names_guest and policy.allows_read(kind, request.action, target)
    return False


def authorize_read(policy: Policy, request: ReadRequest) -> None:
    """Raise the same ``PVE_READ_REFUSED`` for each reason.

    Do not send the result for an R0 read of one guest to a caller before the search for the guest: it would show
    that the guest is denied. ``read_metadata`` has the correct order.
    """
    if not _is_permitted(policy, request):
        raise ReadError(ReadCode.REFUSED)

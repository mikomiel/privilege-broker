"""Optional broker provider for typed UniFi firewall policy approvals."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import time
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal, NoReturn
from uuid import UUID, uuid4

from fastapi import BackgroundTasks, Depends, Query, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    field_validator,
    model_validator,
)
from webauthn import generate_authentication_options
from webauthn.helpers import options_to_json
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from .core.audit import append_event
from .core.canonical import b64decode, b64encode
from .core.ceremony import CeremonyError, Purpose, begin, decision
from .core.codes import Code, RefusedError
from .core.idempotency import IDEMPOTENCY_CONFLICT, idempotency_key
from .core.identity import TrustedProxyMtlsExtractor, VerifiedClient
from .core.limits import (
    MAX_PENDING_REQUESTS_PER_IDENTITY,
    PendingLimitError,
    agent_limit,
    bind_identity,
    identity_key,
)
from .core.outcomes import open_case, open_cases_job
from .core.pickup import (
    HELD_TEXT,
    UNIFI_EFFECTIVE_STATUS_SQL,
    UNIFI_GRANT_SECONDS,
    UNIFI_PICKUP_WINDOW_SECONDS,
    agent_pickup_view,
    approval_held,
    approval_held_sql,
    hold_end,
    hold_summary,
    pickup_view,
    poll_after_seconds,
    unifi_expired,
    unifi_grant_deadline,
)
from .core.refusals import Refusal
from .core.request_body import InputError, JsonObject
from .core.signing import SigningKey
from .core.version import UNIFI_EXECUTOR_COMPONENTS, UNIFI_REQUESTER_COMPONENTS, ComponentVersions
from .notifications import inert, unifi_approval_message
from .ui.labels import UniFiDisplayLabels
from .ui.pages import html_page
from .ui.view_models import (
    _READONLY_POLICY_KEYS,
    _compute_policy_diff,
    build_unifi_approval_view,
    html_json_attribute,
    summarize_unifi_notification,
    unifi_severity,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from fastapi import FastAPI
    from slowapi import Limiter

    from .core.maintenance import Job
    from .pve.service import AssertionVerifier, BrokerStore

API_PREFIX = "/v1/unifi/requests"
GRANT_SCHEMA = "unifi-firewall-approval.v1"
REQUEST_TTL = 300
GRANT_TTL = UNIFI_GRANT_SECONDS
MAX_PROPOSAL_BYTES = 32_768
_BACKFILL_BATCH_SIZE = 100
_DEFAULT_REQUEST_RETENTION_SECONDS = 30 * 86400
_MIN_REQUEST_RETENTION_SECONDS = 3600
_MAX_REQUEST_RETENTION_SECONDS = 3650 * 86400
_RETENTION_BATCH_SIZE = 100
_EXPIRY_BATCH_SIZE = 100
#: The rows for which ``unifi_expired`` is true. Each part has its partial index.
_EXPIRED_SQL = """
    SELECT request_id, status, expires_at FROM unifi_broker_requests
    WHERE status = 'pending' AND claimed_at IS NULL AND expires_at <= :now
    UNION ALL
    SELECT request_id, status, expires_at FROM unifi_broker_requests
    WHERE status = 'approved' AND claimed_at IS NULL AND expires_at <= :now
    LIMIT :batch
"""
#: The claims whose outcome is unknown, but not marked. The partial index has only these and the active grants.
#: The result route marks its own case, so one with a result comes from a release that does not do this.
_UNKNOWN_OUTCOME_SQL = """
    SELECT request_id, CASE
        WHEN result IS NULL THEN 'no result when the grant ended at ' || MIN(expires_at, claimed_at + :grant)
        ELSE 'the executor reported uncertain' END AS summary
    FROM unifi_broker_requests
    WHERE claimed_at IS NOT NULL AND outcome_unknown_at IS NULL
      AND (result IS NULL OR instr(result, '"state":"uncertain"') > 0)
      AND (result IS NOT NULL OR MIN(expires_at, claimed_at + :grant) <= :now)
    LIMIT :batch
"""
_PRUNE_UNCLAIMED_SQL = """
    SELECT request_id FROM unifi_broker_requests
    WHERE claimed_at IS NULL
      AND status IN ('pending', 'approved', 'denied', 'expired')
      AND expires_at <= ?
    ORDER BY expires_at, request_id LIMIT ?
"""
#: The withdrawn approvals. No request ends before it was created, so the index of the creation time finds them.
_PRUNE_WITHDRAWN_SQL = """
    SELECT request_id FROM unifi_broker_requests
    WHERE (created_at IS NULL OR created_at <= ?) AND status = 'cancelled' AND claimed_at IS NULL AND expires_at <= ?
    LIMIT ?
"""
_PRUNE_TERMINAL_SQL = """
    SELECT request_id FROM unifi_broker_requests
    WHERE claimed_at IS NOT NULL
      AND (outcome_checked_at IS NOT NULL OR (result IS NOT NULL AND outcome_unknown_at IS NULL))
      AND claimed_at <= ?
      AND expires_at <= ?
    ORDER BY claimed_at, expires_at, request_id LIMIT ?
"""
_LIST_COLUMNS = "request_id, proposal, status, expires_at, claimed_at, result, created_at, pickup_deadline, hold_until"
_LIST_REQUESTS_SQL = (
    f"SELECT {_LIST_COLUMNS} FROM unifi_broker_requests "
    "WHERE requester = ? AND source = ? "
    "ORDER BY created_at DESC, request_id DESC LIMIT ?"
)
#: By the status that the requester reads, which is ``pending`` during a hold. ``?3`` is the time.
_LIST_REQUESTS_BY_STATUS_SQL = (
    f"SELECT {_LIST_COLUMNS} FROM unifi_broker_requests "
    f"WHERE requester = ? AND source = ? AND CASE WHEN {approval_held_sql('?3')} THEN 'pending' "
    f"ELSE {UNIFI_EFFECTIVE_STATUS_SQL.replace('?', '?3')} END = ? "
    "ORDER BY created_at DESC, request_id DESC LIMIT ?"
)
ListStatus = Literal["pending", "approved", "denied", "expired"]
_DEFAULT_LIST_LIMIT = 20
_MAX_LIST_LIMIT = 100
EXECUTOR_CAPABILITIES_HEADER = "x-unifi-executor-capabilities"
ExecutorCapability = Literal["policy", "reorder", "traffic_list", "policy_batch"]
_ALL_CAPABILITIES = frozenset({"policy", "reorder", "traffic_list", "policy_batch"})
_DEFAULT_EXECUTOR_CAPABILITIES = frozenset({"policy"})
Operation = Literal[
    "create",
    "update",
    "delete",
    "reorder",
    "traffic_list_create",
    "traffic_list_update",
    "traffic_list_delete",
    "policy_batch",
]
_CLIENT_REF_RE = re.compile(r"\Aref:[a-z0-9][a-z0-9_-]{0,59}\Z")
_LOWERCASE_UUID_RE = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_MAX_BATCH_STEPS = 20
Rule = JsonObject
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


def _require_lowercase_uuid(value: Any) -> str:
    if type(value) is not str or _LOWERCASE_UUID_RE.match(value) is None:
        raise InputError("expected a strict lowercase hyphenated UUID")
    return value


def _require_client_ref(value: str) -> None:
    if _CLIENT_REF_RE.match(value) is None:
        raise InputError("invalid batch client_ref")


_StrictUUID = Annotated[UUID, BeforeValidator(_require_lowercase_uuid)]
_TRAFFIC_LIST_TYPES = frozenset({"PORTS", "IPV4_ADDRESSES", "IPV6_ADDRESSES"})
_TRAFFIC_LIST_WRITE_KEYS = frozenset({"name", "type", "items"})
_TRAFFIC_LIST_READ_KEYS = frozenset({"id", "name", "type", "items"})
_MAX_TRAFFIC_LIST_ITEMS = 2000


def _proposal_operation(raw_proposal: str) -> str | None:
    try:
        parsed = json.loads(raw_proposal)
    except (TypeError, ValueError):
        return None
    operation = parsed.get("operation") if isinstance(parsed, dict) else None
    return operation if isinstance(operation, str) else None


def _canonical(data: object) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _work_approved_sql(scope_count: int) -> str:
    placeholders = ", ".join("?" for _ in range(scope_count))
    return f"""
        SELECT request_id FROM unifi_broker_requests
        WHERE status = 'approved'
          AND claimed_at IS NULL
          AND scope_key IS NOT NULL
          AND scope_key IN ({placeholders})
          AND expires_at > ?
          AND NOT {approval_held_sql(f'?{scope_count + 1}')}
        ORDER BY expires_at, request_id LIMIT 20
    """


def _work_recover_sql(scope_count: int) -> str:
    placeholders = ", ".join("?" for _ in range(scope_count))
    return f"""
        SELECT request_id FROM unifi_broker_requests
        WHERE claimed_by = ?
          AND result IS NULL
          AND scope_key IS NOT NULL
          AND scope_key IN ({placeholders})
          AND min(expires_at, claimed_at + ?) <= ?
        ORDER BY claimed_at, request_id LIMIT 20
    """


def _missing_scope_sql(*, after_cursor: bool) -> str:
    if after_cursor:
        return """
            SELECT request_id, proposal, digest, claimed_at FROM unifi_broker_requests
            WHERE scope_key IS NULL AND request_id > ?
            ORDER BY request_id LIMIT ?
        """
    return """
        SELECT request_id, proposal, digest, claimed_at FROM unifi_broker_requests
        WHERE scope_key IS NULL
        ORDER BY request_id LIMIT ?
    """


class UniFiTarget(BaseModel):
    """Configured tuple of controller identities that can be changed."""

    model_config = ConfigDict(extra="forbid")
    site_id: UUID
    source_zone: UUID
    destination_zone: UUID


class UniFiOrder(BaseModel):
    """Zone-pair ordering as read from the Integration API."""

    model_config = ConfigDict(extra="forbid")
    beforeSystemDefined: list[UUID] = Field(max_length=2000)
    afterSystemDefined: list[UUID] = Field(max_length=2000)

    @model_validator(mode="after")
    def verify_unique(self) -> UniFiOrder:
        combined = self.beforeSystemDefined + self.afterSystemDefined
        if len(combined) != len(set(combined)):
            raise InputError("firewall ordering contains duplicate policy IDs")
        return self


def _validate_port_item(item: dict[str, Any]) -> None:
    item_type = item.get("type")
    if item_type == "PORT_NUMBER":
        if set(item) != {"type", "value"}:
            raise InputError("invalid PORT_NUMBER item keys")
        value = item["value"]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
            raise InputError("invalid port number")
        return
    if item_type == "PORT_NUMBER_RANGE":
        if set(item) != {"type", "start", "stop"}:
            raise InputError("invalid PORT_NUMBER_RANGE item keys")
        start, stop = item["start"], item["stop"]
        if (
            isinstance(start, bool)
            or isinstance(stop, bool)
            or not isinstance(start, int)
            or not isinstance(stop, int)
            or not 1 <= start <= stop <= 65535
        ):
            raise InputError("invalid port range")
        return
    raise InputError("unsupported port traffic-list item type")


def _validate_ip_item(item: dict[str, Any], *, ipv6: bool) -> None:
    addr_cls = ipaddress.IPv6Address if ipv6 else ipaddress.IPv4Address
    net_cls = ipaddress.IPv6Network if ipv6 else ipaddress.IPv4Network
    item_type = item.get("type")
    if item_type == "IP_ADDRESS":
        if set(item) != {"type", "value"} or not isinstance(item["value"], str):
            raise InputError("invalid IP_ADDRESS item")
        if ipv6 and "%" in item["value"]:
            raise InputError("scoped IPv6 address is not allowed")
        addr = addr_cls(item["value"])
        if ipv6 and getattr(addr, "scope_id", None) is not None:
            raise InputError("scoped IPv6 address is not allowed")
        return
    if item_type == "SUBNET":
        if set(item) != {"type", "value"} or not isinstance(item["value"], str) or "/" not in item["value"]:
            raise InputError("invalid SUBNET item")
        if ipv6 and "%" in item["value"]:
            raise InputError("scoped IPv6 subnet is not allowed")
        prefix_addr = addr_cls(item["value"].split("/", 1)[0])
        if ipv6 and getattr(prefix_addr, "scope_id", None) is not None:
            raise InputError("scoped IPv6 subnet is not allowed")
        net_cls(item["value"], strict=False)
        return
    if item_type == "IP_ADDRESS_RANGE":
        if (
            set(item) != {"type", "start", "stop"}
            or not isinstance(item["start"], str)
            or not isinstance(item["stop"], str)
        ):
            raise InputError("invalid IP_ADDRESS_RANGE item")
        if ipv6 and ("%" in item["start"] or "%" in item["stop"]):
            raise InputError("scoped IPv6 address is not allowed")
        start_addr = addr_cls(item["start"])
        stop_addr = addr_cls(item["stop"])
        if ipv6 and (
            getattr(start_addr, "scope_id", None) is not None or getattr(stop_addr, "scope_id", None) is not None
        ):
            raise InputError("scoped IPv6 address is not allowed")
        if start_addr > stop_addr:
            raise InputError("IP range start exceeds stop")
        return
    raise InputError("unsupported IP traffic-list item type")


def _validate_traffic_list_body(body: Rule, *, expect_id: UUID | None) -> str:
    expected_keys = _TRAFFIC_LIST_READ_KEYS if expect_id is not None else _TRAFFIC_LIST_WRITE_KEYS
    if set(body) != expected_keys:
        raise InputError("traffic-list body keys do not match the supported schema")
    if expect_id is not None and body.get("id") != str(expect_id):
        raise InputError("traffic-list preview ID does not match list_id")
    name = body.get("name")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 128:
        raise InputError("traffic-list name must be 1 to 128 characters")
    list_type = body.get("type")
    if not isinstance(list_type, str) or list_type not in _TRAFFIC_LIST_TYPES:
        raise InputError("unsupported traffic-list type")
    items = body.get("items")
    if not isinstance(items, list) or not 1 <= len(items) <= _MAX_TRAFFIC_LIST_ITEMS:
        raise InputError("traffic-list items must be a non-empty list within bounds")
    for item in items:
        if not isinstance(item, dict):
            raise InputError("traffic-list items must be objects")
        if list_type == "PORTS":
            _validate_port_item(item)
        else:
            _validate_ip_item(item, ipv6=(list_type == "IPV6_ADDRESSES"))
    return list_type


def _validate_policy_fields(
    operation: Literal["create", "update", "delete"],
    target: UniFiTarget,
    policy_id: UUID | None,
    before: Rule | None,
    after: Rule | None,
    *,
    reject_sentinel_index: bool,
) -> None:
    if operation == "create":
        if policy_id is not None or before is not None or after is None:
            raise InputError("create needs a new rule preview")
        if after.get("enabled") is not False:
            raise InputError("create needs a disabled rule")
    else:
        if policy_id is None or before is None or before.get("id") != str(policy_id):
            raise InputError("update and delete need the existing rule preview")
        metadata = before.get("metadata")
        if (
            not isinstance(metadata, dict)
            or metadata.get("origin") != "USER_DEFINED"
            or (reject_sentinel_index and before.get("index") == 2_147_483_647)
        ):
            raise InputError("only user-defined policies may be changed")
        if (after is None) != (operation == "delete"):
            raise InputError("the proposed after state does not match the operation")

    for rule in (before, after):
        if rule is None:
            continue
        for side, zone in (("source", target.source_zone), ("destination", target.destination_zone)):
            selector = rule.get(side)
            if not isinstance(selector, dict) or selector.get("zoneId") != str(zone):
                raise InputError("the rule zone does not match its target")


class UniFiPolicyProposal(BaseModel):
    """A complete, controller-state-bound firewall policy approval preview."""

    model_config = ConfigDict(extra="forbid")
    operation: Literal["create", "update", "delete"]
    target: UniFiTarget
    policy_id: UUID | None
    before: Rule | None
    after: Rule | None
    order: UniFiOrder
    reason: Reason

    @model_validator(mode="after")
    def check_operation(self) -> UniFiPolicyProposal:
        _validate_policy_fields(
            self.operation,
            self.target,
            self.policy_id,
            self.before,
            self.after,
            reject_sentinel_index=True,
        )
        return self


class UniFiReorderProposal(BaseModel):
    """A complete, zone-pair policy ordering approval preview."""

    model_config = ConfigDict(extra="forbid")
    operation: Literal["reorder"]
    target: UniFiTarget
    order: UniFiOrder
    after_order: UniFiOrder
    reason: Reason

    @model_validator(mode="after")
    def check_reorder(self) -> UniFiReorderProposal:
        before_ids = self.order.beforeSystemDefined + self.order.afterSystemDefined
        after_ids = self.after_order.beforeSystemDefined + self.after_order.afterSystemDefined
        if not before_ids:
            raise InputError("reorder requires at least one user-defined policy")
        if len(after_ids) != len(before_ids) or set(after_ids) != set(before_ids):
            raise InputError("after_order must be an exact permutation of order")
        if self.after_order == self.order:
            raise InputError("reorder must change the current ordering")
        return self


def _normalized_traffic_list_write(body: Rule, list_type: str) -> dict[str, Any]:
    if list_type == "PORTS":
        return {"name": body["name"], "type": list_type, "items": body["items"]}
    ipv6 = list_type == "IPV6_ADDRESSES"
    addr_cls = ipaddress.IPv6Address if ipv6 else ipaddress.IPv4Address
    net_cls = ipaddress.IPv6Network if ipv6 else ipaddress.IPv4Network
    normalized_items: list[dict[str, Any]] = []
    for item in body["items"]:
        assert isinstance(item, dict)
        item_type = item["type"]
        if item_type == "IP_ADDRESS":
            normalized_items.append({"type": item_type, "value": str(addr_cls(str(item["value"])))})
        elif item_type == "SUBNET":
            normalized_items.append({"type": item_type, "value": str(net_cls(str(item["value"]), strict=False))})
        else:
            normalized_items.append(
                {
                    "type": item_type,
                    "start": str(addr_cls(str(item["start"]))),
                    "stop": str(addr_cls(str(item["stop"]))),
                }
            )
    return {"name": body["name"], "type": list_type, "items": normalized_items}


class UniFiTrafficListProposal(BaseModel):
    """A complete, site-scoped traffic-matching-list approval preview."""

    model_config = ConfigDict(extra="forbid")
    operation: Literal["traffic_list_create", "traffic_list_update", "traffic_list_delete"]
    site_id: UUID
    list_id: UUID | None
    before: Rule | None
    after: Rule | None
    reason: Reason

    @model_validator(mode="after")
    def check_traffic_list(self) -> UniFiTrafficListProposal:
        if self.operation == "traffic_list_create":
            if self.list_id is not None or self.before is not None or self.after is None:
                raise InputError("traffic_list_create needs a new traffic-list body")
            _validate_traffic_list_body(self.after, expect_id=None)
            return self
        if self.list_id is None or self.before is None:
            raise InputError("traffic-list update and delete need the existing list preview")
        before_type = _validate_traffic_list_body(self.before, expect_id=self.list_id)
        if self.operation == "traffic_list_delete":
            if self.after is not None:
                raise InputError("traffic_list_delete must not include an after body")
            return self
        if self.after is None:
            raise InputError("traffic_list_update needs an after body")
        after_type = _validate_traffic_list_body(self.after, expect_id=None)
        if before_type != after_type:
            raise InputError("traffic-list type cannot change on update")
        before_write = {key: self.before[key] for key in _TRAFFIC_LIST_WRITE_KEYS}
        if _normalized_traffic_list_write(before_write, before_type) == _normalized_traffic_list_write(
            self.after, after_type
        ):
            raise InputError("traffic_list_update must change at least one field")
        return self


class UniFiBatchBeforeOrder(BaseModel):
    """Strict lowercase zone-pair policy ordering snapshot for a policy batch."""

    model_config = ConfigDict(extra="forbid")
    beforeSystemDefined: list[_StrictUUID] = Field(max_length=2000)
    afterSystemDefined: list[_StrictUUID] = Field(max_length=2000)

    @model_validator(mode="after")
    def verify_unique(self) -> UniFiBatchBeforeOrder:
        combined = self.beforeSystemDefined + self.afterSystemDefined
        if len(combined) != len(set(combined)):
            raise InputError("firewall ordering contains duplicate policy IDs")
        return self


class UniFiBatchAfterOrder(BaseModel):
    """Target zone-pair ordering containing surviving UUIDs and created client_refs."""

    model_config = ConfigDict(extra="forbid")
    beforeSystemDefined: list[str] = Field(max_length=2000)
    afterSystemDefined: list[str] = Field(max_length=2000)

    @model_validator(mode="after")
    def verify_entries(self) -> UniFiBatchAfterOrder:
        combined = self.beforeSystemDefined + self.afterSystemDefined
        for entry in combined:
            if _LOWERCASE_UUID_RE.match(entry) is None and _CLIENT_REF_RE.match(entry) is None:
                raise InputError("after_order entries must be lowercase UUIDs or valid client_refs")
        if len(combined) != len(set(combined)):
            raise InputError("after_order contains duplicate entries")
        return self


class UniFiBatchCreateStep(BaseModel):
    """A disabled-rule creation step inside a policy_batch proposal."""

    model_config = ConfigDict(extra="forbid")
    op: Literal["create"]
    client_ref: str | None
    after: Rule

    @model_validator(mode="after")
    def check_step(self) -> UniFiBatchCreateStep:
        if self.client_ref is not None:
            _require_client_ref(self.client_ref)
        if self.after.get("enabled") is not False:
            raise InputError("create needs a disabled rule")
        if _READONLY_POLICY_KEYS & self.after.keys():
            raise InputError("proposed policy body must omit id, index, and metadata")
        return self


class UniFiBatchUpdateStep(BaseModel):
    """A user-defined policy replacement step inside a policy_batch proposal."""

    model_config = ConfigDict(extra="forbid")
    op: Literal["update"]
    policy_id: _StrictUUID
    before: Rule
    after: Rule

    @model_validator(mode="after")
    def check_step(self) -> UniFiBatchUpdateStep:
        if _READONLY_POLICY_KEYS & self.after.keys():
            raise InputError("proposed policy body must omit id, index, and metadata")
        if self.before.get("id") != str(self.policy_id):
            raise InputError("update and delete need the existing rule preview")
        metadata = self.before.get("metadata")
        if (
            not isinstance(metadata, dict)
            or metadata.get("origin") != "USER_DEFINED"
            or self.before.get("index") == 2_147_483_647
        ):
            raise InputError("only user-defined policies may be changed")
        if not _compute_policy_diff(self.before, self.after, UniFiDisplayLabels())["changed"]:
            raise InputError("update step must change at least one field")
        return self


class UniFiBatchDeleteStep(BaseModel):
    """A user-defined policy deletion step inside a policy_batch proposal."""

    model_config = ConfigDict(extra="forbid")
    op: Literal["delete"]
    policy_id: _StrictUUID
    before: Rule
    after: None

    @model_validator(mode="after")
    def check_step(self) -> UniFiBatchDeleteStep:
        if self.before.get("id") != str(self.policy_id):
            raise InputError("update and delete need the existing rule preview")
        metadata = self.before.get("metadata")
        if (
            not isinstance(metadata, dict)
            or metadata.get("origin") != "USER_DEFINED"
            or self.before.get("index") == 2_147_483_647
        ):
            raise InputError("only user-defined policies may be changed")
        return self


UniFiBatchStep = Annotated[
    UniFiBatchCreateStep | UniFiBatchUpdateStep | UniFiBatchDeleteStep,
    Field(discriminator="op"),
]


class UniFiPolicyBatchProposal(BaseModel):
    """A single-zone-pair, multi-step firewall policy approval preview."""

    model_config = ConfigDict(extra="forbid")
    operation: Literal["policy_batch"]
    target: UniFiTarget
    before_order: UniFiBatchBeforeOrder
    steps: list[UniFiBatchStep] = Field(min_length=1, max_length=_MAX_BATCH_STEPS)
    after_order: UniFiBatchAfterOrder | None
    reason: Reason

    @field_validator("target", mode="before")
    @classmethod
    def check_target_uuids(cls, value: Any) -> Any:
        if isinstance(value, dict):
            for key in ("site_id", "source_zone", "destination_zone"):
                if key in value:
                    _require_lowercase_uuid(value[key])
        return value

    @model_validator(mode="after")
    def check_batch(self) -> UniFiPolicyBatchProposal:
        before_before = [str(pid) for pid in self.before_order.beforeSystemDefined]
        before_after = [str(pid) for pid in self.before_order.afterSystemDefined]
        before_id_set = set(before_before) | set(before_after)

        seen_refs: set[str] = set()
        seen_ids: set[UUID] = set()
        deleted_ids: set[str] = set()
        create_count = 0

        for step in self.steps:
            if isinstance(step, UniFiBatchCreateStep):
                create_count += 1
                _validate_policy_fields("create", self.target, None, None, step.after, reject_sentinel_index=True)
                if step.client_ref is not None:
                    if step.client_ref in seen_refs:
                        raise InputError("policy_batch contains duplicate client_ref")
                    seen_refs.add(step.client_ref)
            else:
                _validate_policy_fields(
                    step.op,
                    self.target,
                    step.policy_id,
                    step.before,
                    step.after,
                    reject_sentinel_index=True,
                )
                if step.policy_id in seen_ids:
                    raise InputError("policy_batch contains duplicate target policy_id")
                seen_ids.add(step.policy_id)
                pid_str = str(step.policy_id)
                if pid_str not in before_id_set:
                    raise InputError("batch step policy_id must exist in before_order")
                if step.op == "delete":
                    deleted_ids.add(pid_str)

        if self.after_order is not None:
            if len(seen_refs) != create_count:
                raise InputError("every create step requires a client_ref when after_order is set")
            expected_ids = (before_id_set - deleted_ids) | seen_refs
            after_ids = self.after_order.beforeSystemDefined + self.after_order.afterSystemDefined
            if set(after_ids) != expected_ids:
                raise InputError("after_order must contain exactly surviving policy IDs and created client_refs")
            if create_count == 0:
                surviving_before = [pid for pid in before_before if pid not in deleted_ids]
                surviving_after = [pid for pid in before_after if pid not in deleted_ids]
                if (
                    self.after_order.beforeSystemDefined == surviving_before
                    and self.after_order.afterSystemDefined == surviving_after
                ):
                    raise InputError("after_order must change surviving ordering when there are no create steps")
        return self


UniFiProposal = Annotated[
    UniFiPolicyProposal | UniFiReorderProposal | UniFiTrafficListProposal | UniFiPolicyBatchProposal,
    Field(discriminator="operation"),
]
_PROPOSAL_ADAPTER: TypeAdapter[UniFiProposal] = TypeAdapter(UniFiProposal)


class _LegacyOrder(BaseModel):
    model_config = ConfigDict(extra="forbid")
    beforeSystemDefined: list[UUID] = Field(max_length=2000)
    afterSystemDefined: list[UUID] = Field(max_length=2000)


class _LegacyPolicyRecovery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: Literal["create", "update", "delete"]
    target: UniFiTarget
    policy_id: UUID | None
    before: Rule | None
    after: Rule | None
    order: _LegacyOrder
    reason: Reason

    @model_validator(mode="after")
    def check_operation(self) -> _LegacyPolicyRecovery:
        _validate_policy_fields(
            self.operation,
            self.target,
            self.policy_id,
            self.before,
            self.after,
            reject_sentinel_index=False,
        )
        return self


class UniFiPolicy(BaseModel):
    """Explicit requester, executor, and target scope for this provider."""

    model_config = ConfigDict(extra="forbid")
    requesters: dict[str, str | list[str]] = Field(min_length=1)
    executor: str = Field(min_length=1)
    executor_sources: list[str] = Field(min_length=1)
    targets: list[UniFiTarget] = Field(default_factory=list)
    allow_reorder: bool = False
    traffic_list_sites: list[UUID] = Field(default_factory=list)
    labels: UniFiDisplayLabels = Field(default_factory=UniFiDisplayLabels)
    request_retention_seconds: int = Field(
        default=_DEFAULT_REQUEST_RETENTION_SECONDS,
        ge=_MIN_REQUEST_RETENTION_SECONDS,
        le=_MAX_REQUEST_RETENTION_SECONDS,
        strict=True,
    )

    @model_validator(mode="after")
    def check_identities(self) -> UniFiPolicy:
        if self.executor in self.requesters or any(not name.strip() for name in self.requesters):
            raise ValueError("request and execution identities must be distinct")
        if not self.targets and not self.traffic_list_sites:
            raise ValueError("at least one target zone pair or traffic-list site is required")
        if self.allow_reorder and not self.targets:
            raise ValueError("allow_reorder requires at least one target zone pair")
        return self


def _operation_capability(operation: str) -> ExecutorCapability:
    if operation in ("create", "update", "delete"):
        return "policy"
    if operation == "reorder":
        return "reorder"
    if operation in ("traffic_list_create", "traffic_list_update", "traffic_list_delete"):
        return "traffic_list"
    if operation == "policy_batch":
        return "policy_batch"
    raise ValueError("unsupported UniFi operation")


def _proposal_capability(proposal: UniFiProposal) -> ExecutorCapability:
    return _operation_capability(proposal.operation)


def _proposal_requires_reorder(proposal: UniFiProposal) -> bool:
    return isinstance(proposal, UniFiPolicyBatchProposal) and proposal.after_order is not None


def _scope_key(capability: ExecutorCapability, scope: UniFiTarget | UUID, *, requires_reorder: bool = False) -> str:
    if capability == "policy" and isinstance(scope, UniFiTarget):
        return f"zone:{scope.site_id}:{scope.source_zone}:{scope.destination_zone}"
    if capability == "reorder" and isinstance(scope, UniFiTarget):
        return f"reorder:{scope.site_id}:{scope.source_zone}:{scope.destination_zone}"
    if capability == "policy_batch" and isinstance(scope, UniFiTarget):
        prefix = "batch_reorder" if requires_reorder else "batch"
        return f"{prefix}:{scope.site_id}:{scope.source_zone}:{scope.destination_zone}"
    return f"traffic_list:{scope}"


def _scope_ref(proposal: UniFiProposal) -> UniFiTarget | UUID:
    if isinstance(proposal, (UniFiPolicyProposal, UniFiReorderProposal, UniFiPolicyBatchProposal)):
        return proposal.target
    return proposal.site_id


def _scope_in_policy(
    capability: ExecutorCapability,
    scope: UniFiTarget | UUID,
    policy: UniFiPolicy,
    *,
    requires_reorder: bool = False,
) -> bool:
    if capability == "policy":
        return isinstance(scope, UniFiTarget) and scope in policy.targets
    if capability == "reorder":
        return policy.allow_reorder and isinstance(scope, UniFiTarget) and scope in policy.targets
    if capability == "policy_batch":
        return isinstance(scope, UniFiTarget) and scope in policy.targets and (
            policy.allow_reorder or not requires_reorder
        )
    return isinstance(scope, UUID) and scope in policy.traffic_list_sites


def _authorize_scope(
    capability: ExecutorCapability,
    scope: UniFiTarget | UUID,
    policy: UniFiPolicy,
    *,
    requires_reorder: bool = False,
) -> None:
    if not _scope_in_policy(capability, scope, policy, requires_reorder=requires_reorder):
        if (capability == "reorder" or (capability == "policy_batch" and requires_reorder)) and not (
            policy.allow_reorder
        ):
            raise Refusal(403, Code.POLICY_REFUSED, "firewall policy reordering is not enabled in the broker policy")
        if isinstance(scope, UniFiTarget):
            raise Refusal(403, Code.POLICY_REFUSED, "firewall zone pair is outside the broker policy")
        raise Refusal(403, Code.POLICY_REFUSED, "traffic matching list site is outside the broker policy")


def _authorize_proposal(proposal: UniFiProposal, policy: UniFiPolicy) -> None:
    _authorize_scope(
        _proposal_capability(proposal),
        _scope_ref(proposal),
        policy,
        requires_reorder=_proposal_requires_reorder(proposal),
    )


def _parse_recovery_proposal(raw_proposal: str) -> tuple[dict[str, Any], ExecutorCapability, UniFiTarget | UUID, bool]:
    try:
        proposal = _PROPOSAL_ADAPTER.validate_json(raw_proposal)
        return (
            proposal.model_dump(mode="json"),
            _proposal_capability(proposal),
            _scope_ref(proposal),
            _proposal_requires_reorder(proposal),
        )
    except ValueError:
        legacy = _LegacyPolicyRecovery.model_validate_json(raw_proposal)
        return legacy.model_dump(mode="json"), "policy", legacy.target, False


def _scope_key_from_row(raw_proposal: str, digest: str, *, claimed: bool) -> str | None:
    if not isinstance(raw_proposal, str) or not isinstance(digest, str):
        return None
    if hashlib.sha256(raw_proposal.encode()).hexdigest() != digest:
        return None
    try:
        if claimed:
            _, capability, scope, requires_reorder = _parse_recovery_proposal(raw_proposal)
            return _scope_key(capability, scope, requires_reorder=requires_reorder)
        proposal = _PROPOSAL_ADAPTER.validate_json(raw_proposal)
        return _scope_key(
            _proposal_capability(proposal),
            _scope_ref(proposal),
            requires_reorder=_proposal_requires_reorder(proposal),
        )
    except ValueError:
        return None


def _executor_capabilities(request: Request) -> frozenset[str]:
    values = request.headers.getlist(EXECUTOR_CAPABILITIES_HEADER)
    if not values:
        return _DEFAULT_EXECUTOR_CAPABILITIES
    if len(values) > 1:
        raise Refusal(400, Code.INVALID_REQUEST, "repeated UniFi executor capabilities header is not allowed")
    tokens = [item.strip() for item in values[0].split(",")]
    if not tokens or any(token not in _ALL_CAPABILITIES for token in tokens):
        raise Refusal(400, Code.INVALID_REQUEST, "invalid UniFi executor capabilities header")
    return frozenset(tokens)


def _scopes_for_capabilities(policy: UniFiPolicy, capabilities: frozenset[str]) -> tuple[str, ...]:
    scopes: list[str] = []
    if "policy" in capabilities:
        scopes.extend(_scope_key("policy", target) for target in policy.targets)
    if "reorder" in capabilities and policy.allow_reorder:
        scopes.extend(_scope_key("reorder", target) for target in policy.targets)
    if "traffic_list" in capabilities:
        scopes.extend(_scope_key("traffic_list", site_id) for site_id in policy.traffic_list_sites)
    if "policy_batch" in capabilities:
        scopes.extend(_scope_key("policy_batch", target, requires_reorder=False) for target in policy.targets)
        if policy.allow_reorder:
            scopes.extend(_scope_key("policy_batch", target, requires_reorder=True) for target in policy.targets)
    return tuple(dict.fromkeys(scopes))


class Assertion(BaseModel):
    credential: JsonObject


BatchReorderStatus = Literal["none", "verified", "skipped_already_matched", "uncertain", "not_attempted"]
BatchStepStatus = Literal["verified", "uncertain", "not_attempted"]


class UniFiBatchCreatedID(BaseModel):
    """A verified policy creation mapping returned inside result.batch."""

    model_config = ConfigDict(extra="forbid")
    step_index: int = Field(ge=0, le=_MAX_BATCH_STEPS - 1, strict=True)
    client_ref: str | None = None
    policy_id: _StrictUUID

    @model_validator(mode="after")
    def check_client_ref(self) -> UniFiBatchCreatedID:
        if self.client_ref is not None:
            _require_client_ref(self.client_ref)
        return self

    def encoded_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "client_ref": self.client_ref,
            "policy_id": str(self.policy_id),
        }


class UniFiBatchStepResult(BaseModel):
    """Per-step execution or reconciliation outcome inside result.batch."""

    model_config = ConfigDict(extra="forbid")
    index: int = Field(ge=0, le=_MAX_BATCH_STEPS - 1, strict=True)
    op: Literal["create", "update", "delete"]
    client_ref: str | None = None
    policy_id: _StrictUUID | None
    status: BatchStepStatus

    @model_validator(mode="after")
    def check_step_result(self) -> UniFiBatchStepResult:
        if self.op != "create":
            if "client_ref" in self.model_fields_set:
                raise InputError("client_ref is allowed only on create step results")
            if self.policy_id is None:
                raise InputError("update and delete step results require policy_id")
        else:
            if self.client_ref is not None:
                _require_client_ref(self.client_ref)
            if self.status == "verified" and self.policy_id is None:
                raise InputError("verified create step results require policy_id")
        return self

    def encoded_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"index": self.index, "op": self.op}
        if self.op == "create":
            data["client_ref"] = self.client_ref
        data["policy_id"] = str(self.policy_id) if self.policy_id is not None else None
        data["status"] = self.status
        return data


class UniFiBatchResult(BaseModel):
    """Bounded per-batch outcome reported by the UniFi executor."""

    model_config = ConfigDict(extra="forbid")
    created_policy_ids: list[UniFiBatchCreatedID] = Field(max_length=_MAX_BATCH_STEPS)
    updated_policy_ids: list[_StrictUUID] = Field(max_length=_MAX_BATCH_STEPS)
    deleted_policy_ids: list[_StrictUUID] = Field(max_length=_MAX_BATCH_STEPS)
    reorder_status: BatchReorderStatus
    steps_total: int = Field(ge=1, le=_MAX_BATCH_STEPS, strict=True)
    steps_attempted: int = Field(ge=0, le=_MAX_BATCH_STEPS, strict=True)
    steps_verified: int = Field(ge=0, le=_MAX_BATCH_STEPS, strict=True)
    failed_step_index: int | None = Field(ge=0, le=_MAX_BATCH_STEPS - 1, strict=True)
    steps: list[UniFiBatchStepResult] = Field(min_length=1, max_length=_MAX_BATCH_STEPS)

    @model_validator(mode="after")
    def check_consistency(self) -> UniFiBatchResult:
        if len(self.steps) != self.steps_total:
            raise InputError("batch result steps length must equal steps_total")
        if [step.index for step in self.steps] != list(range(self.steps_total)):
            raise InputError("batch result step indices must be sequential starting at zero")
        if not 0 <= self.steps_verified <= self.steps_attempted <= self.steps_total:
            raise InputError("batch result step counts are inconsistent")
        if self.failed_step_index is not None:
            if not 0 <= self.failed_step_index < self.steps_total:
                raise InputError("failed_step_index is out of range")
            if self.steps[self.failed_step_index].status == "verified":
                raise InputError("failed_step_index cannot refer to a verified step")

        verified = [step for step in self.steps if step.status == "verified"]
        uncertain = [step for step in self.steps if step.status == "uncertain"]
        if len(verified) != self.steps_verified:
            raise InputError("steps_verified must match verified step entries")
        if len(verified) + len(uncertain) != self.steps_attempted:
            raise InputError("steps_attempted must match verified and uncertain step entries")

        expected_created = [(s.index, s.client_ref, s.policy_id) for s in verified if s.op == "create"]
        actual_created = [(c.step_index, c.client_ref, c.policy_id) for c in self.created_policy_ids]
        if actual_created != expected_created:
            raise InputError("created_policy_ids must match verified create steps exactly")
        if self.updated_policy_ids != [s.policy_id for s in verified if s.op == "update"]:
            raise InputError("updated_policy_ids must match verified update steps exactly")
        if self.deleted_policy_ids != [s.policy_id for s in verified if s.op == "delete"]:
            raise InputError("deleted_policy_ids must match verified delete steps exactly")
        return self

    def encoded_dict(self) -> dict[str, Any]:
        return {
            "created_policy_ids": [item.encoded_dict() for item in self.created_policy_ids],
            "updated_policy_ids": [str(pid) for pid in self.updated_policy_ids],
            "deleted_policy_ids": [str(pid) for pid in self.deleted_policy_ids],
            "reorder_status": self.reorder_status,
            "steps_total": self.steps_total,
            "steps_attempted": self.steps_attempted,
            "steps_verified": self.steps_verified,
            "failed_step_index": self.failed_step_index,
            "steps": [step.encoded_dict() for step in self.steps],
        }


def _validate_batch_result_against_proposal(body: UniFiResult, proposal_dict: dict[str, Any]) -> None:
    batch = body.batch
    assert batch is not None
    prop_steps = proposal_dict.get("steps")
    if not isinstance(prop_steps, list) or batch.steps_total != len(prop_steps):
        raise Refusal(422, Code.INVALID_REQUEST, "batch result step count does not match proposal")
    for res_step, prop_step in zip(batch.steps, prop_steps):
        if not isinstance(prop_step, dict) or res_step.op != prop_step.get("op"):
            raise Refusal(422, Code.INVALID_REQUEST, "batch result step operation does not match proposal")
        if res_step.op == "create":
            if res_step.client_ref != prop_step.get("client_ref"):
                raise Refusal(422, Code.INVALID_REQUEST, "batch result step client_ref does not match proposal")
        elif str(res_step.policy_id) != prop_step.get("policy_id"):
            raise Refusal(422, Code.INVALID_REQUEST, "batch result step policy_id does not match proposal")
    has_after_order = proposal_dict.get("after_order") is not None
    if has_after_order and batch.reorder_status == "none":
        raise Refusal(422, Code.INVALID_REQUEST, "batch result reorder_status must reflect requested after_order")
    if not has_after_order and batch.reorder_status != "none":
        raise Refusal(422, Code.INVALID_REQUEST, "batch result reorder_status must be none when after_order is null")
    if body.state == "succeeded" and (
        batch.steps_verified != batch.steps_total
        or batch.failed_step_index is not None
        or batch.reorder_status not in ("none", "verified", "skipped_already_matched")
    ):
        raise Refusal(422, Code.INVALID_REQUEST, "succeeded batch result requires all steps and ordering verified")


class UniFiResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: Literal["succeeded", "refused", "failed", "uncertain"]
    code: Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]
    observed_policy_id: UUID | None = None
    observed_list_id: UUID | None = None
    batch: UniFiBatchResult | None = None

    @model_validator(mode="after")
    def check_observed_ids(self) -> UniFiResult:
        if self.observed_policy_id is not None and self.observed_list_id is not None:
            raise InputError("result cannot report both observed_policy_id and observed_list_id")
        if self.batch is not None and (self.observed_policy_id is not None or self.observed_list_id is not None):
            raise InputError("result cannot report batch alongside observed_policy_id or observed_list_id")
        return self

    def encoded_dict(self, *, is_batch: bool = False) -> dict[str, Any]:
        if self.batch is not None:
            return {
                "state": self.state,
                "code": self.code,
                "batch": self.batch.encoded_dict(),
            }
        if is_batch:
            return {
                "state": self.state,
                "code": self.code,
            }
        data: dict[str, Any] = {
            "state": self.state,
            "code": self.code,
            "observed_policy_id": str(self.observed_policy_id) if self.observed_policy_id else None,
        }
        if self.observed_list_id is not None:
            data["observed_list_id"] = str(self.observed_list_id)
        return data


_SCOPE_KEY_VERSION = "2"


def _live_approved_scope_sql(*, after_cursor: bool) -> str:
    if after_cursor:
        return """
            SELECT request_id, proposal, digest, expires_at FROM unifi_broker_requests
            WHERE status = 'approved'
              AND claimed_at IS NULL
              AND scope_key IS NOT NULL
              AND scope_key = ?
              AND expires_at > ?
              AND (expires_at > ? OR (expires_at = ? AND request_id > ?))
            ORDER BY expires_at, request_id LIMIT ?
        """
    return """
        SELECT request_id, proposal, digest, expires_at FROM unifi_broker_requests
        WHERE status = 'approved'
          AND claimed_at IS NULL
          AND scope_key IS NOT NULL
          AND scope_key = ?
          AND expires_at > ?
        ORDER BY expires_at, request_id LIMIT ?
    """


def _all_rows_scope_sql(*, after_cursor: bool) -> str:
    if after_cursor:
        return """
            SELECT request_id, proposal, digest, claimed_at, scope_key FROM unifi_broker_requests
            WHERE request_id > ?
            ORDER BY request_id LIMIT ?
        """
    return """
        SELECT request_id, proposal, digest, claimed_at, scope_key FROM unifi_broker_requests
        ORDER BY request_id LIMIT ?
    """


def _prune_terminal_requests(
    store: BrokerStore,
    now: int,
    retention_seconds: int,
    *,
    batch_size: int = _RETENTION_BATCH_SIZE,
) -> int:
    """Delete bounded batches of expired, denied, withdrawn, or completed requests.

    A claim without a result, a case that no operator checked and a row with an
    unknown status are never deleted. Matching ``broker_audit_events`` records
    are preserved.
    """
    cutoff = now - retention_seconds
    table = store.connection
    unclaimed = table.execute(_PRUNE_UNCLAIMED_SQL, (cutoff, batch_size)).fetchall()
    unclaimed += table.execute(_PRUNE_WITHDRAWN_SQL, (cutoff, cutoff, batch_size - len(unclaimed))).fetchall()
    remaining = batch_size - len(unclaimed)
    terminal = (
        table.execute(_PRUNE_TERMINAL_SQL, (cutoff - GRANT_TTL, cutoff, remaining)).fetchall()
        if remaining > 0
        else []
    )
    ids = [(row["request_id"],) for row in unclaimed] + [(row["request_id"],) for row in terminal]
    if not ids:
        return 0
    table.executemany("DELETE FROM unifi_broker_requests WHERE request_id = ?", ids)
    deleted = len(ids)
    append_event(
        store,
        "unifi-retention",
        "unifi_requests_pruned",
        f"pruned {deleted} terminal/expired request(s) older than {cutoff}",
        now,
    )
    return deleted


def retention_job(store: BrokerStore, policy: UniFiPolicy) -> Job:
    """Delete one batch of old requests in each step."""

    def prune(now: int) -> bool:
        with store.transaction():
            deleted = _prune_terminal_requests(store, now, policy.request_retention_seconds)
        return deleted == _RETENTION_BATCH_SIZE

    return prune


def request_expiry_job(store: BrokerStore) -> Job:
    """Store the expiry of one batch of requests in each step.

    A read calculates the expiry, but does not store it. The select and the
    updates are in one write transaction, so only one process writes each event.
    """

    def expire(now: int) -> bool:
        with store.transaction():
            rows = store.connection.execute(_EXPIRED_SQL, {"now": now, "batch": _EXPIRY_BATCH_SIZE}).fetchall()
            for row in rows:
                request_id = row["request_id"]
                store.connection.execute(
                    "UPDATE unifi_broker_requests SET status = 'expired' WHERE request_id = ?", (request_id,)
                )
                summary = f"{row['status']} request expired at {row['expires_at']}"
                if row["status"] == "approved":
                    append_event(store, request_id, "unifi_approval_not_picked_up", summary, now)
                else:
                    append_event(store, request_id, "unifi_request_expired", summary, now)
        return len(rows) == _EXPIRY_BATCH_SIZE

    return expire


def unknown_outcome_job(store: BrokerStore) -> Job:
    """Open the case of one batch of claims without a result in each step."""
    return open_cases_job(store, "unifi", _UNKNOWN_OUTCOME_SQL, grant=GRANT_TTL)


OPERATOR_TOKEN_MIN_LENGTH = 32


def install_unifi_routes(
    app: FastAPI,
    store: BrokerStore,
    signer: SigningKey,
    verifier: AssertionVerifier,
    limiter: Limiter,
    refuse: Callable[[Request, str], NoReturn],
    policy: UniFiPolicy,
    operator_token: str,
    rp_id: str,
    origin: str,
    template: str,
    notify: Callable[[str, str], None] | None,
    plain_notices: bool = False,
    component_versions: ComponentVersions | None = None,
    hold_seconds: int = 0,
) -> tuple[TrustedProxyMtlsExtractor, ...]:
    """Bind the provider to the shared passkey and audit database.

    Return the extractors that know the agents of this provider.
    """
    if len(operator_token) < OPERATOR_TOKEN_MIN_LENGTH:
        raise ValueError("the UniFi operator proxy token must be configured")
    requesters = TrustedProxyMtlsExtractor(policy.requesters)
    executor = TrustedProxyMtlsExtractor({policy.executor: policy.executor_sources})
    table = store.connection
    with store.lock:
        version_row = table.execute("SELECT value FROM unifi_broker_meta WHERE key = 'scope_key_version'").fetchone()
        needs_full_revalidation = version_row is None or version_row["value"] != _SCOPE_KEY_VERSION

        last_id: str | None = None
        if needs_full_revalidation:
            while True:
                if last_id is None:
                    batch = table.execute(
                        _all_rows_scope_sql(after_cursor=False), (_BACKFILL_BATCH_SIZE,)
                    ).fetchall()
                else:
                    batch = table.execute(
                        _all_rows_scope_sql(after_cursor=True), (last_id, _BACKFILL_BATCH_SIZE)
                    ).fetchall()
                if not batch:
                    break
                updates: list[tuple[str | None, str]] = []
                for row in batch:
                    expected_key = _scope_key_from_row(
                        row["proposal"], row["digest"], claimed=row["claimed_at"] is not None
                    )
                    if row["scope_key"] != expected_key:
                        updates.append((expected_key, row["request_id"]))
                if updates:
                    with store.transaction():
                        table.executemany(
                            "UPDATE unifi_broker_requests SET scope_key = ? WHERE request_id = ?",
                            updates,
                        )
                last_id = batch[-1]["request_id"]
            with store.transaction():
                table.execute(
                    "INSERT OR REPLACE INTO unifi_broker_meta (key, value) VALUES ('scope_key_version', ?)",
                    (_SCOPE_KEY_VERSION,),
                )
        else:
            while True:
                if last_id is None:
                    batch = table.execute(
                        _missing_scope_sql(after_cursor=False), (_BACKFILL_BATCH_SIZE,)
                    ).fetchall()
                else:
                    batch = table.execute(
                        _missing_scope_sql(after_cursor=True), (last_id, _BACKFILL_BATCH_SIZE)
                    ).fetchall()
                if not batch:
                    break
                updates = []
                for row in batch:
                    key = _scope_key_from_row(
                        row["proposal"], row["digest"], claimed=row["claimed_at"] is not None
                    )
                    if key is not None:
                        updates.append((key, row["request_id"]))
                if updates:
                    with store.transaction():
                        table.executemany(
                            "UPDATE unifi_broker_requests SET scope_key = ? WHERE request_id = ?",
                            updates,
                        )
                last_id = batch[-1]["request_id"]
            startup_now = int(time.time())
            for zone_scope in dict.fromkeys(_scope_key("policy", target) for target in policy.targets):
                cursor: tuple[int, str] | None = None
                while True:
                    if cursor is None:
                        live_batch = table.execute(
                            _live_approved_scope_sql(after_cursor=False),
                            (zone_scope, startup_now, _BACKFILL_BATCH_SIZE),
                        ).fetchall()
                    else:
                        live_batch = table.execute(
                            _live_approved_scope_sql(after_cursor=True),
                            (zone_scope, startup_now, cursor[0], cursor[0], cursor[1], _BACKFILL_BATCH_SIZE),
                        ).fetchall()
                    if not live_batch:
                        break
                    live_updates: list[tuple[str | None, str]] = []
                    for row in live_batch:
                        expected_key = _scope_key_from_row(row["proposal"], row["digest"], claimed=False)
                        if expected_key != zone_scope:
                            live_updates.append((expected_key, row["request_id"]))
                    if live_updates:
                        with store.transaction():
                            table.executemany(
                                "UPDATE unifi_broker_requests SET scope_key = ? WHERE request_id = ?",
                                live_updates,
                            )
                    cursor = (live_batch[-1]["expires_at"], live_batch[-1]["request_id"])

    def _client(request: Request, extractor: TrustedProxyMtlsExtractor) -> VerifiedClient:
        """Check the role before the route limit counts the call for its identity."""
        try:
            client = extractor.extract(request)
        except PermissionError:
            refuse(request, "UniFi broker client is not authorized")
        bind_identity(request, client)
        return client

    async def requester_client(request: Request) -> VerifiedClient:
        return _client(request, requesters)

    async def executor_client(request: Request) -> VerifiedClient:
        return _client(request, executor)

    requester = Depends(requester_client)
    worker_client = Depends(executor_client)

    def note_requester_version(client: VerifiedClient, request: Request) -> None:
        if component_versions is not None:
            component_versions.note(
                client.identity, request.headers, allowed_components=UNIFI_REQUESTER_COMPONENTS
            )

    def note_executor_version(client: VerifiedClient, request: Request) -> None:
        if component_versions is not None:
            component_versions.note(
                client.identity, request.headers, allowed_components=UNIFI_EXECUTOR_COMPONENTS
            )

    def _operator(request: Request, *, changing: bool = False) -> None:
        tokens = request.headers.getlist("x-unifi-broker-operator")
        if (
            request.client is None
            or request.client.host not in {"127.0.0.1", "::1"}
            or (changing and request.headers.getlist("origin") != [origin])
            or len(tokens) != 1
            or not hmac.compare_digest(tokens[0].encode(), operator_token.encode())
        ):
            refuse(request, "operator proxy authorization is required")

    async def operator_page(request: Request) -> None:
        """Refuse other callers before the route limit counts the call."""
        _operator(request)

    async def operator_decision(request: Request) -> None:
        _operator(request, changing=True)

    operator_only = [Depends(operator_page)]
    decision_only = [Depends(operator_decision)]

    def _row(request_id: UUID) -> dict[str, Any]:
        row = table.execute("SELECT * FROM unifi_broker_requests WHERE request_id = ?", (str(request_id),)).fetchone()
        if row is None:
            raise Refusal(404, Code.REQUEST_NOT_FOUND, "request not found")
        return dict(row)

    def _state(row: dict[str, Any], now: int) -> str:
        if unifi_expired(row["status"], row["expires_at"], now, claimed=row["claimed_at"] is not None):
            return "expired"
        return row["status"]

    def _pickup(row: dict[str, Any], now: int) -> dict[str, Any]:
        status, picked_up = _state(row, now), row["claimed_at"] is not None
        held = approval_held(status, row["hold_until"], now, picked_up=picked_up)
        return pickup_view(status, row["pickup_deadline"], picked_up=picked_up, held=held)

    def _view(row: dict[str, Any], now: int) -> dict[str, Any]:
        """Return what the requester and the executor read. The status stays ``pending`` during a hold."""
        result = json.loads(row["result"]) if row["result"] else None
        execution = "not_executed"
        if row["claimed_at"] is not None:
            deadline = unifi_grant_deadline(row["expires_at"], row["claimed_at"])
            execution = "executing" if now < deadline else "uncertain"
        if result is not None:
            execution = result["state"]
        return {
            "request_id": row["request_id"],
            "execution_state": execution,
            "result": result,
            **agent_pickup_view(_state(row, now), _pickup(row, now), row["hold_until"]),
        }

    _BATCH_SUMMARY_KEYS = ("reorder_status", "steps_total", "steps_attempted", "steps_verified", "failed_step_index")

    def _summary(row: dict[str, Any], now: int) -> dict[str, Any]:
        view = _view(row, now)
        result = view["result"]
        if isinstance(result, dict) and isinstance(result.get("batch"), dict):
            batch = result["batch"]
            result = {**result, "batch": {k: batch[k] for k in _BATCH_SUMMARY_KEYS if k in batch}}
        created_at = row["created_at"] if row["created_at"] is not None else max(0, row["expires_at"] - REQUEST_TTL)
        return {
            "request_id": view["request_id"],
            "operation": _proposal_operation(row["proposal"]),
            "status": view["status"],
            "execution_state": view["execution_state"],
            "created_at": created_at,
            "expires_at": row["expires_at"],
            "pickup_deadline": view["pickup_deadline"],
            "result": result,
        }

    def _status_reply(row: dict[str, Any], now: int) -> dict[str, Any]:
        view = _view(row, now)
        return view | {
            "expires_at": row["expires_at"],
            "poll_after_seconds": poll_after_seconds(
                view["status"], view["execution_state"], picked_up=row["claimed_at"] is not None
            ),
        }

    def _create_reply(row: dict[str, Any], now: int) -> dict[str, Any]:
        reply = _status_reply(row, now)
        return {
            "request_id": reply["request_id"],
            "status": reply["status"],
            "approval_url": f"{origin}{API_PREFIX}/{reply['request_id']}/approval",
            "expires_at": reply["expires_at"],
            "poll_after_seconds": reply["poll_after_seconds"],
        }

    def _pending_proposal_error(row: dict[str, Any]) -> RefusedError | None:
        if hashlib.sha256(row["proposal"].encode()).hexdigest() != row["digest"]:
            return RefusedError(
                "stored proposal digest is invalid; request a fresh proposal", Code.DIGEST_MISMATCH
            )
        try:
            proposal = _PROPOSAL_ADAPTER.validate_json(row["proposal"])
        except ValueError:
            return RefusedError(
                "stored proposal is no longer eligible for approval; request a fresh proposal",
                Code.REQUEST_STATE_CONFLICT,
            )
        if not _scope_in_policy(
            _proposal_capability(proposal),
            _scope_ref(proposal),
            policy,
            requires_reorder=_proposal_requires_reorder(proposal),
        ):
            return RefusedError(
                "stored proposal is outside the current broker policy; request a fresh proposal", Code.POLICY_REFUSED
            )
        return None

    @app.post(API_PREFIX, status_code=201)
    @agent_limit(limiter, "60/minute")
    def create(
        body: UniFiProposal,
        request: Request,
        response: Response,
        background_tasks: BackgroundTasks,
        client: VerifiedClient = requester,
    ) -> dict[str, Any]:
        key = idempotency_key(request)
        if key is None:
            _authorize_proposal(body, policy)
        proposal = _canonical(body.model_dump(mode="json"))
        if len(proposal.encode()) > MAX_PROPOSAL_BYTES:
            raise Refusal(413, Code.BODY_TOO_LARGE, "firewall proposal exceeds the broker limit")
        digest = hashlib.sha256(proposal.encode()).hexdigest()
        request_id = str(uuid4())
        now = int(time.time())
        scope_key = _scope_key(
            _proposal_capability(body),
            _scope_ref(body),
            requires_reorder=_proposal_requires_reorder(body),
        )
        replay_reply: dict[str, Any] | None = None
        with store.lock:
            with store.transaction():
                if key is not None:
                    first = table.execute(
                        "SELECT * FROM unifi_broker_requests WHERE requester = ? AND idempotency_key = ?",
                        (client.identity, key),
                    ).fetchone()
                    if first is not None:
                        if (first["digest"], first["source"]) != (digest, client.source_ip):
                            raise Refusal(409, Code.IDEMPOTENCY_CONFLICT, IDEMPOTENCY_CONFLICT)
                        response.status_code = 200
                        replay_reply = _create_reply(dict(first), now)
                if replay_reply is None:
                    if key is not None:
                        _authorize_proposal(body, policy)
                    pending = table.execute(
                        """
                        SELECT COUNT(*) FROM unifi_broker_requests
                        WHERE status = 'pending' AND expires_at > ? AND requester = ?
                        """,
                        (now, client.identity),
                    ).fetchone()[0]
                    if pending >= MAX_PENDING_REQUESTS_PER_IDENTITY:
                        raise Refusal(429, Code.PENDING_LIMIT_REACHED, str(PendingLimitError()))
                    table.execute(
                        """
                        INSERT INTO unifi_broker_requests
                            (request_id, proposal, digest, requester, source, status, expires_at, scope_key,
                             created_at, idempotency_key)
                        VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)
                        """,
                        (
                            request_id,
                            proposal,
                            digest,
                            client.identity,
                            client.source_ip,
                            now + REQUEST_TTL,
                            scope_key,
                            now,
                            key,
                        ),
                    )
                    append_event(
                        store,
                        request_id,
                        "unifi_request_created",
                        f"{body.operation} by {client.identity}, digest {digest}",
                        now,
                    )
            if replay_reply is None:
                reply = _create_reply(_row(UUID(request_id)), now)
        if replay_reply is not None:
            note_requester_version(client, request)
            return replay_reply
        if notify is not None:
            target_summary, change_summary = summarize_unifi_notification(
                body.model_dump(mode="json"), policy.labels, form=inert if plain_notices else str
            )
            content = unifi_approval_message(
                operation=body.operation,
                target_summary=target_summary,
                change_summary=change_summary,
                reason=body.reason,
                expires_at=reply["expires_at"],
                approval_url=reply["approval_url"],
                plain=plain_notices,
            )
            background_tasks.add_task(notify, request_id, content)
        note_requester_version(client, request)
        return reply

    @app.get(API_PREFIX)
    @agent_limit(limiter, "60/minute")
    def list_requests(
        request: Request,
        response: Response,
        status: ListStatus | None = None,
        limit: Annotated[int, Query(ge=1, le=_MAX_LIST_LIMIT)] = _DEFAULT_LIST_LIMIT,
        client: VerifiedClient = requester,
    ) -> dict[str, list[dict[str, Any]]]:
        with store.lock:
            now = int(time.time())
            if status is None:
                rows = table.execute(
                    _LIST_REQUESTS_SQL, (client.identity, client.source_ip, limit)
                ).fetchall()
            else:
                rows = table.execute(
                    _LIST_REQUESTS_BY_STATUS_SQL,
                    (client.identity, client.source_ip, now, status, limit),
                ).fetchall()
            payload = {"requests": [_summary(dict(row), now) for row in rows]}
        note_requester_version(client, request)
        return payload

    @app.get(API_PREFIX + "/{request_id}")
    @agent_limit(limiter, "300/minute")
    def status(
        request_id: UUID,
        request: Request,
        response: Response,
        client: VerifiedClient = requester,
    ) -> dict[str, Any]:
        with store.lock:
            row = _row(request_id)
            if (row["requester"], row["source"]) != (client.identity, client.source_ip):
                raise Refusal(404, Code.REQUEST_NOT_FOUND, "request not found")
            reply = _status_reply(row, int(time.time()))
        note_requester_version(client, request)
        return reply

    @app.get(API_PREFIX + "/{request_id}/approval", response_class=HTMLResponse, dependencies=operator_only)
    @limiter.limit("30/minute", key_func=identity_key)
    def approval_page(request_id: UUID, request: Request, response: Response) -> HTMLResponse:
        with store.lock:
            row = _row(request_id)
        now = int(time.time())
        proposal = json.loads(row["proposal"])
        status_value = _state(row, now)
        view_data = _view(row, now)
        ineligible = _pending_proposal_error(row) if status_value == "pending" else None
        view_model, details, page_title, page_heading = build_unifi_approval_view(
            request_id=str(request_id),
            proposal=proposal,
            row=row | _pickup(row, now),
            status=status_value,
            execution_state=view_data["execution_state"],
            result=view_data["result"],
            ineligible_reason=None if ineligible is None else str(ineligible),
            labels=policy.labels,
            now=now,
            request_ttl_seconds=REQUEST_TTL,
            hold_seconds=hold_seconds,
        )
        return html_page(
            template,
            {
                "__REQUEST_ID__": html_json_attribute(str(request_id)),
                "__DETAILS__": html_json_attribute(details),
                "__VIEW__": html_json_attribute(view_model),
                "__EXPIRES_AT__": html_json_attribute(row["expires_at"]),
                "__TITLE__": page_title,
                "__HEADING__": page_heading,
                "__REQUEST_API_PREFIX__": API_PREFIX,
            },
        )

    @app.get(API_PREFIX + "/{request_id}/status", dependencies=operator_only)
    @limiter.limit("30/minute", key_func=identity_key)
    def browser_status(request_id: UUID, request: Request, response: Response) -> dict[str, Any]:
        with store.lock:
            row = _row(request_id)
            now = int(time.time())
            return {"status": _state(row, now), **_pickup(row, now)}

    @app.get(API_PREFIX + "/{request_id}/approval/options", dependencies=operator_only)
    @limiter.limit("30/minute", key_func=identity_key)
    def approval_options(request_id: UUID, request: Request, response: Response) -> dict[str, Any]:
        with store.transaction():
            row = _row(request_id)
            now = int(time.time())
            if _state(row, now) != "pending":
                raise Refusal(409, Code.REQUEST_STATE_CONFLICT, "request is not awaiting approval")
            ineligible = _pending_proposal_error(row)
            if ineligible is not None:
                raise Refusal(409, ineligible.code, str(ineligible))
            passkeys = store.list_passkeys()
            if not passkeys:
                raise Refusal(409, Code.NO_PASSKEY, "no registered passkeys")
            _, challenge = begin(
                store,
                Purpose.UNIFI_APPROVAL,
                str(request_id),
                row["digest"],
                now=now,
                expires_at=row["expires_at"],
            )
        options = generate_authentication_options(
            rp_id=rp_id,
            challenge=challenge,
            allow_credentials=[PublicKeyCredentialDescriptor(id=b64decode(key.credential_id)) for key in passkeys],
            user_verification=UserVerificationRequirement.REQUIRED,
            # Milliseconds: the longest lifetime of a request. Less time can be left, and then the service
            # refuses the late answer.
            timeout=REQUEST_TTL * 1000,
        )
        return json.loads(options_to_json(options))

    @app.post(API_PREFIX + "/{request_id}/approval", dependencies=decision_only)
    @limiter.limit("5/minute", key_func=identity_key)
    def approve(request_id: UUID, body: Assertion, request: Request, response: Response) -> dict[str, str]:
        with store.lock:
            _row(request_id)
        try:
            with decision(store, Purpose.UNIFI_APPROVAL, str(request_id), body.credential) as ceremony:
                row = _row(request_id)
                ineligible = _pending_proposal_error(row)
                if ineligible is not None:
                    raise CeremonyError(str(ineligible), ineligible.code)
                passkey = ceremony.verify(store, body.credential, row["digest"], verifier)
                # The request can expire during the verification.
                now = int(time.time())
                if _state(row, now) != "pending":
                    raise CeremonyError("request is not awaiting approval", Code.REQUEST_STATE_CONFLICT)
                hold_until = hold_end(unifi_severity(json.loads(row["proposal"]), policy.labels), hold_seconds, now)
                pickup_deadline = (hold_until or now) + UNIFI_PICKUP_WINDOW_SECONDS
                table.execute(
                    """
                    UPDATE unifi_broker_requests
                    SET status = 'approved', approved_by = ?, approved_admin_id = ?, approved_passkey = ?,
                        expires_at = ?, pickup_deadline = ?, hold_until = ?
                    WHERE request_id = ?
                    """,
                    (
                        passkey.operator,
                        passkey.admin_id,
                        passkey.reference,
                        pickup_deadline,
                        pickup_deadline,
                        hold_until,
                        str(request_id),
                    ),
                )
                append_event(
                    store,
                    str(request_id),
                    "unifi_request_approved",
                    f"operator {passkey.operator}, digest {row['digest']}{hold_summary(hold_until)}",
                    now,
                )
        except CeremonyError as exc:
            raise Refusal(409, exc.code, str(exc)) from None
        return {"status": "approved"}

    @app.post(API_PREFIX + "/{request_id}/denial", dependencies=decision_only)
    @limiter.limit("3/minute", key_func=identity_key)
    def deny(request_id: UUID, request: Request, response: Response) -> dict[str, str]:
        with store.transaction():
            now = int(time.time())
            if _state(_row(request_id), now) != "pending":
                raise Refusal(409, Code.REQUEST_STATE_CONFLICT, "request is not awaiting a decision")
            table.execute(
                "UPDATE unifi_broker_requests SET status = 'denied' WHERE request_id = ?",
                (str(request_id),),
            )
            append_event(store, str(request_id), "unifi_request_denied", "denied on operator route", now)
        return {"status": "denied"}

    @app.get("/v1/unifi/work")
    @agent_limit(limiter, "120/minute")
    def work(
        request: Request, response: Response, worker: VerifiedClient = worker_client
    ) -> dict[str, list[str]]:
        scopes = _scopes_for_capabilities(policy, _executor_capabilities(request))
        if not scopes:
            payload: dict[str, list[str]] = {"request_ids": [], "recover_ids": []}
        else:
            scope_count = len(scopes)
            with store.lock:
                now = int(time.time())
                rows = table.execute(
                    _work_approved_sql(scope_count),
                    (*scopes, now),
                ).fetchall()
                recover = table.execute(
                    _work_recover_sql(scope_count),
                    (worker.identity, *scopes, GRANT_TTL, now),
                ).fetchall()
            payload = {
                "request_ids": [row["request_id"] for row in rows],
                "recover_ids": [row["request_id"] for row in recover],
            }
        note_executor_version(worker, request)
        return payload

    @app.get(API_PREFIX + "/{request_id}/recovery")
    @agent_limit(limiter, "120/minute")
    def recovery(
        request_id: UUID,
        request: Request,
        response: Response,
        worker: VerifiedClient = worker_client,
    ) -> dict[str, Any]:
        caps = _executor_capabilities(request)
        with store.lock:
            row = _row(request_id)
            if row["claimed_by"] != worker.identity or row["result"] is not None:
                raise Refusal(409, Code.REQUEST_STATE_CONFLICT, "reconciliation is unavailable")
            if int(time.time()) < unifi_grant_deadline(row["expires_at"], row["claimed_at"]):
                raise Refusal(409, Code.REQUEST_STATE_CONFLICT, "claim is still within its execution window")
            if hashlib.sha256(row["proposal"].encode()).hexdigest() != row["digest"]:
                raise Refusal(409, Code.DIGEST_MISMATCH, "approval digest does not match")
            try:
                proposal_dict, capability, scope, requires_reorder = _parse_recovery_proposal(row["proposal"])
            except ValueError:
                raise Refusal(409, Code.REQUEST_STATE_CONFLICT, "stored proposal cannot be reconciled") from None
            _authorize_scope(capability, scope, policy, requires_reorder=requires_reorder)
            if capability not in caps:
                raise Refusal(409, Code.CAPABILITY_MISSING, "executor does not advertise required capability")
            reply = {"proposal": proposal_dict}
        note_executor_version(worker, request)
        return reply

    @app.post(API_PREFIX + "/{request_id}/claim")
    @agent_limit(limiter, "120/minute")
    def claim(
        request_id: UUID,
        request: Request,
        response: Response,
        client: VerifiedClient = worker_client,
    ) -> dict[str, Any]:
        caps = _executor_capabilities(request)
        with store.transaction():
            row = _row(request_id)
            now = int(time.time())
            if _pickup(row, now)["pickup_state"] == "held":
                raise Refusal(409, Code.REQUEST_STATE_CONFLICT, HELD_TEXT)
            if _state(row, now) != "approved" or row["claimed_at"] is not None:
                raise Refusal(409, Code.REQUEST_STATE_CONFLICT, "execution authorization is unavailable")
            try:
                proposal = _PROPOSAL_ADAPTER.validate_json(row["proposal"])
            except ValueError:
                raise Refusal(
                    409, Code.REQUEST_STATE_CONFLICT, "stored proposal is no longer eligible for execution"
                ) from None
            _authorize_proposal(proposal, policy)
            if hashlib.sha256(row["proposal"].encode()).hexdigest() != row["digest"]:
                raise Refusal(409, Code.DIGEST_MISMATCH, "approval digest does not match")
            if _proposal_capability(proposal) not in caps:
                raise Refusal(409, Code.CAPABILITY_MISSING, "executor does not advertise required capability")
            grant_expires_at = now + GRANT_TTL
            if row["pickup_deadline"] is None:
                # Approved by an earlier version: its deadline also ends the grant.
                grant_expires_at = min(row["expires_at"], grant_expires_at)
            grant = {
                "schema": GRANT_SCHEMA,
                "request_id": str(request_id),
                "proposal_digest": row["digest"],
                "executor": client.identity,
                "issued_at": now,
                "expires_at": grant_expires_at,
            }
            signature = signer.sign(_canonical(grant).encode())
            table.execute(
                "UPDATE unifi_broker_requests SET claimed_at = ?, claimed_by = ?, expires_at = ? WHERE request_id = ?",
                (now, client.identity, grant_expires_at, str(request_id)),
            )
            append_event(
                store,
                str(request_id),
                "unifi_execution_claimed",
                f"executor {client.identity}, digest {row['digest']}",
                now,
            )
        note_executor_version(client, request)
        return {"grant": grant, "signature": b64encode(signature), "proposal": proposal.model_dump(mode="json")}

    @app.post(API_PREFIX + "/{request_id}/result")
    @agent_limit(limiter, "120/minute")
    def result(
        request_id: UUID,
        body: UniFiResult,
        request: Request,
        response: Response,
        client: VerifiedClient = worker_client,
    ) -> dict[str, Any]:
        with store.transaction():
            row = _row(request_id)
            if row["claimed_by"] != client.identity:
                raise Refusal(409, Code.RESULT_CONFLICT, "result has no claim or conflicts with a stored result")
            proposal_dict = json.loads(row["proposal"])
            operation = proposal_dict.get("operation")
            encoded = _canonical(body.encoded_dict(is_batch=(operation == "policy_batch")))
            if operation == "policy_batch":
                if body.observed_policy_id is not None or body.observed_list_id is not None:
                    raise Refusal(
                        422,
                        Code.INVALID_REQUEST,
                        "policy_batch operation cannot report observed_policy_id or observed_list_id",
                    )
                if body.state in ("succeeded", "uncertain") and body.batch is None:
                    raise Refusal(422, Code.INVALID_REQUEST, "policy_batch result requires batch details")
                if body.batch is not None:
                    _validate_batch_result_against_proposal(body, proposal_dict)
            elif body.batch is not None:
                raise Refusal(422, Code.INVALID_REQUEST, "non-batch operation cannot report batch details")
            if operation in ("create", "update", "delete") and body.observed_list_id is not None:
                raise Refusal(422, Code.INVALID_REQUEST, "policy operation cannot report observed_list_id")
            if operation == "reorder" and (body.observed_policy_id is not None or body.observed_list_id is not None):
                raise Refusal(
                    422,
                    Code.INVALID_REQUEST,
                    "reorder operation cannot report observed_policy_id or observed_list_id",
                )
            if (
                operation in ("traffic_list_create", "traffic_list_update", "traffic_list_delete")
                and body.observed_policy_id is not None
            ):
                raise Refusal(422, Code.INVALID_REQUEST, "traffic-list operation cannot report observed_policy_id")
            if row["result"] not in (None, encoded):
                raise Refusal(409, Code.RESULT_CONFLICT, "result has no claim or conflicts with a stored result")
            now = int(time.time())
            if row["result"] is None:
                table.execute(
                    "UPDATE unifi_broker_requests SET result = ? WHERE request_id = ?", (encoded, str(request_id))
                )
                append_event(store, str(request_id), "unifi_execution_result", f"{body.state}: {body.code}", now)
                if body.state == "uncertain":
                    open_case(store, "unifi", str(request_id), f"the executor reported {body.code}", now)
            reply = _view(_row(request_id), now)
        note_executor_version(client, request)
        return reply

    return requesters, executor


def load_unifi_policy(path: Path) -> UniFiPolicy:
    return UniFiPolicy.model_validate_json(path.read_bytes())

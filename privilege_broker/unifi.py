"""Optional broker provider for typed UniFi firewall policy approvals."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import time
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import BackgroundTasks, Depends, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field, JsonValue, StringConstraints, TypeAdapter, model_validator
from webauthn import generate_authentication_options
from webauthn.helpers import options_to_json
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from .core.audit import append_event
from .core.canonical import b64decode, b64encode
from .core.identity import TrustedProxyMtlsExtractor, VerifiedClient
from .core.limits import MAX_PENDING_REQUESTS_PER_IDENTITY, PendingLimitError, agent_limit, bind_identity
from .core.pickup import UNIFI_PICKUP_WINDOW_SECONDS, pickup_view
from .core.signing import SigningKey
from .notifications import unifi_approval_message
from .ui.labels import UniFiDisplayLabels
from .ui.view_models import (
    build_unifi_approval_view,
    html_json_attribute,
    render_template,
    summarize_unifi_notification,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from fastapi import FastAPI
    from slowapi import Limiter

    from .pve.service import AssertionVerifier, BrokerStore

API_PREFIX = "/v1/unifi/requests"
GRANT_SCHEMA = "unifi-firewall-approval.v1"
REQUEST_TTL = 300
GRANT_TTL = 90
MAX_PROPOSAL_BYTES = 32_768
_BACKFILL_BATCH_SIZE = 100
_DEFAULT_REQUEST_RETENTION_SECONDS = 30 * 86400
_MIN_REQUEST_RETENTION_SECONDS = 3600
_MAX_REQUEST_RETENTION_SECONDS = 3650 * 86400
_RETENTION_BATCH_SIZE = 100
_RETENTION_INTERVAL_SECONDS = 60
_PRUNE_UNCLAIMED_SQL = """
    SELECT request_id FROM unifi_broker_requests
    WHERE claimed_at IS NULL
      AND status IN ('pending', 'approved', 'denied', 'expired')
      AND expires_at <= ?
    ORDER BY expires_at, request_id LIMIT ?
"""
_PRUNE_TERMINAL_SQL = """
    SELECT request_id FROM unifi_broker_requests
    WHERE claimed_at IS NOT NULL
      AND result IS NOT NULL
      AND claimed_at <= ?
      AND expires_at <= ?
    ORDER BY claimed_at, expires_at, request_id LIMIT ?
"""
EXECUTOR_CAPABILITIES_HEADER = "x-unifi-executor-capabilities"
ExecutorCapability = Literal["policy", "reorder", "traffic_list"]
_ALL_CAPABILITIES = frozenset({"policy", "reorder", "traffic_list"})
_DEFAULT_EXECUTOR_CAPABILITIES = frozenset({"policy"})
Operation = Literal[
    "create",
    "update",
    "delete",
    "reorder",
    "traffic_list_create",
    "traffic_list_update",
    "traffic_list_delete",
]
Rule = dict[str, JsonValue]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
_TRAFFIC_LIST_TYPES = frozenset({"PORTS", "IPV4_ADDRESSES", "IPV6_ADDRESSES"})
_TRAFFIC_LIST_WRITE_KEYS = frozenset({"name", "type", "items"})
_TRAFFIC_LIST_READ_KEYS = frozenset({"id", "name", "type", "items"})
_MAX_TRAFFIC_LIST_ITEMS = 2000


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
            raise ValueError("firewall ordering contains duplicate policy IDs")
        return self


def _validate_port_item(item: dict[str, Any]) -> None:
    item_type = item.get("type")
    if item_type == "PORT_NUMBER":
        if set(item) != {"type", "value"}:
            raise ValueError("invalid PORT_NUMBER item keys")
        value = item["value"]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
            raise ValueError("invalid port number")
        return
    if item_type == "PORT_NUMBER_RANGE":
        if set(item) != {"type", "start", "stop"}:
            raise ValueError("invalid PORT_NUMBER_RANGE item keys")
        start, stop = item["start"], item["stop"]
        if (
            isinstance(start, bool)
            or isinstance(stop, bool)
            or not isinstance(start, int)
            or not isinstance(stop, int)
            or not 1 <= start <= stop <= 65535
        ):
            raise ValueError("invalid port range")
        return
    raise ValueError("unsupported port traffic-list item type")


def _validate_ip_item(item: dict[str, Any], *, ipv6: bool) -> None:
    addr_cls = ipaddress.IPv6Address if ipv6 else ipaddress.IPv4Address
    net_cls = ipaddress.IPv6Network if ipv6 else ipaddress.IPv4Network
    item_type = item.get("type")
    if item_type == "IP_ADDRESS":
        if set(item) != {"type", "value"} or not isinstance(item["value"], str):
            raise ValueError("invalid IP_ADDRESS item")
        if ipv6 and "%" in item["value"]:
            raise ValueError("scoped IPv6 address is not allowed")
        addr = addr_cls(item["value"])
        if ipv6 and getattr(addr, "scope_id", None) is not None:
            raise ValueError("scoped IPv6 address is not allowed")
        return
    if item_type == "SUBNET":
        if set(item) != {"type", "value"} or not isinstance(item["value"], str) or "/" not in item["value"]:
            raise ValueError("invalid SUBNET item")
        if ipv6 and "%" in item["value"]:
            raise ValueError("scoped IPv6 subnet is not allowed")
        prefix_addr = addr_cls(item["value"].split("/", 1)[0])
        if ipv6 and getattr(prefix_addr, "scope_id", None) is not None:
            raise ValueError("scoped IPv6 subnet is not allowed")
        net_cls(item["value"], strict=False)
        return
    if item_type == "IP_ADDRESS_RANGE":
        if (
            set(item) != {"type", "start", "stop"}
            or not isinstance(item["start"], str)
            or not isinstance(item["stop"], str)
        ):
            raise ValueError("invalid IP_ADDRESS_RANGE item")
        if ipv6 and ("%" in item["start"] or "%" in item["stop"]):
            raise ValueError("scoped IPv6 address is not allowed")
        start_addr = addr_cls(item["start"])
        stop_addr = addr_cls(item["stop"])
        if ipv6 and (
            getattr(start_addr, "scope_id", None) is not None or getattr(stop_addr, "scope_id", None) is not None
        ):
            raise ValueError("scoped IPv6 address is not allowed")
        if start_addr > stop_addr:
            raise ValueError("IP range start exceeds stop")
        return
    raise ValueError("unsupported IP traffic-list item type")


def _validate_traffic_list_body(body: Rule, *, expect_id: UUID | None) -> str:
    expected_keys = _TRAFFIC_LIST_READ_KEYS if expect_id is not None else _TRAFFIC_LIST_WRITE_KEYS
    if set(body) != expected_keys:
        raise ValueError("traffic-list body keys do not match the supported schema")
    if expect_id is not None and body.get("id") != str(expect_id):
        raise ValueError("traffic-list preview ID does not match list_id")
    name = body.get("name")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 128:
        raise ValueError("traffic-list name must be 1 to 128 characters")
    list_type = body.get("type")
    if not isinstance(list_type, str) or list_type not in _TRAFFIC_LIST_TYPES:
        raise ValueError("unsupported traffic-list type")
    items = body.get("items")
    if not isinstance(items, list) or not 1 <= len(items) <= _MAX_TRAFFIC_LIST_ITEMS:
        raise ValueError("traffic-list items must be a non-empty list within bounds")
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("traffic-list items must be objects")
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
            raise ValueError("create needs a new rule preview")
        if after.get("enabled") is not False:
            raise ValueError("create needs a disabled rule")
    else:
        if policy_id is None or before is None or before.get("id") != str(policy_id):
            raise ValueError("update and delete need the existing rule preview")
        metadata = before.get("metadata")
        if (
            not isinstance(metadata, dict)
            or metadata.get("origin") != "USER_DEFINED"
            or (reject_sentinel_index and before.get("index") == 2_147_483_647)
        ):
            raise ValueError("only user-defined policies may be changed")
        if (after is None) != (operation == "delete"):
            raise ValueError("the proposed after state does not match the operation")

    for rule in (before, after):
        if rule is None:
            continue
        for side, zone in (("source", target.source_zone), ("destination", target.destination_zone)):
            selector = rule.get(side)
            if not isinstance(selector, dict) or selector.get("zoneId") != str(zone):
                raise ValueError("the rule zone does not match its target")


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
            raise ValueError("reorder requires at least one user-defined policy")
        if len(after_ids) != len(before_ids) or set(after_ids) != set(before_ids):
            raise ValueError("after_order must be an exact permutation of order")
        if self.after_order == self.order:
            raise ValueError("reorder must change the current ordering")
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
                raise ValueError("traffic_list_create needs a new traffic-list body")
            _validate_traffic_list_body(self.after, expect_id=None)
            return self
        if self.list_id is None or self.before is None:
            raise ValueError("traffic-list update and delete need the existing list preview")
        before_type = _validate_traffic_list_body(self.before, expect_id=self.list_id)
        if self.operation == "traffic_list_delete":
            if self.after is not None:
                raise ValueError("traffic_list_delete must not include an after body")
            return self
        if self.after is None:
            raise ValueError("traffic_list_update needs an after body")
        after_type = _validate_traffic_list_body(self.after, expect_id=None)
        if before_type != after_type:
            raise ValueError("traffic-list type cannot change on update")
        before_write = {key: self.before[key] for key in _TRAFFIC_LIST_WRITE_KEYS}
        if _normalized_traffic_list_write(before_write, before_type) == _normalized_traffic_list_write(
            self.after, after_type
        ):
            raise ValueError("traffic_list_update must change at least one field")
        return self


UniFiProposal = Annotated[
    UniFiPolicyProposal | UniFiReorderProposal | UniFiTrafficListProposal,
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
    raise ValueError("unsupported UniFi operation")


def _proposal_capability(proposal: UniFiProposal) -> ExecutorCapability:
    return _operation_capability(proposal.operation)


def _scope_key(capability: ExecutorCapability, scope: UniFiTarget | UUID) -> str:
    if capability == "policy" and isinstance(scope, UniFiTarget):
        return f"zone:{scope.site_id}:{scope.source_zone}:{scope.destination_zone}"
    if capability == "reorder" and isinstance(scope, UniFiTarget):
        return f"reorder:{scope.site_id}:{scope.source_zone}:{scope.destination_zone}"
    return f"traffic_list:{scope}"


def _scope_ref(proposal: UniFiProposal) -> UniFiTarget | UUID:
    if isinstance(proposal, (UniFiPolicyProposal, UniFiReorderProposal)):
        return proposal.target
    return proposal.site_id


def _scope_in_policy(capability: ExecutorCapability, scope: UniFiTarget | UUID, policy: UniFiPolicy) -> bool:
    if capability == "policy":
        return isinstance(scope, UniFiTarget) and scope in policy.targets
    if capability == "reorder":
        return policy.allow_reorder and isinstance(scope, UniFiTarget) and scope in policy.targets
    return isinstance(scope, UUID) and scope in policy.traffic_list_sites


def _authorize_scope(capability: ExecutorCapability, scope: UniFiTarget | UUID, policy: UniFiPolicy) -> None:
    if not _scope_in_policy(capability, scope, policy):
        if capability == "reorder" and not policy.allow_reorder:
            raise HTTPException(403, "firewall policy reordering is not enabled in the broker policy")
        if isinstance(scope, UniFiTarget):
            raise HTTPException(403, "firewall zone pair is outside the broker policy")
        raise HTTPException(403, "traffic matching list site is outside the broker policy")


def _authorize_proposal(proposal: UniFiProposal, policy: UniFiPolicy) -> None:
    _authorize_scope(_proposal_capability(proposal), _scope_ref(proposal), policy)


def _parse_recovery_proposal(raw_proposal: str) -> tuple[dict[str, Any], ExecutorCapability, UniFiTarget | UUID]:
    try:
        proposal = _PROPOSAL_ADAPTER.validate_json(raw_proposal)
        return proposal.model_dump(mode="json"), _proposal_capability(proposal), _scope_ref(proposal)
    except ValueError:
        legacy = _LegacyPolicyRecovery.model_validate_json(raw_proposal)
        return legacy.model_dump(mode="json"), "policy", legacy.target


def _scope_key_from_row(raw_proposal: str, digest: str, *, claimed: bool) -> str | None:
    if not isinstance(raw_proposal, str) or not isinstance(digest, str):
        return None
    if hashlib.sha256(raw_proposal.encode()).hexdigest() != digest:
        return None
    try:
        if claimed:
            _, capability, scope = _parse_recovery_proposal(raw_proposal)
            return _scope_key(capability, scope)
        proposal = _PROPOSAL_ADAPTER.validate_json(raw_proposal)
        return _scope_key(_proposal_capability(proposal), _scope_ref(proposal))
    except ValueError:
        return None


def _executor_capabilities(request: Request) -> frozenset[str]:
    values = request.headers.getlist(EXECUTOR_CAPABILITIES_HEADER)
    if not values:
        return _DEFAULT_EXECUTOR_CAPABILITIES
    if len(values) > 1:
        raise HTTPException(400, "repeated UniFi executor capabilities header is not allowed")
    tokens = [item.strip() for item in values[0].split(",")]
    if not tokens or any(token not in _ALL_CAPABILITIES for token in tokens):
        raise HTTPException(400, "invalid UniFi executor capabilities header")
    return frozenset(tokens)


def _scopes_for_capabilities(policy: UniFiPolicy, capabilities: frozenset[str]) -> tuple[str, ...]:
    scopes: list[str] = []
    if "policy" in capabilities:
        scopes.extend(_scope_key("policy", target) for target in policy.targets)
    if "reorder" in capabilities and policy.allow_reorder:
        scopes.extend(_scope_key("reorder", target) for target in policy.targets)
    if "traffic_list" in capabilities:
        scopes.extend(_scope_key("traffic_list", site_id) for site_id in policy.traffic_list_sites)
    return tuple(dict.fromkeys(scopes))


class Assertion(BaseModel):
    credential: dict[str, Any]


class UniFiResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: Literal["succeeded", "refused", "failed", "uncertain"]
    code: Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]
    observed_policy_id: UUID | None = None
    observed_list_id: UUID | None = None

    @model_validator(mode="after")
    def check_observed_ids(self) -> UniFiResult:
        if self.observed_policy_id is not None and self.observed_list_id is not None:
            raise ValueError("result cannot report both observed_policy_id and observed_list_id")
        return self

    def encoded_dict(self) -> dict[str, Any]:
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
    """Delete bounded batches of expired, denied, or completed requests.

    Unreconciled claims (``claimed_at IS NOT NULL AND result IS NULL``) and rows
    with unknown statuses are never deleted. Matching ``broker_audit_events``
    records are preserved.
    """
    cutoff = now - retention_seconds
    table = store.connection
    unclaimed = table.execute(_PRUNE_UNCLAIMED_SQL, (cutoff, batch_size)).fetchall()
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


def install_unifi_routes(
    app: FastAPI,
    store: BrokerStore,
    signer: SigningKey,
    verifier: AssertionVerifier,
    limiter: Limiter,
    policy: UniFiPolicy,
    operator_token: str,
    rp_id: str,
    origin: str,
    template: str,
    notify: Callable[[str, str], None] | None,
) -> None:
    """Bind the provider to the shared passkey and audit database."""
    if len(operator_token) < 32:
        raise ValueError("the UniFi operator proxy token must be configured")
    requesters = TrustedProxyMtlsExtractor(policy.requesters)
    executor = TrustedProxyMtlsExtractor({policy.executor: policy.executor_sources})
    table = store.connection
    with store.lock:
        with store.transaction():
            table.execute(
                """
                CREATE TABLE IF NOT EXISTS unifi_broker_requests (
                    request_id TEXT PRIMARY KEY,
                    proposal TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    requester TEXT NOT NULL,
                    source TEXT NOT NULL,
                    status TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    challenge BLOB,
                    challenge_expires INTEGER,
                    approved_by TEXT,
                    claimed_at INTEGER,
                    claimed_by TEXT,
                    result TEXT,
                    scope_key TEXT
                )
                """
            )
            table.execute(
                """
                CREATE TABLE IF NOT EXISTS unifi_broker_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            columns = {row["name"] for row in table.execute("PRAGMA table_info(unifi_broker_requests)").fetchall()}
            if "scope_key" not in columns:
                table.execute("ALTER TABLE unifi_broker_requests ADD COLUMN scope_key TEXT")
            if "created_at" not in columns:
                table.execute("ALTER TABLE unifi_broker_requests ADD COLUMN created_at INTEGER")
            if "pickup_deadline" not in columns:
                table.execute("ALTER TABLE unifi_broker_requests ADD COLUMN pickup_deadline INTEGER")
            table.execute(
                """
                UPDATE unifi_broker_requests
                SET created_at = COALESCE(
                    (
                        SELECT MIN(e.created_at) FROM broker_audit_events e
                        WHERE e.request_id = unifi_broker_requests.request_id
                          AND e.event = 'unifi_request_created'
                    ),
                    MAX(0, expires_at - ?)
                )
                WHERE created_at IS NULL
                """,
                (REQUEST_TTL,),
            )
            table.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_unifi_requests_created
                    ON unifi_broker_requests (created_at DESC, request_id)
                """
            )
            table.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_unifi_requests_pending
                    ON unifi_broker_requests (expires_at, request_id)
                    WHERE status = 'pending'
                """
            )
            table.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_unifi_work_approved
                    ON unifi_broker_requests (status, claimed_at, scope_key, expires_at, request_id)
                    WHERE claimed_at IS NULL AND scope_key IS NOT NULL
                """
            )
            table.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_unifi_work_recover
                    ON unifi_broker_requests (claimed_by, result, scope_key, claimed_at, request_id, expires_at)
                    WHERE result IS NULL AND scope_key IS NOT NULL
                """
            )
            table.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_unifi_prune_unclaimed
                    ON unifi_broker_requests (expires_at, request_id)
                    WHERE claimed_at IS NULL AND status IN ('pending', 'approved', 'denied', 'expired')
                """
            )
            table.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_unifi_prune_terminal
                    ON unifi_broker_requests (claimed_at, expires_at, request_id)
                    WHERE claimed_at IS NOT NULL AND result IS NOT NULL
                """
            )
            has_missing_index = (
                table.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_unifi_scope_key_missing'"
                ).fetchone()
                is not None
            )
            version_row = table.execute(
                "SELECT value FROM unifi_broker_meta WHERE key = 'scope_key_version'"
            ).fetchone()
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
                    """
                    CREATE INDEX IF NOT EXISTS idx_unifi_scope_key_missing
                        ON unifi_broker_requests (request_id)
                        WHERE scope_key IS NULL
                    """
                )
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
            if not has_missing_index:
                with store.transaction():
                    table.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_unifi_scope_key_missing
                            ON unifi_broker_requests (request_id)
                            WHERE scope_key IS NULL
                        """
                    )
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
        startup_now = int(time.time())
        with store.transaction():
            _prune_terminal_requests(store, startup_now, policy.request_retention_seconds)
        last_prune_at: int | None = startup_now

    def _prune_due(now: int) -> bool:
        return (
            last_prune_at is None
            or now < last_prune_at
            or now - last_prune_at >= _RETENTION_INTERVAL_SECONDS
        )

    def _maybe_prune_with_transaction(now: int) -> None:
        nonlocal last_prune_at
        if _prune_due(now):
            with store.transaction():
                _prune_terminal_requests(store, now, policy.request_retention_seconds)
            last_prune_at = now

    def _client(request: Request, extractor: TrustedProxyMtlsExtractor) -> VerifiedClient:
        """Check the role before the route limit counts the call for its identity."""
        try:
            client = extractor.extract(request)
        except PermissionError:
            raise HTTPException(403, "UniFi broker client is not authorized") from None
        bind_identity(request, client)
        return client

    async def requester_client(request: Request) -> VerifiedClient:
        return _client(request, requesters)

    async def executor_client(request: Request) -> VerifiedClient:
        return _client(request, executor)

    requester = Depends(requester_client)
    worker_client = Depends(executor_client)

    def _operator(request: Request, *, changing: bool = False) -> None:
        if (
            request.client is None
            or request.client.host not in {"127.0.0.1", "::1"}
            or (changing and request.headers.get("origin") != origin)
            or not hmac.compare_digest(
                request.headers.get("x-unifi-broker-operator", "").encode(), operator_token.encode()
            )
        ):
            raise HTTPException(403, "operator proxy authorization is required")

    def _row(request_id: UUID) -> dict[str, Any]:
        row = table.execute("SELECT * FROM unifi_broker_requests WHERE request_id = ?", (str(request_id),)).fetchone()
        if row is None:
            raise HTTPException(404, "request not found")
        return dict(row)

    def _state(row: dict[str, Any], now: int) -> str:
        if row["claimed_at"] is None and row["status"] in ("pending", "approved") and now >= row["expires_at"]:
            return "expired"
        return row["status"]

    def _pickup(row: dict[str, Any], now: int) -> dict[str, Any]:
        return pickup_view(_state(row, now), row["pickup_deadline"], picked_up=row["claimed_at"] is not None)

    def _view(row: dict[str, Any], now: int) -> dict[str, Any]:
        result = json.loads(row["result"]) if row["result"] else None
        execution = "not_executed"
        if row["claimed_at"] is not None:
            deadline = min(row["expires_at"], row["claimed_at"] + GRANT_TTL)
            execution = "executing" if now < deadline else "uncertain"
        if result is not None:
            execution = result["state"]
        return {
            "request_id": row["request_id"],
            "status": _state(row, now),
            "execution_state": execution,
            "result": result,
            **_pickup(row, now),
        }

    def _pending_proposal_error(row: dict[str, Any]) -> str | None:
        if hashlib.sha256(row["proposal"].encode()).hexdigest() != row["digest"]:
            return "stored proposal digest is invalid; request a fresh proposal"
        try:
            proposal = _PROPOSAL_ADAPTER.validate_json(row["proposal"])
        except ValueError:
            return "stored proposal is no longer eligible for approval; request a fresh proposal"
        if not _scope_in_policy(_proposal_capability(proposal), _scope_ref(proposal), policy):
            return "stored proposal is outside the current broker policy; request a fresh proposal"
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
        nonlocal last_prune_at
        _authorize_proposal(body, policy)
        try:
            proposal = _canonical(body.model_dump(mode="json"))
        except ValueError:
            raise HTTPException(422, "the proposal must contain finite JSON values") from None
        if len(proposal.encode()) > MAX_PROPOSAL_BYTES:
            raise HTTPException(413, "firewall proposal exceeds the broker limit")
        digest = hashlib.sha256(proposal.encode()).hexdigest()
        request_id = str(uuid4())
        now = int(time.time())
        scope_key = _scope_key(_proposal_capability(body), _scope_ref(body))
        with store.lock:
            with store.transaction():
                did_prune = _prune_due(now)
                if did_prune:
                    _prune_terminal_requests(store, now, policy.request_retention_seconds)
                pending = table.execute(
                    """
                    SELECT COUNT(*) FROM unifi_broker_requests
                    WHERE status = 'pending' AND expires_at > ? AND requester = ?
                    """,
                    (now, client.identity),
                ).fetchone()[0]
                if pending >= MAX_PENDING_REQUESTS_PER_IDENTITY:
                    raise HTTPException(429, str(PendingLimitError()))
                table.execute(
                    """
                    INSERT INTO unifi_broker_requests
                        (request_id, proposal, digest, requester, source, status, expires_at, scope_key, created_at)
                    VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?)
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
                    ),
                )
                append_event(
                    store,
                    request_id,
                    "unifi_request_created",
                    f"{body.operation} by {client.identity}, digest {digest}",
                    now,
                )
            if did_prune:
                last_prune_at = now
        url = f"{origin}{API_PREFIX}/{request_id}/approval"
        if notify is not None:
            target_summary, change_summary = summarize_unifi_notification(
                body.model_dump(mode="json"), policy.labels
            )
            content = unifi_approval_message(
                operation=body.operation,
                target_summary=target_summary,
                change_summary=change_summary,
                reason=body.reason,
                expires_at=now + REQUEST_TTL,
                approval_url=url,
            )
            background_tasks.add_task(notify, request_id, content)
        return {"request_id": request_id, "status": "pending", "approval_url": url}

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
                raise HTTPException(404, "request not found")
            return _view(row, int(time.time()))

    @app.get(API_PREFIX + "/{request_id}/approval", response_class=HTMLResponse)
    def approval_page(request_id: UUID, request: Request) -> HTMLResponse:
        _operator(request)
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
            ineligible_reason=ineligible,
            labels=policy.labels,
            now=now,
            request_ttl_seconds=REQUEST_TTL,
        )
        body = render_template(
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
        return HTMLResponse(body, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})

    @app.get(API_PREFIX + "/{request_id}/status")
    def browser_status(request_id: UUID, request: Request) -> dict[str, Any]:
        _operator(request)
        with store.lock:
            row = _row(request_id)
            now = int(time.time())
            return {"status": _state(row, now), **_pickup(row, now)}

    @app.get(API_PREFIX + "/{request_id}/approval/options")
    def approval_options(request_id: UUID, request: Request) -> dict[str, Any]:
        _operator(request)
        with store.transaction():
            row = _row(request_id)
            now = int(time.time())
            if _state(row, now) != "pending":
                raise HTTPException(409, "request is not awaiting approval")
            ineligible = _pending_proposal_error(row)
            if ineligible is not None:
                raise HTTPException(409, ineligible)
            passkeys = store.list_passkeys()
            if not passkeys:
                raise HTTPException(409, "no registered passkeys")
            binding = f"{GRANT_SCHEMA}/{request_id}/{row['digest']}/{row['expires_at']}".encode()
            challenge = hashlib.sha256(secrets.token_bytes(32) + binding).digest()
            table.execute(
                "UPDATE unifi_broker_requests SET challenge = ?, challenge_expires = ? WHERE request_id = ?",
                (challenge, row["expires_at"], str(request_id)),
            )
        options = generate_authentication_options(
            rp_id=rp_id,
            challenge=challenge,
            allow_credentials=[PublicKeyCredentialDescriptor(id=b64decode(key.credential_id)) for key in passkeys],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return json.loads(options_to_json(options))

    @app.post(API_PREFIX + "/{request_id}/approval")
    def approve(request_id: UUID, body: Assertion, request: Request) -> dict[str, str]:
        _operator(request, changing=True)
        with store.transaction():
            row = _row(request_id)
            now = int(time.time())
            if _state(row, now) != "pending" or row["challenge"] is None or now >= row["challenge_expires"]:
                raise HTTPException(409, "request or challenge is no longer pending")
            ineligible = _pending_proposal_error(row)
            if ineligible is not None:
                raise HTTPException(409, ineligible)
            key = next((key for key in store.list_passkeys() if key.credential_id == body.credential.get("id")), None)
            if key is None:
                raise HTTPException(409, "credential is not registered")
            try:
                operator, count = verifier.verify(body.credential, row["challenge"], key)
            except ValueError:
                raise HTTPException(409, "passkey verification failed") from None
            now = int(time.time())
            if operator != key.operator or _state(row, now) != "pending":
                raise HTTPException(409, "approval binding failed")
            pickup_deadline = now + UNIFI_PICKUP_WINDOW_SECONDS
            store.set_sign_count(key.credential_id, count)
            table.execute(
                """
                UPDATE unifi_broker_requests
                SET status = 'approved', approved_by = ?, challenge = NULL, expires_at = ?, pickup_deadline = ?
                WHERE request_id = ?
                """,
                (operator, pickup_deadline, pickup_deadline, str(request_id)),
            )
            append_event(
                store,
                str(request_id),
                "unifi_request_approved",
                f"operator {operator}, digest {row['digest']}",
                now,
            )
        return {"status": "approved"}

    @app.post(API_PREFIX + "/{request_id}/denial")
    def deny(request_id: UUID, request: Request) -> dict[str, str]:
        _operator(request, changing=True)
        with store.transaction():
            now = int(time.time())
            if _state(_row(request_id), now) != "pending":
                raise HTTPException(409, "request is not awaiting a decision")
            table.execute(
                "UPDATE unifi_broker_requests SET status = 'denied', challenge = NULL WHERE request_id = ?",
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
            return {"request_ids": [], "recover_ids": []}
        scope_count = len(scopes)
        with store.lock:
            now = int(time.time())
            _maybe_prune_with_transaction(now)
            rows = table.execute(
                _work_approved_sql(scope_count),
                (*scopes, now),
            ).fetchall()
            recover = table.execute(
                _work_recover_sql(scope_count),
                (worker.identity, *scopes, GRANT_TTL, now),
            ).fetchall()
        return {
            "request_ids": [row["request_id"] for row in rows],
            "recover_ids": [row["request_id"] for row in recover],
        }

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
                raise HTTPException(409, "reconciliation is unavailable")
            if int(time.time()) < min(row["expires_at"], row["claimed_at"] + GRANT_TTL):
                raise HTTPException(409, "claim is still within its execution window")
            if hashlib.sha256(row["proposal"].encode()).hexdigest() != row["digest"]:
                raise HTTPException(409, "approval digest does not match")
            try:
                proposal_dict, capability, scope = _parse_recovery_proposal(row["proposal"])
            except ValueError:
                raise HTTPException(409, "stored proposal cannot be reconciled") from None
            _authorize_scope(capability, scope, policy)
            if capability not in caps:
                raise HTTPException(409, "executor does not advertise required capability")
            return {"proposal": proposal_dict}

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
            if _state(row, now) != "approved" or row["claimed_at"] is not None:
                raise HTTPException(409, "execution authorization is unavailable")
            try:
                proposal = _PROPOSAL_ADAPTER.validate_json(row["proposal"])
            except ValueError:
                raise HTTPException(409, "stored proposal is no longer eligible for execution") from None
            _authorize_proposal(proposal, policy)
            if hashlib.sha256(row["proposal"].encode()).hexdigest() != row["digest"]:
                raise HTTPException(409, "approval digest does not match")
            if _proposal_capability(proposal) not in caps:
                raise HTTPException(409, "executor does not advertise required capability")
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
        encoded = _canonical(body.encoded_dict())
        with store.transaction():
            row = _row(request_id)
            if row["claimed_by"] != client.identity:
                raise HTTPException(409, "result has no claim or conflicts with a stored result")
            operation = json.loads(row["proposal"]).get("operation")
            if operation in ("create", "update", "delete") and body.observed_list_id is not None:
                raise HTTPException(422, "policy operation cannot report observed_list_id")
            if operation == "reorder" and (body.observed_policy_id is not None or body.observed_list_id is not None):
                raise HTTPException(422, "reorder operation cannot report observed_policy_id or observed_list_id")
            if (
                operation in ("traffic_list_create", "traffic_list_update", "traffic_list_delete")
                and body.observed_policy_id is not None
            ):
                raise HTTPException(422, "traffic-list operation cannot report observed_policy_id")
            if row["result"] not in (None, encoded):
                raise HTTPException(409, "result has no claim or conflicts with a stored result")
            now = int(time.time())
            if row["result"] is None:
                table.execute(
                    "UPDATE unifi_broker_requests SET result = ? WHERE request_id = ?", (encoded, str(request_id))
                )
                append_event(store, str(request_id), "unifi_execution_result", f"{body.state}: {body.code}", now)
            return _view(_row(request_id), now)


def load_unifi_policy(path: Path) -> UniFiPolicy:
    return UniFiPolicy.model_validate_json(path.read_bytes())

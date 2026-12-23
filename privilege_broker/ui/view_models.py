"""Pure presentation helpers and semantic diff view models for the broker UI.

This module has no FastAPI, SQLite, or network dependencies. All values are
derived strictly from the stored, digest-bound request records plus optional
deployer-owned display labels.
"""

from __future__ import annotations

import bisect
import html
import ipaddress
import json
import re
from collections.abc import Mapping
from typing import Any

from .labels import PveDisplayLabels, UniFiDisplayLabels

_READONLY_POLICY_KEYS = frozenset({"id", "index", "metadata"})
_POLICY_FIELD_ORDER = (
    "enabled",
    "action",
    "name",
    "description",
    "ipProtocolScope",
    "source",
    "destination",
    "connectionStateFilter",
    "ipsecFilter",
    "schedule",
    "loggingEnabled",
    "reportFlowEnabled",
)
_POLICY_FIELD_LABELS: dict[str, str] = {
    "enabled": "Enabled",
    "action": "Action",
    "name": "Name",
    "description": "Description",
    "ipProtocolScope": "IP & Protocol",
    "source": "Source",
    "destination": "Destination",
    "connectionStateFilter": "Connection state",
    "ipsecFilter": "IPsec filter",
    "schedule": "Schedule",
    "loggingEnabled": "Logging",
    "reportFlowEnabled": "Flow report",
}
_UNORDERED_KEYS = frozenset(
    {
        "items",
        "connectionStateFilter",
        "networkIds",
        "macAddresses",
        "vpnServerIds",
        "repeatOnDays",
    }
)
_TRAFFIC_LIST_OPS = frozenset({"traffic_list_create", "traffic_list_update", "traffic_list_delete"})
_TRAFFIC_LIST_BLAST_RADIUS = (
    "Site-wide traffic list: changes can affect every policy on this site "
    "referencing this list, including policies outside configured zone pairs."
)
_PVE_SEVERITY: dict[str, str] = {
    "ct.start": "info",
    "ct.snapshot": "info",
    "ct.reboot": "warning",
    "ct.shutdown": "warning",
    "ct.stop": "danger",
    "ct.snapshot_prune": "danger",
}
_PVE_EXECUTION_NOTE = "Authorization only — broker does not observe PVE execution."

# Selector spaces: (name of one member, number of members, "very broad" size).
# Ports: half of the range. Addresses: an IPv4 /16 or an IPv6 /32.
_SELECTOR_SPACES: dict[str, tuple[str, int, int]] = {
    "port": ("port", 65_535, 32_768),
    "ipv4": ("IPv4 address", 2**32, 2**16),
    "ipv6": ("IPv6 address", 2**128, 2**96),
}


def html_json_attribute(value: object) -> str:
    """Serialize *value* as JSON safe inside a double-quoted HTML attribute.

    Preserves dict insertion order (so logical display order is kept intact)
    and escapes quotes, angle brackets, and line separators.
    """
    return html.escape(json.dumps(value, ensure_ascii=True), quote=True)


def render_template(template: str, replacements: Mapping[str, str]) -> str:
    """Single-pass substitution of exact placeholder tokens.

    CSS and JavaScript braces are untouched, and replacement text can never
    trigger recursive substitution of another token.
    """
    if not replacements:
        return template
    pattern = re.compile("|".join(re.escape(key) for key in replacements))
    return pattern.sub(lambda match: replacements[match.group(0)], template)


def _pretty_json(value: object) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True)


def _compact_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _short_id(value: str | None) -> str:
    if not value:
        return "—"
    if len(value) <= 13:
        return value
    return f"{value[:8]}…{value[-4:]}"


def _format_ref(value: str | None, label: str | None) -> dict[str, Any]:
    return {
        "id": value,
        "short_id": _short_id(value),
        "label": label,
        "display": f"{label} ({_short_id(value)})" if label else _short_id(value),
    }


def _normalize_for_diff(value: Any) -> Any:
    """Recursively normalize unordered selector lists before semantic diffing."""
    if isinstance(value, list):
        return [_normalize_for_diff(item) for item in value]
    if isinstance(value, dict):
        result = {key: _normalize_for_diff(item) for key, item in value.items()}
        for key in _UNORDERED_KEYS:
            member = result.get(key)
            if isinstance(member, list):
                result[key] = sorted(member, key=_compact_json)
        return result
    return value


def _format_traffic_item(item: Any) -> str:
    if not isinstance(item, dict):
        return _compact_json(item)
    item_type = item.get("type")
    if item_type == "PORT_NUMBER":
        return str(item.get("value", ""))
    if item_type == "PORT_NUMBER_RANGE":
        return f"{item.get('start')}–{item.get('stop')}"
    if item_type in ("IP_ADDRESS", "SUBNET"):
        return str(item.get("value", ""))
    if item_type == "IP_ADDRESS_RANGE":
        return f"{item.get('start')} – {item.get('stop')}"
    return _compact_json(item)


def _normalize_traffic_item(item: Any, list_type: str) -> Any:
    """Return the entry with canonical IPv4/IPv6 spelling, or unchanged if it does not parse."""
    if not isinstance(item, dict) or list_type not in ("IPV4_ADDRESSES", "IPV6_ADDRESSES"):
        return item
    item_type = item.get("type")
    try:
        if item_type == "IP_ADDRESS" and isinstance(item.get("value"), str):
            return {"type": item_type, "value": str(ipaddress.ip_address(item["value"]))}
        if item_type == "SUBNET" and isinstance(item.get("value"), str):
            return {"type": item_type, "value": str(ipaddress.ip_network(item["value"], strict=False))}
        if (
            item_type == "IP_ADDRESS_RANGE"
            and isinstance(item.get("start"), str)
            and isinstance(item.get("stop"), str)
        ):
            return {
                "type": item_type,
                "start": str(ipaddress.ip_address(item["start"])),
                "stop": str(ipaddress.ip_address(item["stop"])),
            }
    except ValueError:
        pass
    return item


def _traffic_item_span(item: Any) -> tuple[str, int, int] | None:
    """Return (selector space, first, last) for one entry, or None when its size is unknown."""
    if not isinstance(item, dict):
        return None
    item_type = item.get("type")
    if item_type in ("PORT_NUMBER", "PORT_NUMBER_RANGE"):
        keys = ("value", "value") if item_type == "PORT_NUMBER" else ("start", "stop")
        first, last = (item.get(key) for key in keys)
        if type(first) is not int or type(last) is not int or not 1 <= first <= last <= 65_535:
            return None
        return "port", first, last
    try:
        if item_type == "SUBNET":
            network = ipaddress.ip_network(str(item.get("value")), strict=False)
            return f"ipv{network.version}", int(network[0]), int(network[-1])
        if item_type == "IP_ADDRESS":
            start = stop = ipaddress.ip_address(str(item.get("value")))
        elif item_type == "IP_ADDRESS_RANGE":
            start = ipaddress.ip_address(str(item.get("start")))
            stop = ipaddress.ip_address(str(item.get("stop")))
        else:
            return None
    except ValueError:
        return None
    if start.version != stop.version or int(start) > int(stop):
        return None
    return f"ipv{start.version}", int(start), int(stop)


def _widest_first(items: list[Any]) -> list[Any]:
    """Order entries by the size of the range they match. Unknown sizes come first."""

    def rank(item: Any) -> tuple[bool, int]:
        span = _traffic_item_span(item)
        return (False, 0) if span is None else (True, span[1] - span[2])

    return sorted(items, key=rank)


def _breadth_findings(items: list[Any], *, negated: bool = False) -> list[str]:
    """Describe each selector space where the combined entries match a very broad range."""
    spans: dict[str, list[tuple[int, int]]] = {}
    for item in items:
        span = _traffic_item_span(item)
        if span is not None:
            spans.setdefault(span[0], []).append(span[1:])

    findings: list[str] = []
    for space, ranges in sorted(spans.items()):
        noun, total, broad = _SELECTOR_SPACES[space]
        covered = 0
        reached = -1
        for first, last in sorted(ranges):
            covered += max(0, last - max(first, reached + 1) + 1)
            reached = max(reached, last)
        matched = total - covered if negated else covered
        if matched == total:
            findings.append(f"every {noun}")
        elif matched >= broad and space == "port":
            findings.append(f"{matched:,} of {total:,} ports")
        elif matched >= broad:
            prefix = total.bit_length() - matched.bit_length()
            findings.append(f"at least as many {noun}es as a /{prefix} network")
    return findings


def _selector_breadth(subject: str, items: Any, *, negated: bool) -> list[str]:
    if not isinstance(items, list):
        return []
    return [f"{subject} matches {text}." for text in _breadth_findings(items, negated=negated)]


def _format_port_filter(port_filter: Any) -> tuple[str, bool]:
    if not isinstance(port_filter, dict):
        return _compact_json(port_filter), False
    negated = port_filter.get("matchOpposite") is True
    prefix = "EXCEPT " if negated else ""
    ftype = port_filter.get("type")
    if ftype == "PORTS":
        items = port_filter.get("items")
        if isinstance(items, list):
            formatted = ", ".join(_format_traffic_item(item) for item in _widest_first(items))
            return f"{prefix}{formatted}" if formatted else "Any", negated
    if ftype == "TRAFFIC_MATCHING_LIST":
        list_id = port_filter.get("trafficMatchingListId")
        return f"{prefix}List {_short_id(str(list_id) if list_id else None)} ({list_id})", negated
    return f"{prefix}{_compact_json(port_filter)}", negated


def _format_address_filter(addr_filter: Any) -> tuple[str, bool]:
    if not isinstance(addr_filter, dict):
        return _compact_json(addr_filter), False
    negated = addr_filter.get("matchOpposite") is True
    prefix = "EXCEPT " if negated else ""
    ftype = addr_filter.get("type")
    if ftype == "IP_ADDRESSES":
        items = addr_filter.get("items")
        if isinstance(items, list):
            formatted = ", ".join(_format_traffic_item(item) for item in _widest_first(items))
            return f"{prefix}{formatted}" if formatted else "Any", negated
    if ftype == "TRAFFIC_MATCHING_LIST":
        list_id = addr_filter.get("trafficMatchingListId")
        return f"{prefix}List {_short_id(str(list_id) if list_id else None)} ({list_id})", negated
    return f"{prefix}{_compact_json(addr_filter)}", negated


def _decode_traffic_side(side: Any, side_name: str, labels: UniFiDisplayLabels) -> dict[str, Any]:
    """Decode a policy source or destination selector into structured summary fields."""
    if not isinstance(side, dict):
        return {
            "zone": _format_ref(None, None),
            "target_text": "Any",
            "port_text": "Any",
            "negated": False,
            "warnings": [],
            "dangers": [],
            "selector_type": "UNKNOWN",
        }
    zone_id = str(side["zoneId"]) if side.get("zoneId") is not None else None
    zone_ref = _format_ref(zone_id, labels.zone_label(zone_id))
    traffic = side.get("trafficFilter")
    if not traffic:
        return {
            "zone": zone_ref,
            "target_text": "Any",
            "port_text": "Any",
            "negated": False,
            "warnings": [],
            "dangers": [],
            "selector_type": "ANY",
        }
    if not isinstance(traffic, dict):
        return {
            "zone": zone_ref,
            "target_text": _compact_json(traffic),
            "port_text": "Any",
            "negated": False,
            "warnings": [],
            "dangers": [],
            "selector_type": "UNKNOWN",
        }

    warnings: list[str] = []
    dangers: list[str] = []
    selector_type = str(traffic.get("type", "UNKNOWN"))
    target_text = "Any"
    target_negated = False
    port_text = "Any"
    port_negated = False

    if selector_type == "IP_ADDRESS":
        addr_text, target_negated = _format_address_filter(traffic.get("ipAddressFilter"))
        target_text = f"IP: {addr_text}"
        if isinstance(addr_filter := traffic.get("ipAddressFilter"), dict):
            dangers += _selector_breadth(
                f"{side_name} IP selector", addr_filter.get("items"), negated=target_negated
            )
        if target_negated:
            warnings.append(f"{side_name} IP selector uses matchOpposite (EXCEPT / negated match)")
    elif selector_type == "NETWORK":
        net_filter = traffic.get("networkFilter")
        if isinstance(net_filter, dict):
            target_negated = net_filter.get("matchOpposite") is True
            prefix = "EXCEPT " if target_negated else ""
            net_ids = net_filter.get("networkIds")
            if isinstance(net_ids, list):
                target_text = f"Networks: {prefix}{', '.join(str(n) for n in net_ids)}"
            else:
                target_text = f"Networks: {prefix}{_compact_json(net_filter)}"
            if target_negated:
                warnings.append(f"{side_name} network selector uses matchOpposite (EXCEPT / negated match)")
        else:
            target_text = f"Networks: {_compact_json(net_filter)}"
    elif selector_type == "MAC_ADDRESS":
        mac_filter = traffic.get("macAddressFilter")
        if isinstance(mac_filter, dict) and isinstance(mac_filter.get("macAddresses"), list):
            target_text = f"MAC: {', '.join(str(m) for m in mac_filter['macAddresses'])}"
        else:
            target_text = f"MAC: {_compact_json(mac_filter)}"
    elif selector_type == "VPN_SERVER":
        vpn_filter = traffic.get("vpnServerFilter")
        if isinstance(vpn_filter, dict):
            target_negated = vpn_filter.get("matchOpposite") is True
            prefix = "EXCEPT " if target_negated else ""
            ids = vpn_filter.get("vpnServerIds")
            if isinstance(ids, list):
                target_text = f"VPN servers: {prefix}{', '.join(str(v) for v in ids)}"
            else:
                target_text = f"VPN servers: {prefix}{_compact_json(vpn_filter)}"
            if target_negated:
                warnings.append(f"{side_name} VPN server selector uses matchOpposite (EXCEPT / negated match)")
        else:
            target_text = f"VPN servers: {_compact_json(vpn_filter)}"
    elif selector_type == "PORT":
        target_text = "Any"
    else:
        target_text = _compact_json(traffic)

    if traffic.get("portFilter") is not None:
        port_text, port_negated = _format_port_filter(traffic["portFilter"])
        if isinstance(traffic["portFilter"], dict):
            dangers += _selector_breadth(
                f"{side_name} port selector", traffic["portFilter"].get("items"), negated=port_negated
            )
        if port_negated:
            warnings.append(f"{side_name} port selector uses matchOpposite (EXCEPT / negated match)")

    return {
        "zone": zone_ref,
        "target_text": target_text,
        "port_text": port_text,
        "negated": target_negated or port_negated,
        "warnings": warnings,
        "dangers": dangers,
        "selector_type": selector_type,
    }


def _decode_protocol_scope(scope: Any) -> tuple[str, bool, str | None]:
    if not isinstance(scope, dict):
        return _compact_json(scope) if scope is not None else "Any", False, None
    ip_version = str(scope.get("ipVersion", ""))
    version_label = {
        "IPV4": "IPv4",
        "IPV6": "IPv6",
        "IPV4_AND_IPV6": "IPv4 & IPv6",
    }.get(ip_version, ip_version or "IP")
    proto_filter = scope.get("protocolFilter")
    if proto_filter is None:
        return f"{version_label} · All protocols", False, None
    if not isinstance(proto_filter, dict):
        return f"{version_label} · {_compact_json(proto_filter)}", False, None
    ptype = proto_filter.get("type")
    negated = proto_filter.get("matchOpposite") is True
    prefix = "EXCEPT " if negated else ""
    warning = "Protocol filter uses matchOpposite (EXCEPT / negated match)" if negated else None
    if ptype == "PRESET":
        preset = proto_filter.get("preset")
        name = preset.get("name", "") if isinstance(preset, dict) else str(preset)
        return f"{version_label} · {name} (preset)", False, None
    if ptype == "NAMED_PROTOCOL":
        proto = proto_filter.get("protocol")
        name = proto.get("name", "") if isinstance(proto, dict) else str(proto)
        return f"{version_label} · {prefix}{name}", negated, warning
    if ptype == "PROTOCOL_NUMBER":
        number = proto_filter.get("protocolNumber")
        return f"{version_label} · {prefix}Protocol #{number}", negated, warning
    return f"{version_label} · {prefix}{_compact_json(proto_filter)}", negated, warning


def _decode_action(action: Any) -> dict[str, Any]:
    if not isinstance(action, dict):
        return {"type": str(action or "UNKNOWN"), "allow_return_traffic": None, "summary": _compact_json(action)}
    atype = str(action.get("type", "UNKNOWN"))
    allow_return = action.get("allowReturnTraffic")
    if atype == "ALLOW":
        return_text = "return traffic allowed" if allow_return is True else "no return traffic"
        return {"type": atype, "allow_return_traffic": allow_return, "summary": f"ALLOW ({return_text})"}
    return {"type": atype, "allow_return_traffic": None, "summary": atype}


def _decode_schedule(schedule: Any) -> str:
    if schedule is None:
        return "Always"
    if not isinstance(schedule, dict):
        return _compact_json(schedule)
    mode = schedule.get("mode", "")
    tf = schedule.get("timeFilter")
    time_part = f" {tf.get('startTime')}–{tf.get('stopTime')}" if isinstance(tf, dict) else ""
    days = schedule.get("repeatOnDays")
    day_part = f" ({', '.join(d[:3].title() for d in days if isinstance(d, str))})" if isinstance(days, list) else ""
    if mode == "EVERY_DAY":
        return f"Every day{time_part}"
    if mode == "EVERY_WEEK":
        return f"Weekly{day_part}{time_part}"
    if mode == "ONE_TIME_ONLY":
        return f"Once on {schedule.get('date', '')}{time_part}"
    if mode == "CUSTOM":
        return f"{schedule.get('startDate', '')} to {schedule.get('stopDate', '')}{day_part}{time_part}"
    return _compact_json(schedule)


def _format_policy_field_value(key: str, value: Any, labels: UniFiDisplayLabels) -> str:
    if value is None:
        return "— (unset)"
    if isinstance(value, bool):
        return "true" if value else "false"
    if key == "action":
        return _decode_action(value)["summary"]
    if key == "ipProtocolScope":
        text, _, _ = _decode_protocol_scope(value)
        return text
    if key in ("source", "destination"):
        side = _decode_traffic_side(value, key.title(), labels)
        parts = [side["target_text"]]
        if side["port_text"] != "Any":
            parts.append(f"port {side['port_text']}")
        return " · ".join(parts)
    if key == "connectionStateFilter" and isinstance(value, list):
        return ", ".join(str(item) for item in value)
    if key == "schedule":
        return _decode_schedule(value)
    if isinstance(value, str):
        return value if value else "(empty string)"
    return _compact_json(value)


def _policy_position(order: Mapping[str, Any] | None, policy_id: str | None) -> dict[str, Any]:
    if not isinstance(order, dict):
        return {"before_count": 0, "after_count": 0, "found": False}
    before_list = [str(x) for x in order.get("beforeSystemDefined", []) if x is not None]
    after_list = [str(x) for x in order.get("afterSystemDefined", []) if x is not None]
    info: dict[str, Any] = {
        "before_count": len(before_list),
        "after_count": len(after_list),
        "found": False,
        "section": None,
        "index": None,
        "total_in_section": None,
        "before_system_defined": before_list,
        "after_system_defined": after_list,
    }
    if policy_id:
        if policy_id in before_list:
            info.update(
                {
                    "found": True,
                    "section": "beforeSystemDefined",
                    "index": before_list.index(policy_id) + 1,
                    "total_in_section": len(before_list),
                }
            )
        elif policy_id in after_list:
            info.update(
                {
                    "found": True,
                    "section": "afterSystemDefined",
                    "index": after_list.index(policy_id) + 1,
                    "total_in_section": len(after_list),
                }
            )
    return info


def _decode_rule_summary(rule: dict[str, Any], labels: UniFiDisplayLabels) -> dict[str, Any]:
    action = _decode_action(rule.get("action"))
    proto_text, proto_negated, proto_warning = _decode_protocol_scope(rule.get("ipProtocolScope"))
    source = _decode_traffic_side(rule.get("source"), "Source", labels)
    destination = _decode_traffic_side(rule.get("destination"), "Destination", labels)
    warnings = list(source["warnings"]) + list(destination["warnings"])
    if proto_warning:
        warnings.append(proto_warning)

    conn_states = rule.get("connectionStateFilter")
    metadata = rule.get("metadata")
    origin = metadata.get("origin") if isinstance(metadata, dict) else None
    extra_fields: dict[str, str] = {}
    known = set(_POLICY_FIELD_ORDER) | _READONLY_POLICY_KEYS
    for key in sorted(rule):
        if key not in known:
            extra_fields[key] = _compact_json(rule[key])

    return {
        "name": rule.get("name"),
        "description": rule.get("description"),
        "enabled": rule.get("enabled"),
        "action": action,
        "protocol_text": proto_text,
        "protocol_negated": proto_negated,
        "source": source,
        "destination": destination,
        "connection_states": conn_states if isinstance(conn_states, list) else None,
        "ipsec_filter": rule.get("ipsecFilter"),
        "schedule_text": _decode_schedule(rule.get("schedule")),
        "logging_enabled": rule.get("loggingEnabled"),
        "report_flow_enabled": rule.get("reportFlowEnabled"),
        "index": rule.get("index"),
        "origin": origin,
        "warnings": warnings,
        "dangers": source["dangers"] + destination["dangers"],
        "extra_fields": extra_fields,
    }


def _compute_policy_diff(
    before: dict[str, Any] | None,
    after: dict[str, Any] | None,
    labels: UniFiDisplayLabels,
) -> dict[str, Any]:
    if before is None or after is None:
        return {"changed": [], "unchanged_count": 0, "omitted_readonly": [], "extra_changed_keys": []}

    readonly_present = sorted(key for key in _READONLY_POLICY_KEYS if key in before or key in after)
    all_keys = [key for key in _POLICY_FIELD_ORDER if key in before or key in after]
    extra_keys = sorted(
        key
        for key in (set(before) | set(after))
        if key not in _POLICY_FIELD_ORDER and key not in _READONLY_POLICY_KEYS
    )
    all_keys.extend(extra_keys)

    changed: list[dict[str, Any]] = []
    extra_changed_keys: list[str] = []
    unchanged_count = 0

    for key in all_keys:
        in_before = key in before
        in_after = key in after
        b_val = before.get(key)
        a_val = after.get(key)
        b_norm = _normalize_for_diff(b_val) if in_before else _MISSING
        a_norm = _normalize_for_diff(a_val) if in_after else _MISSING
        if b_norm == a_norm:
            unchanged_count += 1
            continue
        if key in extra_keys:
            extra_changed_keys.append(key)
        changed.append(
            {
                "field": key,
                "label": _POLICY_FIELD_LABELS.get(key, key),
                "before_text": _format_policy_field_value(key, b_val, labels) if in_before else "— (absent)",
                "after_text": _format_policy_field_value(key, a_val, labels) if in_after else "— (removed)",
                "is_activation": key == "enabled" and b_val is False and a_val is True,
                "is_deactivation": key == "enabled" and b_val is True and a_val is False,
                "is_extra": key in extra_keys,
            }
        )

    return {
        "changed": changed,
        "unchanged_count": unchanged_count,
        "omitted_readonly": readonly_present,
        "extra_changed_keys": extra_changed_keys,
    }


_MISSING = object()


def _lis_members(before_list: list[str], after_list: list[str]) -> set[str]:
    """Return elements that belong to a Longest Increasing Subsequence (O(N log N)).

    Only elements common to both lists are considered. Elements outside this
    set form a minimal set of items that must be moved to reach *after_list*.
    """
    pos_in_before = {item: idx for idx, item in enumerate(before_list)}
    seq: list[tuple[int, str]] = [(pos_in_before[item], item) for item in after_list if item in pos_in_before]
    if not seq:
        return set()

    tails: list[int] = []
    tail_indices: list[int] = []
    prev: list[int] = [-1] * len(seq)

    for i, (val, _) in enumerate(seq):
        idx = bisect.bisect_left(tails, val)
        if idx == len(tails):
            tails.append(val)
            tail_indices.append(i)
        else:
            tails[idx] = val
            tail_indices[idx] = i
        if idx > 0:
            prev[i] = tail_indices[idx - 1]

    keep: set[str] = set()
    cur = tail_indices[-1]
    while cur != -1:
        keep.add(seq[cur][1])
        cur = prev[cur]
    return keep


def _compute_reorder_diff(before_order: Mapping[str, Any], after_order: Mapping[str, Any]) -> dict[str, Any]:
    b_before = [str(x) for x in before_order.get("beforeSystemDefined", [])]
    b_after = [str(x) for x in before_order.get("afterSystemDefined", [])]
    a_before = [str(x) for x in after_order.get("beforeSystemDefined", [])]
    a_after = [str(x) for x in after_order.get("afterSystemDefined", [])]

    before_map: dict[str, tuple[str, int]] = {}
    for idx, pid in enumerate(b_before, 1):
        before_map[pid] = ("beforeSystemDefined", idx)
    for idx, pid in enumerate(b_after, 1):
        before_map[pid] = ("afterSystemDefined", idx)

    after_map: dict[str, tuple[str, int]] = {}
    for idx, pid in enumerate(a_before, 1):
        after_map[pid] = ("beforeSystemDefined", idx)
    for idx, pid in enumerate(a_after, 1):
        after_map[pid] = ("afterSystemDefined", idx)

    # LIS inside each section among items staying in the same section.
    common_before_b = [pid for pid in b_before if pid in set(a_before)]
    common_before_a = [pid for pid in a_before if pid in set(b_before)]
    stay_before = _lis_members(common_before_b, common_before_a)

    common_after_b = [pid for pid in b_after if pid in set(a_after)]
    common_after_a = [pid for pid in a_after if pid in set(b_after)]
    stay_after = _lis_members(common_after_b, common_after_a)

    moved_ids: set[str] = set()
    moved: list[dict[str, Any]] = []
    for section_name, section_items in (
        ("beforeSystemDefined", a_before),
        ("afterSystemDefined", a_after),
    ):
        stay = stay_before if section_name == "beforeSystemDefined" else stay_after
        for a_idx, pid in enumerate(section_items, 1):
            b_sec, b_idx = before_map.get(pid, (None, None))
            cross_section = b_sec != section_name
            if cross_section or pid not in stay:
                moved_ids.add(pid)
                delta = None if (cross_section or b_idx is None) else (a_idx - b_idx)
                moved.append(
                    {
                        "policy_id": pid,
                        "short_id": _short_id(pid),
                        "before_section": b_sec,
                        "before_index": b_idx,
                        "after_section": section_name,
                        "after_index": a_idx,
                        "delta": delta,
                        "cross_section": cross_section,
                    }
                )

    def annotate(items: list[str], section_name: str, is_after: bool) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for idx, pid in enumerate(items, 1):
            other_sec, other_idx = (before_map if is_after else after_map).get(pid, (None, None))
            rows.append(
                {
                    "policy_id": pid,
                    "short_id": _short_id(pid),
                    "index": idx,
                    "section": section_name,
                    "moved": pid in moved_ids,
                    "before_section": before_map.get(pid, (None, None))[0],
                    "before_index": before_map.get(pid, (None, None))[1],
                    "other_section": other_sec,
                    "other_index": other_idx,
                }
            )
        return rows

    return {
        "moved": moved,
        "moved_count": len(moved),
        "total_count": len(a_before) + len(a_after),
        "before_system_defined_before": annotate(b_before, "beforeSystemDefined", False),
        "after_system_defined_before": annotate(b_after, "afterSystemDefined", False),
        "before_system_defined_after": annotate(a_before, "beforeSystemDefined", True),
        "after_system_defined_after": annotate(a_after, "afterSystemDefined", True),
    }


def _normalized_items(items: list[Any], list_type: str) -> dict[str, Any]:
    """Map each canonical entry key to its canonical entry. Equal spellings share one key."""
    normalized = [_normalize_traffic_item(item, list_type) for item in items]
    return {_compact_json(item): item for item in normalized}


def _item_texts(items: list[Any]) -> list[str]:
    return [_format_traffic_item(item) for item in _widest_first(items)]


def _compute_traffic_list_view(
    operation: str,
    before: dict[str, Any] | None,
    after: dict[str, Any] | None,
) -> dict[str, Any]:
    ref_body = after if after is not None else before
    list_type = str(ref_body.get("type", "")) if isinstance(ref_body, dict) else ""
    before_name = before.get("name") if isinstance(before, dict) else None
    after_name = after.get("name") if isinstance(after, dict) else None
    name_changed = before_name is not None and after_name is not None and before_name != after_name

    before_raw = before.get("items", []) if isinstance(before, dict) and isinstance(before.get("items"), list) else []
    after_raw = after.get("items", []) if isinstance(after, dict) and isinstance(after.get("items"), list) else []

    before_norm = _normalized_items(before_raw, list_type)
    after_norm = _normalized_items(after_raw, list_type)
    added = [item for key, item in after_norm.items() if key not in before_norm]
    removed = [item for key, item in before_norm.items() if key not in after_norm]
    unchanged = [item for key, item in after_norm.items() if key in before_norm]
    if operation == "traffic_list_create":
        listed = added
    elif operation == "traffic_list_delete":
        listed = removed
    else:
        listed = []

    added_breadth = _breadth_findings(added)
    dangers = [f"Added entries match {text}." for text in added_breadth]
    # The approval binds the complete resulting list, so report its size even when it was broad before.
    dangers += [
        f"After this change, the list matches {text}."
        for text in _breadth_findings(after_raw)
        if text not in added_breadth
    ]
    dangers += [f"Removed entries match {text}." for text in _breadth_findings(removed)]

    return {
        "list_type": list_type,
        "before_name": before_name,
        "after_name": after_name,
        "name_changed": name_changed,
        "before_count": len(before_norm),
        "after_count": len(after_norm),
        "added": _item_texts(added),
        "removed": _item_texts(removed),
        "unchanged": _item_texts(unchanged),
        "unchanged_count": len(unchanged),
        "items": _item_texts(listed),
        "dangers": dangers,
    }


def _unifi_execution_view(
    row: Mapping[str, Any], now: int, *, grant_ttl_seconds: int
) -> tuple[str, Any]:
    result = json.loads(row["result"]) if row["result"] else None
    execution = "not_executed"
    if row["claimed_at"] is not None:
        deadline = min(row["expires_at"], row["claimed_at"] + grant_ttl_seconds)
        execution = "executing" if now < deadline else "uncertain"
    if result is not None:
        execution = result["state"]
    return execution, result


def _zone_pair_refs(
    target: Mapping[str, Any], labels: UniFiDisplayLabels
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    site_id = str(target.get("site_id", "")) or None
    src_id = str(target.get("source_zone", "")) or None
    dst_id = str(target.get("destination_zone", "")) or None
    return (
        _format_ref(site_id, labels.site_label(site_id)),
        _format_ref(src_id, labels.zone_label(src_id)),
        _format_ref(dst_id, labels.zone_label(dst_id)),
    )


def build_unifi_approval_view(
    *,
    request_id: str,
    proposal: Mapping[str, Any],
    row: Mapping[str, Any],
    status: str,
    execution_state: str,
    result: dict[str, Any] | None,
    ineligible_reason: str | None,
    labels: UniFiDisplayLabels,
    now: int,
    request_ttl_seconds: int,
) -> tuple[dict[str, Any], dict[str, Any], str, str]:
    """Build the structured view model and logically ordered raw details for UniFi."""
    operation = str(proposal["operation"])
    reason = str(proposal["reason"])
    callouts: list[dict[str, str]] = []
    if ineligible_reason:
        callouts.append({"level": "danger", "text": ineligible_reason})

    # Build ordered raw details (NOT alphabetically sorted) for backward compat + raw drawer.
    ordered_details: dict[str, Any] = {
        "action": operation,
        "reason": reason,
    }
    raw_sections: list[dict[str, str]] = []

    created_at = (
        row["created_at"]
        if "created_at" in row.keys() and row["created_at"] is not None
        else max(0, row["expires_at"] - request_ttl_seconds)
    )
    base_view: dict[str, Any] = {
        "provider": "unifi",
        "operation": operation,
        "status": status,
        "ineligible_reason": ineligible_reason,
        "execution_state": execution_state,
        "result": result,
        "execution_note": None,
        "approved_by": row["approved_by"],
        "created_at": created_at,
        "expires_at": row["expires_at"],
        "request_id": request_id,
        "mtls_identity": row["requester"],
        "digest": row["digest"],
        "requester_context": {"reason": reason},
        "callouts": callouts,
        "raw_sections": raw_sections,
        "now": now,
    }

    if operation == "reorder":
        page_title = "UniFi firewall policy reorder"
        page_heading = "UniFi firewall policy reorder"
        target = proposal["target"]
        site_ref, src_ref, dst_ref = _zone_pair_refs(target, labels)
        reorder = _compute_reorder_diff(proposal["order"], proposal["after_order"])
        ordered_details.update(
            {
                "target": _compact_json(target),
                "ordering": _compact_json(proposal["order"]),
                "after_ordering": _compact_json(proposal["after_order"]),
                "mtls_identity": row["requester"],
                "digest": row["digest"],
            }
        )
        if ineligible_reason:
            ordered_details["effect"] = ineligible_reason
        raw_sections.extend(
            [
                {"title": "Target", "content": _pretty_json(target)},
                {"title": "Current ordering", "content": _pretty_json(proposal["order"])},
                {"title": "Proposed ordering", "content": _pretty_json(proposal["after_order"])},
            ]
        )
        base_view.update(
            {
                "kind": "unifi_reorder",
                "severity": "warning",
                "title": f"{reorder['moved_count']} {'policy' if reorder['moved_count'] == 1 else 'policies'} moved",
                "subtitle": f"{src_ref['display']} → {dst_ref['display']} · {reorder['total_count']} total rules",
                "verification": {
                    "mtls_identity": row["requester"],
                    "request_id": request_id,
                    "digest": row["digest"],
                    "site": site_ref,
                    "source_zone": src_ref,
                    "destination_zone": dst_ref,
                },
                "reorder": reorder,
            }
        )
        return base_view, ordered_details, page_title, page_heading

    if operation in _TRAFFIC_LIST_OPS:
        page_title = "UniFi traffic list approval"
        page_heading = "UniFi traffic list approval"
        site_id = str(proposal["site_id"])
        site_ref = _format_ref(site_id, labels.site_label(site_id))
        list_id = proposal.get("list_id")
        before = proposal.get("before")
        after = proposal.get("after")
        tlist = _compute_traffic_list_view(operation, before, after)

        for danger in tlist["dangers"]:
            callouts.append({"level": "danger", "text": danger})
        callouts.append({"level": "warning", "text": _TRAFFIC_LIST_BLAST_RADIUS})
        if operation == "traffic_list_delete":
            callouts.append(
                {"level": "danger", "text": "Destructive action — this traffic matching list will be removed."}
            )
            severity = "danger"
        elif operation == "traffic_list_update":
            severity = "warning"
        else:
            severity = "info"

        ordered_details.update(
            {
                "site_id": site_id,
                "list_id": list_id,
                "effect": ineligible_reason if ineligible_reason else _TRAFFIC_LIST_BLAST_RADIUS,
                "before": _compact_json(before),
                "after": _compact_json(after),
                "mtls_identity": row["requester"],
                "digest": row["digest"],
            }
        )
        raw_sections.extend(
            [
                {"title": "Before", "content": _pretty_json(before)},
                {"title": "After", "content": _pretty_json(after)},
            ]
        )
        display_name = tlist["after_name"] or tlist["before_name"] or _short_id(list_id)
        base_view.update(
            {
                "kind": "unifi_traffic_list",
                "severity": severity,
                "title": str(display_name),
                "subtitle": f"{tlist['list_type']} · Site: {site_ref['display']}",
                "verification": {
                    "mtls_identity": row["requester"],
                    "request_id": request_id,
                    "digest": row["digest"],
                    "site": site_ref,
                    "list_id": list_id,
                },
                "traffic_list": tlist,
            }
        )
        return base_view, ordered_details, page_title, page_heading

    # Policy create / update / delete
    page_title = "UniFi firewall policy approval"
    page_heading = "UniFi firewall policy approval"
    target = proposal["target"]
    site_ref, src_ref, dst_ref = _zone_pair_refs(target, labels)
    policy_id = proposal.get("policy_id")
    before = proposal.get("before")
    after = proposal.get("after")
    effective_rule = after if after is not None else before
    rule_summary = _decode_rule_summary(effective_rule, labels) if isinstance(effective_rule, dict) else None
    diff = _compute_policy_diff(before, after, labels)
    position = _policy_position(proposal.get("order"), str(policy_id) if policy_id else None)

    severity = "info"
    if operation == "create":
        callouts.append(
            {
                "level": "info",
                "text": (
                    "Staged disabled — new firewall policies are created disabled "
                    "and will not enforce traffic until enabled."
                ),
            }
        )
        severity = "info"
    elif operation == "delete":
        callouts.append(
            {
                "level": "danger",
                "text": "Destructive action — this firewall policy will be permanently removed.",
            }
        )
        severity = "danger"
    elif operation == "update":
        if isinstance(before, dict) and isinstance(after, dict):
            if before.get("enabled") is False and after.get("enabled") is True:
                callouts.append(
                    {
                        "level": "warning",
                        "text": "Activating rule — approving this update enables the policy immediately.",
                    }
                )
                severity = "warning"
            elif before.get("enabled") is True and after.get("enabled") is False:
                callouts.append(
                    {
                        "level": "info",
                        "text": "Disabling rule — approving this update stops the policy from matching traffic.",
                    }
                )

    if rule_summary is not None:
        for danger in rule_summary["dangers"]:
            callouts.append({"level": "danger", "text": danger})
        for warning in rule_summary["warnings"]:
            callouts.append({"level": "warning", "text": warning})

    # For delete, index/origin exist on `before` (which is effective_rule);
    # for update, pull them from `before` so header displays #index · USER_DEFINED.
    rule_index = before.get("index") if isinstance(before, dict) else None
    rule_origin = (
        before.get("metadata", {}).get("origin")
        if isinstance(before, dict) and isinstance(before.get("metadata"), dict)
        else None
    )

    ordered_details.update(
        {
            "target": _compact_json(target),
            "policy_id": policy_id,
            "before": _compact_json(before),
            "after": _compact_json(after),
            "ordering": _compact_json(proposal["order"]),
            "mtls_identity": row["requester"],
            "digest": row["digest"],
        }
    )
    if ineligible_reason:
        ordered_details["effect"] = ineligible_reason

    raw_sections.extend(
        [
            {"title": "Target", "content": _pretty_json(target)},
            {"title": "Before", "content": _pretty_json(before)},
            {"title": "After", "content": _pretty_json(after)},
            {"title": "Current ordering", "content": _pretty_json(proposal["order"])},
        ]
    )

    rule_name = (rule_summary.get("name") if rule_summary else None) or _short_id(policy_id)
    subtitle_parts: list[str] = []
    if rule_index is not None:
        subtitle_parts.append(f"#{rule_index}")
    if rule_origin:
        subtitle_parts.append(str(rule_origin))
    if policy_id:
        subtitle_parts.append(_short_id(str(policy_id)))
    base_view.update(
        {
            "kind": "unifi_policy",
            "severity": severity,
            "title": str(rule_name),
            "subtitle": (
                " · ".join(subtitle_parts) if subtitle_parts else f"{src_ref['display']} → {dst_ref['display']}"
            ),
            "verification": {
                "mtls_identity": row["requester"],
                "request_id": request_id,
                "digest": row["digest"],
                "site": site_ref,
                "source_zone": src_ref,
                "destination_zone": dst_ref,
                "policy_id": policy_id,
            },
            "rule": rule_summary,
            "diff": diff,
            "position": position,
            "ordering_preview": {
                "before_count": position["before_count"],
                "after_count": position["after_count"],
                "before_system_defined": position.get("before_system_defined", []),
                "after_system_defined": position.get("after_system_defined", []),
                "highlight_id": str(policy_id) if policy_id else None,
            },
        }
    )
    return base_view, ordered_details, page_title, page_heading


def build_pve_approval_view(
    *,
    request_id: str,
    req: Mapping[str, Any],
    snapshot_retention_days: int,
    pve_labels: PveDisplayLabels,
    now: int,
    grant_ttl_seconds: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build the structured view model and raw details for a PVE operation approval."""
    action = str(req["action"])
    ct_id = int(req["ct_id"])
    ct_label = pve_labels.ct_label(ct_id)
    ct_display = f"CT {ct_id} ({ct_label})" if ct_label else f"CT {ct_id}"
    severity = _PVE_SEVERITY.get(action, "warning")

    callouts: list[dict[str, str]] = []
    effect_text: str | None = None
    if action == "ct.snapshot_prune":
        effect_text = f"removes broker-* snapshots older than {snapshot_retention_days} days"
        callouts.append({"level": "danger", "text": f"Retention policy: {effect_text}."})
    elif action == "ct.stop":
        callouts.append(
            {"level": "danger", "text": "Stops the container immediately without a graceful guest shutdown."}
        )

    created_at = (
        req["created_at"]
        if "created_at" in req.keys() and req["created_at"] is not None
        else max(0, int(req["expires_at"]) - grant_ttl_seconds)
    )

    ordered_details: dict[str, Any] = {
        "action": action,
        "ct_id": ct_id,
        "reason": req["reason"],
        "requester": req["requester"],
        "self_reported_hostname": req["self_reported_hostname"],
        "mtls_identity": req["mtls_identity"],
        "observed_source_ip": req["observed_source_ip"],
        "ssh_fingerprint": req["ssh_fingerprint"],
        "digest": req["digest"],
        "expires_at": req["expires_at"],
    }
    if effect_text is not None:
        ordered_details["effect"] = effect_text

    raw_canonical_str = req["canonical"] if "canonical" in req.keys() else "{}"
    try:
        canonical_pretty = _pretty_json(json.loads(raw_canonical_str))
    except (TypeError, ValueError):
        canonical_pretty = str(raw_canonical_str)

    view: dict[str, Any] = {
        "kind": "pve_operation",
        "provider": "pve",
        "operation": action,
        "severity": severity,
        "title": ct_display,
        "subtitle": f"{action} · Request {_short_id(request_id)}",
        "status": str(req["status"]),
        "ineligible_reason": None,
        "execution_state": None,
        "result": None,
        "execution_note": _PVE_EXECUTION_NOTE,
        "approved_by": req["approved_by"],
        "certificate_fetched": bool(req["certificate_fetched"]),
        "created_at": created_at,
        "expires_at": int(req["expires_at"]),
        "request_id": request_id,
        "mtls_identity": req["mtls_identity"],
        "digest": req["digest"],
        "callouts": callouts,
        "requester_context": {
            "reason": req["reason"],
            "requester": req["requester"],
            "self_reported_hostname": req["self_reported_hostname"],
        },
        "verification": {
            "mtls_identity": req["mtls_identity"],
            "observed_source_ip": req["observed_source_ip"],
            "ssh_fingerprint": req["ssh_fingerprint"],
            "request_id": request_id,
            "digest": req["digest"],
            "ct_id": ct_id,
            "ct_label": ct_label,
        },
        "raw_sections": [{"title": "Canonical request", "content": canonical_pretty}],
        "now": now,
    }
    return view, ordered_details


def build_pve_history_item(
    row: Mapping[str, Any],
    pve_labels: PveDisplayLabels,
    now: int,
    *,
    grant_ttl_seconds: int,
) -> dict[str, Any]:
    """Build a unified history row for one PVE request without mutating storage."""
    status = str(row["status"])
    expires_at = int(row["expires_at"])
    cert_fetched = bool(row["certificate_fetched"])
    if expires_at < now and (status == "pending" or (status == "approved" and not cert_fetched)):
        status = "expired"
    ct_id = int(row["ct_id"])
    ct_label = pve_labels.ct_label(ct_id)
    action = str(row["action"])
    request_id = str(row["request_id"])
    created_at = (
        int(row["created_at"])
        if "created_at" in row.keys() and row["created_at"] is not None
        else max(0, expires_at - grant_ttl_seconds)
    )
    target_text = f"CT {ct_id} ({ct_label})" if ct_label else f"CT {ct_id}"
    return {
        "request_id": request_id,
        "provider": "pve",
        "operation": action,
        "severity": _PVE_SEVERITY.get(action, "warning"),
        "title": target_text,
        "subtitle": str(row["reason"]),
        "reason": str(row["reason"]),
        "requester": str(row["mtls_identity"]),
        "status": status,
        "approved_by": row["approved_by"],
        "execution_state": None,
        "execution_code": None,
        "certificate_fetched": cert_fetched,
        "created_at": created_at,
        "expires_at": expires_at,
        "approval_url": f"/v1/broker/requests/{request_id}/approval",
        "search_text": " ".join(
            part
            for part in (
                request_id,
                "pve",
                action,
                f"ct {ct_id}",
                str(ct_id),
                ct_label or "",
                str(row["reason"]),
                str(row["mtls_identity"]),
                str(row["requester"]),
                str(row["approved_by"] or ""),
            )
            if part
        ).lower(),
    }


def _unifi_change_snippet(proposal: Mapping[str, Any], labels: UniFiDisplayLabels) -> tuple[str, str, str, str]:
    """Return (severity, title, subtitle, search_extra) for a UniFi proposal."""
    operation = str(proposal.get("operation", "unknown"))
    if operation == "reorder":
        target = proposal.get("target") if isinstance(proposal.get("target"), dict) else {}
        site_ref, src_ref, dst_ref = _zone_pair_refs(target, labels)
        diff = _compute_reorder_diff(proposal.get("order", {}), proposal.get("after_order", {}))
        count = diff["moved_count"]
        title = f"{src_ref['display']} → {dst_ref['display']}"
        subtitle = f"{count} {'policy' if count == 1 else 'policies'} moved"
        moved_ids = " ".join(item["policy_id"] for item in diff["moved"])
        extra = " ".join(
            part
            for part in (
                src_ref["label"] or "",
                dst_ref["label"] or "",
                site_ref["id"] or "",
                src_ref["id"] or "",
                dst_ref["id"] or "",
                moved_ids,
            )
            if part
        )
        return "warning", title, subtitle, extra

    if operation in _TRAFFIC_LIST_OPS:
        site_id = str(proposal.get("site_id", ""))
        list_id = str(proposal.get("list_id") or "")
        site_ref = _format_ref(site_id, labels.site_label(site_id))
        tlist = _compute_traffic_list_view(operation, proposal.get("before"), proposal.get("after"))
        name = tlist["after_name"] or tlist["before_name"] or _short_id(proposal.get("list_id"))
        if operation == "traffic_list_create":
            snippet = f"{tlist['list_type']} · +{tlist['after_count']} items (site-wide)"
            severity = "info"
        elif operation == "traffic_list_delete":
            snippet = f"{tlist['list_type']} · delete {tlist['before_count']} items (site-wide)"
            severity = "danger"
        else:
            parts = [tlist["list_type"]]
            if tlist["name_changed"]:
                parts.append("renamed")
            added = len(tlist["added"])
            removed = len(tlist["removed"])
            parts.append(f"+{added} / -{removed} items")
            parts.append("site-wide")
            snippet = " · ".join(parts)
            severity = "warning"
        extra = " ".join(part for part in (site_ref["label"] or "", site_id, list_id, tlist["list_type"]) if part)
        return severity, str(name), snippet, extra

    target = proposal.get("target") if isinstance(proposal.get("target"), dict) else {}
    site_ref, src_ref, dst_ref = _zone_pair_refs(target, labels)
    policy_id = str(proposal.get("policy_id") or "")
    before = proposal.get("before") if isinstance(proposal.get("before"), dict) else None
    after = proposal.get("after") if isinstance(proposal.get("after"), dict) else None
    effective = after if after is not None else (before or {})
    rule_name = str(effective.get("name") or _short_id(proposal.get("policy_id")))
    zone_flow = f"{src_ref['label'] or src_ref['short_id']} → {dst_ref['label'] or dst_ref['short_id']}"
    policy_extra = " ".join(
        part
        for part in (
            src_ref["label"] or "",
            dst_ref["label"] or "",
            site_ref["id"] or "",
            src_ref["id"] or "",
            dst_ref["id"] or "",
            policy_id,
        )
        if part
    )

    if operation == "create":
        return "info", rule_name, f"{zone_flow} · staged disabled", policy_extra
    if operation == "delete":
        return "danger", rule_name, f"{zone_flow} · delete policy", policy_extra

    diff = _compute_policy_diff(before, after, labels)
    changed = diff["changed"]
    severity = "info"
    if any(item["is_activation"] for item in changed):
        severity = "warning"
    if len(changed) == 1:
        item = changed[0]
        change_text = f"{item['field']}: {item['before_text']} → {item['after_text']}"
    elif changed:
        names = ", ".join(item["field"] for item in changed[:3])
        if len(changed) > 3:
            names += f" +{len(changed) - 3}"
        change_text = f"{len(changed)} changes: {names}"
    else:
        change_text = "no write-field diff"
    return severity, rule_name, f"{zone_flow} · {change_text}", policy_extra


def build_unifi_history_item(
    row: Mapping[str, Any],
    labels: UniFiDisplayLabels,
    now: int,
    *,
    request_ttl_seconds: int,
    grant_ttl_seconds: int,
) -> dict[str, Any]:
    """Build a unified history row for one UniFi request without mutating storage."""
    request_id = str(row["request_id"])
    expires_at = int(row["expires_at"])
    status = str(row["status"])
    if row["claimed_at"] is None and status in ("pending", "approved") and now >= expires_at:
        status = "expired"
    created_at = (
        int(row["created_at"])
        if "created_at" in row.keys() and row["created_at"] is not None
        else max(0, expires_at - request_ttl_seconds)
    )
    execution_state, result = _unifi_execution_view(row, now, grant_ttl_seconds=grant_ttl_seconds)
    execution_code = result.get("code") if isinstance(result, dict) else None

    try:
        proposal = json.loads(row["proposal"])
        if not isinstance(proposal, dict):
            proposal = {}
    except (TypeError, ValueError):
        proposal = {}

    operation = str(proposal.get("operation", "unknown"))
    reason = str(proposal.get("reason", ""))
    severity, title, subtitle, search_extra = _unifi_change_snippet(proposal, labels)

    return {
        "request_id": request_id,
        "provider": "unifi",
        "operation": operation,
        "severity": severity,
        "title": title,
        "subtitle": subtitle,
        "reason": reason,
        "requester": str(row["requester"]),
        "status": status,
        "approved_by": row["approved_by"],
        "execution_state": execution_state,
        "execution_code": execution_code,
        "certificate_fetched": None,
        "created_at": created_at,
        "expires_at": expires_at,
        "approval_url": f"/v1/unifi/requests/{request_id}/approval",
        "search_text": " ".join(
            part
            for part in (
                request_id,
                "unifi",
                operation,
                title,
                subtitle,
                reason,
                search_extra,
                str(row["requester"]),
                str(row["approved_by"] or ""),
                str(execution_code or ""),
            )
            if part
        ).lower(),
    }


def summarize_unifi_notification(proposal: Mapping[str, Any], labels: UniFiDisplayLabels) -> tuple[str, str]:
    """Return (target_summary, change_summary) for a UniFi Discord notification."""
    operation = str(proposal.get("operation", "unknown"))
    if operation == "reorder":
        target = proposal.get("target") if isinstance(proposal.get("target"), dict) else {}
        _, src_ref, dst_ref = _zone_pair_refs(target, labels)
        diff = _compute_reorder_diff(proposal.get("order", {}), proposal.get("after_order", {}))
        moved = diff["moved_count"]
        target_summary = f"{src_ref['label'] or src_ref['short_id']} -> {dst_ref['label'] or dst_ref['short_id']}"
        return target_summary, f"{moved} {'policy' if moved == 1 else 'policies'} moved"

    if operation in _TRAFFIC_LIST_OPS:
        site_id = str(proposal.get("site_id", ""))
        site_ref = _format_ref(site_id, labels.site_label(site_id))
        tlist = _compute_traffic_list_view(operation, proposal.get("before"), proposal.get("after"))
        name = tlist["after_name"] or tlist["before_name"] or _short_id(proposal.get("list_id"))
        target_summary = f"Site {site_ref['label'] or site_ref['short_id']} (site-wide)"
        if operation == "traffic_list_create":
            return target_summary, f"Create {tlist['list_type']} list {name} ({tlist['after_count']} items)"
        if operation == "traffic_list_delete":
            return target_summary, f"Delete {tlist['list_type']} list {name}"
        added = len(tlist["added"])
        removed = len(tlist["removed"])
        return target_summary, f"Update {tlist['list_type']} list {name} (+{added} / -{removed})"

    target = proposal.get("target") if isinstance(proposal.get("target"), dict) else {}
    _, src_ref, dst_ref = _zone_pair_refs(target, labels)
    target_summary = f"{src_ref['label'] or src_ref['short_id']} -> {dst_ref['label'] or dst_ref['short_id']}"
    before = proposal.get("before") if isinstance(proposal.get("before"), dict) else None
    after = proposal.get("after") if isinstance(proposal.get("after"), dict) else None
    effective = after if after is not None else (before or {})
    rule_name = str(effective.get("name") or _short_id(proposal.get("policy_id")))

    if operation == "create":
        return target_summary, f"Create disabled rule {rule_name}"
    if operation == "delete":
        return target_summary, f"Delete rule {rule_name}"
    diff = _compute_policy_diff(before, after, labels)
    changed = diff["changed"]
    if len(changed) == 1:
        item = changed[0]
        return target_summary, f"{rule_name}: {item['field']} {item['before_text']} -> {item['after_text']}"
    if changed:
        fields = ", ".join(item["field"] for item in changed[:4])
        return target_summary, f"{rule_name}: {len(changed)} fields changed ({fields})"
    return target_summary, rule_name

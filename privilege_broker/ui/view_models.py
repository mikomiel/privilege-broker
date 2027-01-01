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
import unicodedata
from collections import Counter
from collections.abc import Callable, Mapping
from typing import Any

from ..core.pickup import hold_applies, pve_execution_state, pve_is_pull, pve_picked_up, pve_row_expired
from ..core.text import CUT_CODE_POINT, visible_text
from ..notifications import CHANGE_LIMIT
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
        "regions",
        "applicationIds",
        "applicationCategoryIds",
        "domains",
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


def pve_severity(action: str) -> str:
    """Return the severity that the pages show for a PVE action. It also decides about the hold."""
    return _PVE_SEVERITY.get(action, "warning")


_PVE_EXECUTION_NOTE = "Authorization only — broker does not observe PVE execution."
_PICKED_UP_NOTE = "The operation can already run. The broker does not observe the execution."
_WITHDRAWN_TEXT = "An operator withdrew the approval before the pickup."
_HELD_TEXT = "Approved, and on hold. Nobody can pick up the request yet, so a signed-in admin can still withdraw it."
_HOLD_NOTE = (
    "After the approval, the operation is on hold for {} seconds. Nobody can pick it up in that time, "
    "and a signed-in admin can still withdraw the approval."
)
# A pickup is not evidence of an execution, so each text says only what the broker knows.
_PVE_PICKUP_TEXTS = {
    "held": _HELD_TEXT,
    "waiting": "Approved. Waiting for the worker to fetch the certificate.",
    "picked_up": f"Approved. The worker fetched the certificate. {_PICKED_UP_NOTE}",
    "expired_unused": "The approval expired unused. The worker did not fetch the certificate in time.",
    "withdrawn": _WITHDRAWN_TEXT,
}
_PVE_PULL_PICKUP_TEXTS = {
    "held": _HELD_TEXT,
    "waiting": "Approved. Waiting for the executor to claim the request.",
    "picked_up": f"Approved. The executor claimed the request. {_PICKED_UP_NOTE}",
    "expired_unused": "The approval expired unused. The executor did not claim the request in time.",
    "withdrawn": _WITHDRAWN_TEXT,
}
# The colour of each claim of a worker. None is the colour of success, because the broker does not verify a claim.
_PVE_REPORT_LEVELS = {"succeeded": "neutral", "refused": "warn", "failed": "danger", "uncertain": "danger"}
_PVE_REPORT_NOTE = "reported by the worker, not verified"
_PVE_PULL_REPORT_NOTE = "reported by the executor"
_UNIFI_PICKUP_TEXTS = {
    "held": _HELD_TEXT,
    "waiting": "Approved. Waiting for the executor to claim the request.",
    "picked_up": "Approved. The executor claimed the request. The operation can already run. "
    "The Execution field shows the execution state.",
    "expired_unused": "The approval expired unused. The executor did not claim the request in time.",
    "withdrawn": _WITHDRAWN_TEXT,
}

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


_SPECIAL_CHARACTERS_NOTE = (
    "This request contains special characters that are normally invisible or change how text reads. "
    "The page shows each one as a code point, for example ⟦U+200B⟧."
)


def _visible(value: Any) -> Any:
    """Apply visible_text to every string in *value*, keys included."""
    if isinstance(value, str):
        return visible_text(value)
    if isinstance(value, dict):
        return {_visible(key): _visible(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_visible(item) for item in value]
    return value


def _without_ordinary_layout(reason: str) -> str:
    """Drop the special characters that an ordinary reason contains: line breaks, no-break spaces and emoji parts."""
    return "".join(
        char
        for before, char in zip(" " + reason, reason)
        if char not in "\n\u00a0\u202f" and not (char in "\ufe0f\u200d" and unicodedata.category(before) == "So")
    )


def _visible_page(
    view: dict[str, Any], details: dict[str, Any], request: Mapping[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Make the text of an approval page visible, with a callout when *request* needs one and for its hold."""
    # The raw sections are ASCII JSON, which already escapes these characters and has its own line breaks.
    page = {**_visible(view), "raw_sections": view["raw_sections"]}
    details = _visible(details)
    # A line break in the reason is ordinary layout, so show it as one.
    reason = str(request["reason"])
    page["requester_context"]["reason"] = details["reason"] = "\n".join(map(visible_text, reason.split("\n")))
    checked = {**request, "reason": _without_ordinary_layout(reason)}
    if _visible(checked) != checked:
        page["callouts"].append({"level": "warning", "text": _SPECIAL_CHARACTERS_NOTE})
    if view["hold_seconds"]:
        page["callouts"].append({"level": "info", "text": _HOLD_NOTE.format(view["hold_seconds"])})
    return page, details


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


_TEXT_LIMIT = 60
_PLAIN_TOKEN = re.compile(r"[A-Za-z0-9_.:/-]+")
_ITEM_KEYS = {
    "PORT_NUMBER": {"type", "value"},
    "PORT_NUMBER_RANGE": {"type", "start", "stop"},
    "IP_ADDRESS": {"type", "value"},
    "SUBNET": {"type", "value"},
    "IP_ADDRESS_RANGE": {"type", "start", "stop"},
}


def _token(value: Any) -> str:
    """Show a simple string as it is, and any other value as JSON, so that two values never look the same."""
    if isinstance(value, str) and _PLAIN_TOKEN.fullmatch(value):
        try:
            json.loads(value)
        except ValueError:
            return value
    return _compact_json(value)


def _clip(text: str, form: Callable[[str], str] = str, limit: int = _TEXT_LIMIT) -> str:
    """Clip a visible *text* so that *form* of it, which can be longer, is within *limit*. No code point is cut."""
    clipped, end = text, min(len(text), limit)
    while len(form(clipped)) > limit:
        end -= 1
        clipped = f"{CUT_CODE_POINT.sub('', text[:end])}…"
    return clipped


def _clip_pair(new: str, old: str, form: Callable[[str], str] = str) -> tuple[str, str]:
    """Clip two texts. When only the clipped part differs, start both at the word with the first difference."""
    if new != old and _clip(new, form) == _clip(old, form):
        first = next((i for i, (a, b) in enumerate(zip(new, old)) if a != b), min(len(new), len(old)))
        word = new.rfind(" ", 0, first) + 1
        # A very long word would hide the difference again.
        start = word if len(form(new[word:first])) < _TEXT_LIMIT // 2 else first
        # The first difference can be inside a code point.
        start -= len(cut[0]) if (cut := CUT_CODE_POINT.search(new[:start])) else 0
        new, old = f"…{new[start:]}", f"…{old[start:]}"
    return _clip(new, form), _clip(old, form)


def _quoted(text: str, form: Callable[[str], str] = str) -> str:
    """Quote a text of the requester for a notification, so that it cannot look like other text."""
    return json.dumps(_clip(visible_text(text), form), ensure_ascii=False)


def _tokens(values: list[Any]) -> str:
    return ", ".join(_token(value) for value in values) or "(empty list)"


_NOT_SET = "(not set)"
_Notes = list[tuple[str, str]]


def _key_text(key: str) -> str:
    """Show a plain ASCII key as it is, and any other key in quotes."""
    return key if key.isascii() and key.isidentifier() else _compact_json(key)


class _Fields:
    """Read an object and remember every key that the view does not render."""

    def __init__(self, value: dict[str, Any], path: str = "") -> None:
        self._value = value
        self._path = path
        self._left = set(value)
        self._children: list[_Fields] = []

    def take(self, key: str, kind: type) -> Any:
        """Return and consume a value of the exact type. Leave any other value for the notes."""
        value = self._value.get(key)
        if type(value) is not kind:
            return None
        self._left.discard(key)
        return value

    def child(self, key: str, *, optional: bool = False) -> _Fields | None:
        value = self.take(key, dict) if optional else self.require(key, dict)
        if value is None:
            return None
        fields = _Fields(value, f"{self._path}{key}.")
        self._children.append(fields)
        return fields

    def require(self, key: str, kind: type) -> Any:
        """Like take, but a missing key gets a note too."""
        if key not in self._value:
            self._left.add(key)
        return self.take(key, kind)

    def negated(self) -> bool:
        return self.require("matchOpposite", bool) is True

    def __contains__(self, key: str) -> bool:
        return key in self._value

    def optional_negation(self) -> tuple[bool, str]:
        """Return (negated, suffix) for a filter that can omit matchOpposite."""
        value = self.take("matchOpposite", bool)
        return value is True, " (not negated)" if value is False else ""

    def take_null(self, key: str) -> bool:
        """Consume an explicit null. Use this only where the API gives null a meaning."""
        if key not in self._value or self._value[key] is not None:
            return False
        self._left.discard(key)
        return True

    def leave(self, key: str) -> None:
        """Put a key in the notes, because the view cannot decode its value."""
        self._left.add(key)

    def notes(self) -> _Notes:
        """Return (path, raw value) for every key that no decoder consumed."""
        own = [
            # Quote an unusual key, so that a dot in a key cannot look like a nested path.
            (
                f"{self._path}{_key_text(key)}",
                _compact_json(self._value[key]) if key in self._value else _NOT_SET,
            )
            for key in sorted(self._left)
        ]
        return own + [note for child in self._children for note in child.notes()]


def _with_notes(text: str, notes: _Notes) -> str:
    return " · ".join([text, *(f"[{path or 'value'} = {raw}]" for path, raw in notes)])


def _format_traffic_item(item: Any) -> str:
    """Show an entry in short form only when that form is complete, otherwise as JSON."""
    if not isinstance(item, dict) or set(item) != _ITEM_KEYS.get(str(item.get("type"))):
        return _compact_json(item)
    if _traffic_item_span(item) is None:
        return _compact_json(item)
    # The zone index of an IPv6 address is free text.
    if any("%" in str(value) for value in item.values()):
        return _compact_json(item)
    item_type = item["type"]
    if item_type == "SUBNET" and "/" not in item["value"]:
        return _compact_json(item)
    if item_type == "PORT_NUMBER_RANGE":
        return f"{item['start']}–{item['stop']}"
    if item_type == "IP_ADDRESS_RANGE":
        return f"{item['start']} – {item['stop']}"
    return str(item["value"])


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
    text_keys = ("start", "stop") if item_type == "IP_ADDRESS_RANGE" else ("value",)
    if not all(isinstance(item.get(key), str) for key in text_keys):
        return None
    try:
        if item_type == "SUBNET":
            network = ipaddress.ip_network(item["value"], strict=False)
            return f"ipv{network.version}", int(network[0]), int(network[-1])
        if item_type == "IP_ADDRESS":
            start = stop = ipaddress.ip_address(item["value"])
        elif item_type == "IP_ADDRESS_RANGE":
            start = ipaddress.ip_address(item["start"])
            stop = ipaddress.ip_address(item["stop"])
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
    """Describe entries of unknown size, and each selector space where the entries together are very broad."""
    spans: dict[str, list[tuple[int, int]]] = {}
    for item in items:
        span = _traffic_item_span(item)
        if span is not None:
            spans.setdefault(span[0], []).append(span[1:])

    unknown = sum(_traffic_item_span(item) is None for item in items)
    findings = [f"a range of unknown size ({unknown} {'entry' if unknown == 1 else 'entries'})"] if unknown else []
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


def _decode_item_filter(fields: _Fields | None, items_type: str) -> tuple[str, bool, list[Any]]:
    """Decode an address or port filter. Return (text, negated, inline entries)."""
    if fields is None:
        return "(not decoded)", False, []
    negated = fields.negated()
    prefix = "EXCEPT " if negated else ""
    filter_type = fields.require("type", str)
    if filter_type == items_type and (items := fields.require("items", list)) is not None:
        text = ", ".join(_format_traffic_item(item) for item in _widest_first(items)) or "(empty list)"
        return f"{prefix}{text}", negated, items
    if filter_type == "TRAFFIC_MATCHING_LIST":
        if list_id := fields.require("trafficMatchingListId", str):
            return f"{prefix}List {_short_id(list_id)} ({_token(list_id)})", negated, []
        fields.leave("trafficMatchingListId")
    return f"{prefix}type {_token(filter_type)}", negated, []


# Selector type: (filter key, label, warning noun, ID key, whether the filter always has matchOpposite).
_ID_SELECTORS = {
    "NETWORK": ("networkFilter", "Networks", "network", "networkIds", True),
    "MAC_ADDRESS": ("macAddressFilter", "MAC", "MAC", "macAddresses", False),
    "VPN_SERVER": ("vpnServerFilter", "VPN servers", "VPN server", "vpnServerIds", True),
    "IPV6_IID": ("ipv6IidFilter", "IPv6 interface ID", "IPv6 interface ID", "ipv6Iid", True),
    "REGION": ("regionFilter", "Regions", "region", "regions", False),
    "SITE_TO_SITE_VPN_TUNNEL": (
        *("siteToSiteVpnTunnelFilter", "Site-to-site VPN tunnel", "site-to-site VPN tunnel"),
        *("siteToSiteVpnTunnelId", False),
    ),
    "APPLICATION": ("applicationFilter", "Applications", "application", "applicationIds", False),
    "APPLICATION_CATEGORY": (
        *("applicationCategoryFilter", "Application categories", "application category"),
        *("applicationCategoryIds", False),
    ),
    "DOMAIN": ("domainFilter", "Domains", "domain", "domains", False),
}
_SINGLE_ID_KEYS = ("ipv6Iid", "siteToSiteVpnTunnelId")
_MAC_LIMITED_SELECTORS = ("IP_ADDRESS", "NETWORK", "IPV6_IID")


def _decode_id_filter(traffic: _Fields, selector_type: str) -> tuple[str, bool]:
    """Decode the ID filter of a selector type. Return (text, negated)."""
    key, label, _, ids_key, has_negation = _ID_SELECTORS[selector_type]
    id_filter = traffic.child(key)
    if id_filter is None:
        return f"{label}: (not decoded)", False
    if selector_type == "DOMAIN" and id_filter.require("type", str) != "DOMAINS":
        id_filter.leave("type")
    negated, suffix = (id_filter.negated(), "") if has_negation else id_filter.optional_negation()
    if ids_key in _SINGLE_ID_KEYS:
        single = id_filter.require(ids_key, str)
        if not single:
            id_filter.leave(ids_key)
        ids = [single] if single else None
    else:
        ids = id_filter.require(ids_key, list)
    ids_text = "(not decoded)" if ids is None else _tokens(ids)
    return f"{label}: {'EXCEPT ' if negated else ''}{ids_text}{suffix}", negated


def _decode_traffic_side(side: Any, side_name: str, labels: UniFiDisplayLabels) -> dict[str, Any]:
    """Decode a policy source or destination selector into structured summary fields."""
    fields = _Fields(side if isinstance(side, dict) else {})
    zone_id = fields.take("zoneId", str)
    traffic = fields.child("trafficFilter", optional=True)
    warnings: list[str] = []
    dangers: list[str] = []
    target_text = "Any"
    port_text = "Any"
    target_negated = port_negated = False
    selector_type = "ANY"

    if traffic is not None:
        selector_type = traffic.require("type", str)
        if selector_type == "IP_ADDRESS":
            text, target_negated, items = _decode_item_filter(traffic.child("ipAddressFilter"), "IP_ADDRESSES")
            target_text = f"IP: {text}"
            dangers += _selector_breadth(f"{side_name} IP selector", items, negated=target_negated)
            noun = "IP"
        elif selector_type in _ID_SELECTORS:
            noun = _ID_SELECTORS[selector_type][2]
            target_text, target_negated = _decode_id_filter(traffic, selector_type)
        elif selector_type != "PORT":
            target_text = f"Selector type {_token(selector_type)}"
        if target_negated:
            warnings.append(f"{side_name} {noun} selector uses matchOpposite (EXCEPT / negated match)")
        # These selectors can also be limited to one MAC address. The object form is a fallback.
        if selector_type in _MAC_LIMITED_SELECTORS and "macAddressFilter" in traffic:
            mac_negated = False
            if traffic.take_null("macAddressFilter"):
                mac_text = "MAC: any (null)"
            elif mac := traffic.take("macAddressFilter", str):
                mac_text = f"MAC: {_token(mac)}"
            elif mac == "":
                mac_text = "MAC: (empty string)"
                traffic.leave("macAddressFilter")
            else:
                mac_text, mac_negated = _decode_id_filter(traffic, "MAC_ADDRESS")
                mac_text += " (object form)"
            target_text += f" · {mac_text}"
            if mac_negated:
                warnings.append(f"{side_name} MAC selector uses matchOpposite (EXCEPT / negated match)")

        port_filter = traffic.child("portFilter", optional=selector_type != "PORT")
        if port_filter is not None:
            port_text, port_negated, items = _decode_item_filter(port_filter, "PORTS")
            dangers += _selector_breadth(f"{side_name} port selector", items, negated=port_negated)
            if port_negated:
                warnings.append(f"{side_name} port selector uses matchOpposite (EXCEPT / negated match)")
        elif selector_type == "PORT":
            port_text = "(not decoded)"
        elif traffic.take_null("portFilter"):
            port_text = "Any (null)"

    notes = fields.notes() if isinstance(side, dict) else [("", _compact_json(side))]
    return {
        "zone": _format_ref(zone_id, labels.zone_label(zone_id)),
        "target_text": target_text,
        "port_text": port_text,
        "negated": target_negated or port_negated,
        "warnings": warnings,
        "dangers": dangers,
        "notes": notes,
        "selector_type": selector_type,
    }


_IP_VERSIONS = {"IPV4": "IPv4", "IPV6": "IPv6", "IPV4_AND_IPV6": "IPv4 & IPv6"}


def _decode_protocol_scope(scope: Any) -> tuple[str, bool, _Notes]:
    """Return (text, negated, notes). Every key that the text does not show is in the notes."""
    if not isinstance(scope, dict):
        return "Any", False, [("", _compact_json(scope))]
    fields = _Fields(scope)
    version = _IP_VERSIONS.get(fields.require("ipVersion", str))
    if version is None:
        version = "IP version (not decoded)"
        fields.leave("ipVersion")
    proto = fields.child("protocolFilter", optional=True)
    if proto is None:
        text = "(not decoded)" if "protocolFilter" in scope else "All protocols"
        if fields.take_null("protocolFilter"):
            text = "All protocols (null)"
        return f"{version} · {text}", False, fields.notes()

    filter_type = proto.require("type", str)
    negated, suffix = proto.optional_negation() if filter_type == "PRESET" else (proto.negated(), "")
    text = f"type {_token(filter_type)}"
    if filter_type in ("PRESET", "NAMED_PROTOCOL"):
        named = proto.child("preset" if filter_type == "PRESET" else "protocol")
        name = named.require("name", str) if named is not None else None
        text = "(not decoded)" if name is None else _token(name)
        if filter_type == "PRESET":
            text += " (preset)"
        elif named is not None and name in ("ICMP", "ICMPV6"):
            if named.take_null("typenameFilter"):
                text += " · all types (null)"
            elif icmp_type := named.take("typenameFilter", str):
                text += f" · type {_token(icmp_type)}"
            elif icmp_type == "":
                named.leave("typenameFilter")
    elif filter_type == "PROTOCOL_NUMBER":
        number = proto.require("protocolNumber", int)
        text = "Protocol (not decoded)" if number is None else f"Protocol #{number}"
    return f"{version} · {'EXCEPT ' if negated else ''}{text}{suffix}", negated, fields.notes()


def _decode_action(action: Any) -> dict[str, Any]:
    if not isinstance(action, dict):
        return {"type": "UNKNOWN", "summary": "(not decoded)", "notes": [("", _compact_json(action))]}
    fields = _Fields(action)
    action_type = fields.require("type", str)
    summary = _token(action_type)
    if action_type == "ALLOW":
        allow_return = fields.require("allowReturnTraffic", bool)
        summary += {
            True: " (return traffic allowed)",
            False: " (no return traffic)",
            None: " (return traffic not decoded)",
        }[allow_return]
    return {"type": action_type, "summary": summary, "notes": fields.notes()}


# The meaning that the API gives to an explicit null. A missing key has another text.
_NULL_MEANINGS = {
    "schedule": "Always (null)",
    "connectionStateFilter": "all states (null)",
    "ipsecFilter": "all traffic (null)",
}
_DAYS = ("MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY")
_SCHEDULE_PARTS = {
    "EVERY_DAY": ("Every day", False, ()),
    "EVERY_WEEK": ("Weekly", True, ()),
    "ONE_TIME_ONLY": ("Once on", False, ("date",)),
    "CUSTOM": ("Custom", True, ("startDate", "stopDate")),
}


def _decode_schedule(schedule: Any) -> tuple[str, _Notes]:
    """Return (text, notes). Every key that the text does not show is in the notes."""
    if schedule is None:
        return _NULL_MEANINGS["schedule"], []
    if not isinstance(schedule, dict):
        return "(not decoded)", [("", _compact_json(schedule))]
    fields = _Fields(schedule)
    mode = fields.require("mode", str)
    text, uses_days, date_keys = _SCHEDULE_PARTS.get(mode or "", (f"mode {_token(mode)}", False, ()))
    dates = [fields.require(key, str) for key in date_keys]
    if dates:
        text += " " + " to ".join("?" if date is None else _token(date) for date in dates)
    days = schedule.get("repeatOnDays")
    if uses_days and isinstance(days, list) and all(day in _DAYS for day in days):
        fields.take("repeatOnDays", list)
        text += f" ({', '.join(day[:3].title() for day in days) or 'no days'})"
    if mode in _SCHEDULE_PARTS and fields.take_null("timeFilter"):
        text += ", all day (null)"
    elif mode in _SCHEDULE_PARTS and (time_filter := fields.child("timeFilter", optional=True)) is not None:
        times = [time_filter.require(key, str) for key in ("startTime", "stopTime")]
        text += " " + "–".join("?" if time is None else _token(time) for time in times)
    return text, fields.notes()


def _format_policy_field_value(key: str, value: Any, labels: UniFiDisplayLabels) -> str:
    if value is None:
        return _NULL_MEANINGS.get(key, "— (unset)")
    if isinstance(value, bool):
        return "true" if value else "false"
    if key == "action":
        action = _decode_action(value)
        return _with_notes(action["summary"], action["notes"])
    if key == "ipProtocolScope":
        text, _, notes = _decode_protocol_scope(value)
        return _with_notes(text, notes)
    if key in ("source", "destination"):
        side = _decode_traffic_side(value, key.title(), labels)
        parts = [side["target_text"]]
        if side["port_text"] != "Any":
            parts.append(f"port {side['port_text']}")
        return _with_notes(" · ".join(parts), side["notes"])
    if key == "connectionStateFilter" and isinstance(value, list):
        return _tokens(value)
    if key == "schedule":
        return _with_notes(*_decode_schedule(value))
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


def _decode_rule_summary(
    rule: dict[str, Any], labels: UniFiDisplayLabels, *, proposed: bool, current: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Decode one rule. ``extra_fields`` holds the raw value of everything that has no other place in the view.

    The page shows the ID, index and metadata of an existing rule. In a *proposed*
    rule these read-only keys are unexpected, so they stay in ``extra_fields``.
    A key that repeats the value of the *current* rule changes nothing and gets no warning.
    """
    fields = _Fields(rule)
    if not proposed:
        fields.take("id", str)
        fields.take("index", int)
        if (metadata := fields.child("metadata", optional=True)) is not None:
            metadata.take("origin", str)
            metadata.take("configurable", bool)

    notes: _Notes = []

    def decoded(key: str, result: _Notes) -> None:
        # The decoder reported what it did not render, so the key itself is consumed.
        if key in rule:
            fields.take(key, type(rule[key]))
            notes.extend((f"{key}.{path}" if path else key, raw) for path, raw in result)
        else:
            notes.append((key, _NOT_SET))

    action = _decode_action(rule.get("action"))
    decoded("action", action["notes"])
    proto_text, proto_negated, proto_notes = _decode_protocol_scope(rule.get("ipProtocolScope"))
    decoded("ipProtocolScope", proto_notes)
    source = _decode_traffic_side(rule.get("source"), "Source", labels)
    decoded("source", source["notes"])
    destination = _decode_traffic_side(rule.get("destination"), "Destination", labels)
    decoded("destination", destination["notes"])
    schedule_text = "Always"
    if "schedule" in rule:
        schedule_text, schedule_notes = _decode_schedule(rule["schedule"])
        decoded("schedule", schedule_notes)

    warnings = source["warnings"] + destination["warnings"]
    if proto_negated:
        warnings.append("Protocol filter uses matchOpposite (EXCEPT / negated match)")
    nulls = {key: _NULL_MEANINGS[key] for key in ("connectionStateFilter", "ipsecFilter") if fields.take_null(key)}
    states = fields.take("connectionStateFilter", list)
    ipsec = fields.take("ipsecFilter", str)
    description = fields.take("description", str)
    null_description = fields.take_null("description")
    summary = {
        # An empty text is easy to miss, so it stays in extra_fields.
        "name": fields.take("name", str) if rule.get("name") else None,
        "description": description or None,
        # The page shows this note in another style, so that a description with the same text looks different.
        "description_note": "(empty string)" if description == "" else "(null)" if null_description else None,
        "enabled": fields.take("enabled", bool),
        "action": action,
        "protocol_text": proto_text,
        "protocol_negated": proto_negated,
        "source": source,
        "destination": destination,
        "connection_states": nulls.get("connectionStateFilter") if states is None else _tokens(states),
        "ipsec_filter": nulls.get("ipsecFilter") if ipsec is None else _token(ipsec),
        "schedule_text": schedule_text,
        "logging_enabled": fields.take("loggingEnabled", bool),
        "report_flow_enabled": fields.take("reportFlowEnabled", bool),
        "warnings": warnings,
        "dangers": source["dangers"] + destination["dangers"],
    }
    extra_fields = dict(sorted(notes + fields.notes()))
    unchanged = {
        key
        for key in _READONLY_POLICY_KEYS
        if current is not None and key in current and extra_fields.get(key) == _compact_json(current[key])
    }
    if undecoded := [key for key in extra_fields if key not in unchanged]:
        warnings.append(
            f"The rule summary does not decode: {', '.join(undecoded)}. Read the raw values under Other fields."
        )
    return {**summary, "extra_fields": extra_fields}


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
        if key not in _POLICY_FIELD_ORDER
        # The proposed rule normally omits the read-only keys. Show one that it sets to another value.
        and (
            key not in _READONLY_POLICY_KEYS
            or (key in after and _compact_json(after[key]) != _compact_json(before.get(key)))
        )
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
        # Compare JSON, because Python treats 0 and False as equal.
        b_norm = _compact_json(_normalize_for_diff({key: b_val})) if in_before else None
        a_norm = _compact_json(_normalize_for_diff({key: a_val})) if in_after else None
        if b_norm == a_norm:
            unchanged_count += 1
            continue
        if key in extra_keys:
            extra_changed_keys.append(key)
        before_text = _format_policy_field_value(key, b_val, labels) if in_before else "— (absent)"
        after_text = _format_policy_field_value(key, a_val, labels) if in_after else "— (removed)"
        if before_text == after_text:
            before_text = _compact_json(b_val) if in_before else before_text
            after_text = _compact_json(a_val) if in_after else after_text
        changed.append(
            {
                "field": key,
                "label": _POLICY_FIELD_LABELS.get(key, _key_text(key)),
                "before_text": before_text,
                "after_text": after_text,
                "is_activation": key == "enabled" and b_val is False and a_val is True,
                "is_deactivation": key == "enabled" and b_val is True and a_val is False,
                "is_extra": key in extra_keys,
            }
        )

    return {
        "changed": changed,
        "unchanged_count": unchanged_count,
        "omitted_readonly": [key for key in readonly_present if key not in extra_keys],
        "extra_changed_keys": extra_changed_keys,
    }


# Selector type -> its own filter key, from the API schema. Every selector type can also have a port filter.
_SELECTOR_FILTERS = {
    "IP_ADDRESS": "ipAddressFilter",
    "NETWORK": "networkFilter",
    "MAC_ADDRESS": "macAddressFilter",
    "VPN_SERVER": "vpnServerFilter",
    "IPV6_IID": "ipv6IidFilter",
    "REGION": "regionFilter",
    "SITE_TO_SITE_VPN_TUNNEL": "siteToSiteVpnTunnelFilter",
    "APPLICATION": "applicationFilter",
    "APPLICATION_CATEGORY": "applicationCategoryFilter",
    "DOMAIN": "domainFilter",
}
_KNOWN_FILTERS = {*_SELECTOR_FILTERS.values(), "portFilter"}
_FILTER_ENTRY_KEYS = (
    *("items", "trafficMatchingListId", "networkIds", "macAddresses", "vpnServerIds", "ipv6Iid", "regions"),
    *("siteToSiteVpnTunnelId", "applicationIds", "applicationCategoryIds", "domains"),
)


def _traffic_filter(rule: Mapping[str, Any], side: str) -> dict[str, Any]:
    traffic = rule[side].get("trafficFilter") if isinstance(rule.get(side), dict) else None
    return traffic if isinstance(traffic, dict) else {}


def _active_filters(traffic: Mapping[str, Any]) -> set[str]:
    """Return the known filters that the selector type uses and that have at least one entry."""
    selector_type = str(traffic.get("type"))
    keys = {"portFilter", _SELECTOR_FILTERS.get(selector_type, "portFilter")}
    active = {
        key
        for key in keys
        if isinstance(value := traffic.get(key), dict) and any(value.get(entry) for entry in _FILTER_ENTRY_KEYS)
    }
    if selector_type in _MAC_LIMITED_SELECTORS and traffic.get("macAddressFilter"):
        active.add("macAddressFilter")
    return active


def _removed_filter_keys(before: Any, after: Any) -> list[tuple[str, list[str], bool, bool]]:
    """Return (side, removed keys, filter added, filter remains) for each side that loses a filter."""
    found: list[tuple[str, list[str], bool, bool]] = []
    if not isinstance(before, dict) or not isinstance(after, dict):
        return found
    for side in ("source", "destination"):
        old, new = _traffic_filter(before, side), _traffic_filter(after, side)
        active = _active_filters(new)
        same_type = old.get("type") == new.get("type")
        removed = sorted(
            key
            for key, value in old.items()
            if key != "type"
            and value
            and key not in active
            and (key in _KNOWN_FILTERS or not new.get(key))
            and not (same_type and key in new and _compact_json(new[key]) == _compact_json(value))
        )
        if removed:
            found.append((side, removed, bool(active - set(old)), bool(active)))
    return found


def _removed_filters(before: Any, after: Any) -> list[dict[str, str]]:
    """Describe each side that loses a filter. A side with fewer filters can match more traffic."""
    found: list[dict[str, str]] = []
    for side, removed, added, remains in _removed_filter_keys(before, after):
        scope = ""
        if not remains:
            scope = " No known filter with entries remains."
            if isinstance(after.get(side), dict) and after[side].get("trafficFilter") is None:
                scope = f" The {side} then has no filter and matches any address and port in its zone."
        level = "warning" if added else "danger"
        keys = ", ".join(map(_key_text, removed))
        found.append({"level": level, "text": f"Removes from the {side}: {keys}.{scope}"})
    return found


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


def _split_items(items: list[Any], other: list[Any]) -> tuple[list[Any], list[Any]]:
    """Return the entries of *items* that *other* does not have, and those that it has. Repeated entries count."""
    left = Counter(_compact_json(item) for item in other)
    missing: list[Any] = []
    common: list[Any] = []
    for item in items:
        key = _compact_json(item)
        (common if left[key] else missing).append(item)
        left[key] -= left[key] > 0
    return missing, common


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

    before_norm = [_normalize_traffic_item(item, list_type) for item in before_raw]
    after_norm = [_normalize_traffic_item(item, list_type) for item in after_raw]
    added, unchanged = _split_items(after_norm, before_norm)
    removed, _ = _split_items(before_norm, after_norm)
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


def _compute_batch_order_preview(
    before_order: Mapping[str, Any],
    after_order: Mapping[str, Any] | None,
    created_refs: set[str],
    deleted_ids: set[str],
) -> dict[str, Any]:
    b_before = [str(x) for x in before_order.get("beforeSystemDefined", [])]
    b_after = [str(x) for x in before_order.get("afterSystemDefined", [])]

    def annotate_before(items: list[str], section_name: str, moved_ids: set[str]) -> list[dict[str, Any]]:
        return [
            {
                "policy_id": pid,
                "short_id": _short_id(pid),
                "index": idx,
                "section": section_name,
                "deleted": pid in deleted_ids,
                "created": False,
                "moved": pid in moved_ids,
            }
            for idx, pid in enumerate(items, 1)
        ]

    if after_order is None:
        return {
            "has_after_order": False,
            "before_count": len(b_before),
            "after_count": len(b_after),
            "moved": [],
            "moved_count": 0,
            "before_system_defined_before": annotate_before(b_before, "beforeSystemDefined", set()),
            "after_system_defined_before": annotate_before(b_after, "afterSystemDefined", set()),
            "before_system_defined_after": [],
            "after_system_defined_after": [],
        }

    a_before = [str(x) for x in after_order.get("beforeSystemDefined", [])]
    a_after = [str(x) for x in after_order.get("afterSystemDefined", [])]
    surviving_b_before = [pid for pid in b_before if pid not in deleted_ids]
    surviving_b_after = [pid for pid in b_after if pid not in deleted_ids]
    surviving_a_before = [pid for pid in a_before if pid not in created_refs]
    surviving_a_after = [pid for pid in a_after if pid not in created_refs]
    surviving_diff = _compute_reorder_diff(
        {"beforeSystemDefined": surviving_b_before, "afterSystemDefined": surviving_b_after},
        {"beforeSystemDefined": surviving_a_before, "afterSystemDefined": surviving_a_after},
    )
    moved_ids = {item["policy_id"] for item in surviving_diff["moved"]}

    def annotate_after(items: list[str], section_name: str) -> list[dict[str, Any]]:
        return [
            {
                "policy_id": pid,
                "short_id": pid if pid in created_refs else _short_id(pid),
                "index": idx,
                "section": section_name,
                "deleted": False,
                "created": pid in created_refs,
                "moved": pid in moved_ids,
            }
            for idx, pid in enumerate(items, 1)
        ]

    return {
        "has_after_order": True,
        "before_count": len(b_before),
        "after_count": len(b_after),
        "moved": surviving_diff["moved"],
        "moved_count": surviving_diff["moved_count"],
        "before_system_defined_before": annotate_before(b_before, "beforeSystemDefined", moved_ids),
        "after_system_defined_before": annotate_before(b_after, "afterSystemDefined", moved_ids),
        "before_system_defined_after": annotate_after(a_before, "beforeSystemDefined"),
        "after_system_defined_after": annotate_after(a_after, "afterSystemDefined"),
    }


def _batch_counts(steps: list[Any], after_order: Any) -> tuple[int, int, int, bool]:
    creates = sum(1 for step in steps if isinstance(step, Mapping) and step.get("op") == "create")
    updates = sum(1 for step in steps if isinstance(step, Mapping) and step.get("op") == "update")
    deletes = sum(1 for step in steps if isinstance(step, Mapping) and step.get("op") == "delete")
    return creates, updates, deletes, after_order is not None


def _batch_parts_text(creates: int, updates: int, deletes: int, has_reorder: bool) -> str:
    parts = [
        f"{count} {label}"
        for count, label in ((creates, "create"), (updates, "update"), (deletes, "delete"))
        if count > 0
    ]
    if has_reorder:
        parts.append("reorder")
    return ", ".join(parts) or "empty"


def _batch_has_activation(steps: list[Any]) -> bool:
    for step in steps:
        if not isinstance(step, Mapping) or step.get("op") != "update":
            continue
        before = step.get("before")
        after = step.get("after")
        if isinstance(before, Mapping) and isinstance(after, Mapping):
            if before.get("enabled") is False and after.get("enabled") is True:
                return True
    return False


def _compute_batch_steps_view(
    steps: list[Any],
    labels: UniFiDisplayLabels,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], str, set[str], set[str]]:
    step_views: list[dict[str, Any]] = []
    callouts: list[dict[str, str]] = []
    severity = "info"
    created_refs: set[str] = set()
    deleted_ids: set[str] = set()
    has_create = False

    for idx, step in enumerate(steps):
        if not isinstance(step, Mapping):
            continue
        op = str(step.get("op", ""))
        prefix = f"Step {idx + 1}"
        if op == "create":
            has_create = True
            client_ref = step.get("client_ref")
            if isinstance(client_ref, str):
                created_refs.add(client_ref)
            after = step.get("after") if isinstance(step.get("after"), dict) else None
            rule_summary = _decode_rule_summary(after, labels, proposed=True) if after is not None else None
            if rule_summary is not None:
                for danger in rule_summary["dangers"]:
                    callouts.append({"level": "danger", "text": f"{prefix}: {danger}"})
                    severity = "danger"
                for warning in rule_summary["warnings"]:
                    callouts.append({"level": "warning", "text": f"{prefix}: {warning}"})
            step_views.append(
                {
                    "index": idx,
                    "op": "create",
                    "client_ref": client_ref,
                    "policy_id": None,
                    "title": (rule_summary.get("name") if rule_summary else None) or client_ref or prefix,
                    "subtitle": f"{client_ref}" if client_ref else "no client_ref",
                    "rule": rule_summary,
                    "diff": None,
                }
            )
            continue

        policy_id = str(step.get("policy_id") or "")
        before = step.get("before") if isinstance(step.get("before"), dict) else None
        after = step.get("after") if isinstance(step.get("after"), dict) else None
        rule_index = before.get("index") if before is not None else None
        metadata = before.get("metadata") if before is not None else None
        metadata = metadata if isinstance(metadata, dict) else {}
        rule_origin = metadata.get("origin")
        subtitle_parts: list[str] = []
        if rule_index is not None:
            subtitle_parts.append(f"#{rule_index}")
        if rule_origin:
            subtitle_parts.append(str(rule_origin))
        subtitle_parts.append(_short_id(policy_id))

        if op == "delete":
            deleted_ids.add(policy_id)
            rule_summary = _decode_rule_summary(before, labels, proposed=False) if before is not None else None
            severity = "danger"
            callouts.append(
                {"level": "danger", "text": f"{prefix}: permanently deletes policy {_short_id(policy_id)}."}
            )
            if rule_summary is not None:
                for danger in rule_summary["dangers"]:
                    callouts.append({"level": "danger", "text": f"{prefix}: {danger}"})
                for warning in rule_summary["warnings"]:
                    callouts.append({"level": "warning", "text": f"{prefix}: {warning}"})
            step_views.append(
                {
                    "index": idx,
                    "op": "delete",
                    "client_ref": None,
                    "policy_id": policy_id,
                    "title": (rule_summary.get("name") if rule_summary else None) or _short_id(policy_id),
                    "subtitle": " · ".join(subtitle_parts),
                    "rule": rule_summary,
                    "diff": None,
                }
            )
            continue

        diff = _compute_policy_diff(before, after, labels)
        rule_summary = (
            _decode_rule_summary(after, labels, proposed=True, current=before) if after is not None else None
        )
        for item in _removed_filters(before, after):
            callouts.append({"level": item["level"], "text": f"{prefix}: {item['text']}"})
            if item["level"] == "danger":
                severity = "danger"
            elif severity == "info":
                severity = "warning"
        if before is not None and after is not None:
            if before.get("enabled") is False and after.get("enabled") is True:
                callouts.append(
                    {"level": "warning", "text": f"{prefix}: activates rule {_short_id(policy_id)} immediately."}
                )
                if severity == "info":
                    severity = "warning"
            elif before.get("enabled") is True and after.get("enabled") is False:
                callouts.append({"level": "info", "text": f"{prefix}: disables rule {_short_id(policy_id)}."})
        if rule_summary is not None:
            for danger in rule_summary["dangers"]:
                callouts.append({"level": "danger", "text": f"{prefix}: {danger}"})
                severity = "danger"
            for warning in rule_summary["warnings"]:
                callouts.append({"level": "warning", "text": f"{prefix}: {warning}"})
        step_views.append(
            {
                "index": idx,
                "op": "update",
                "client_ref": None,
                "policy_id": policy_id,
                "title": (rule_summary.get("name") if rule_summary else None) or _short_id(policy_id),
                "subtitle": " · ".join(subtitle_parts),
                "rule": rule_summary,
                "diff": diff,
            }
        )

    if has_create:
        callouts.insert(
            0,
            {
                "level": "info",
                "text": (
                    "Staged disabled — newly created firewall policies in this batch are created disabled "
                    "and will not enforce traffic until enabled."
                ),
            },
        )
    return step_views, callouts, severity, created_refs, deleted_ids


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


def unifi_severity(proposal: Mapping[str, Any], labels: UniFiDisplayLabels) -> str:
    """Return the severity that the approval page shows for a UniFi proposal. It also decides about the hold."""
    operation = proposal.get("operation")
    if operation == "update":
        # The rules of a batch step decide, so that both have a hold. The page shows at most a warning for one update.
        severity = _compute_batch_steps_view([{**proposal, "op": "update"}], labels)[2]
        return "info" if severity == "info" else "warning"
    if operation == "policy_batch":
        steps = proposal.get("steps")
        if not isinstance(steps, list):
            return "warning"
        severity = _compute_batch_steps_view(steps, labels)[2]
        return "warning" if severity == "info" and proposal.get("after_order") is not None else severity
    if operation in ("delete", "traffic_list_delete"):
        return "danger"
    if operation in ("create", "traffic_list_create"):
        return "info"
    return "warning"


def _hold_fields(status: str, severity: str, hold_until: int | None, hold_seconds: int) -> dict[str, Any]:
    """Return the end of the hold and, before the decision, the length of the hold that an approval starts."""
    applies = status == "pending" and hold_applies(severity, hold_seconds)
    return {"hold_until": hold_until, "hold_seconds": hold_seconds if applies else 0}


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
    hold_seconds: int = 0,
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
    severity = unifi_severity(proposal, labels)
    base_view: dict[str, Any] = {
        "provider": "unifi",
        "operation": operation,
        "severity": severity,
        **_hold_fields(status, severity, row.get("hold_until"), hold_seconds),
        "status": status,
        "ineligible_reason": ineligible_reason,
        "execution_state": execution_state,
        "result": result,
        "execution_note": None,
        "pickup_state": row["pickup_state"],
        "pickup_deadline": row["pickup_deadline"],
        "pickup_texts": _UNIFI_PICKUP_TEXTS,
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

    if operation == "policy_batch":
        page_title = "UniFi firewall policy batch"
        page_heading = "UniFi firewall policy batch"
        target = proposal["target"]
        site_ref, src_ref, dst_ref = _zone_pair_refs(target, labels)
        steps = proposal["steps"]
        before_order = proposal["before_order"]
        after_order = proposal.get("after_order")
        step_views, step_callouts, _, created_refs, deleted_ids = _compute_batch_steps_view(steps, labels)
        callouts.extend(step_callouts)
        creates, updates, deletes, has_reorder = _batch_counts(steps, after_order)
        ordering = _compute_batch_order_preview(before_order, after_order, created_refs, deleted_ids)
        ordered_details.update(
            {
                "target": _compact_json(target),
                "steps_total": len(steps),
                "steps": _compact_json(steps),
                "before_order": _compact_json(before_order),
                "after_order": _compact_json(after_order),
                "mtls_identity": row["requester"],
                "digest": row["digest"],
            }
        )
        if ineligible_reason:
            ordered_details["effect"] = ineligible_reason
        raw_sections.extend(
            [
                {"title": "Target", "content": _pretty_json(target)},
                {"title": "Steps", "content": _pretty_json(steps)},
                {"title": "Current ordering", "content": _pretty_json(before_order)},
                {"title": "Proposed ordering", "content": _pretty_json(after_order)},
            ]
        )
        parts_text = _batch_parts_text(creates, updates, deletes, has_reorder)
        base_view.update(
            {
                "kind": "unifi_policy_batch",
                "title": f"{len(steps)} {'step' if len(steps) == 1 else 'steps'} ({parts_text})",
                "subtitle": f"{src_ref['display']} → {dst_ref['display']}",
                "verification": {
                    "mtls_identity": row["requester"],
                    "request_id": request_id,
                    "digest": row["digest"],
                    "site": site_ref,
                    "source_zone": src_ref,
                    "destination_zone": dst_ref,
                },
                "batch": {
                    "steps_total": len(steps),
                    "creates": creates,
                    "updates": updates,
                    "deletes": deletes,
                    "has_after_order": has_reorder,
                    "proposal_digest": row["digest"],
                    "steps": step_views,
                    "ordering": ordering,
                },
            }
        )
        return *_visible_page(base_view, ordered_details, proposal), page_title, page_heading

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
        return *_visible_page(base_view, ordered_details, proposal), page_title, page_heading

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
        return *_visible_page(base_view, ordered_details, proposal), page_title, page_heading

    # Policy create / update / delete
    page_title = "UniFi firewall policy approval"
    page_heading = "UniFi firewall policy approval"
    target = proposal["target"]
    site_ref, src_ref, dst_ref = _zone_pair_refs(target, labels)
    policy_id = proposal.get("policy_id")
    before = proposal.get("before")
    after = proposal.get("after")
    effective_rule = after if after is not None else before
    rule_summary = None
    if isinstance(effective_rule, dict):
        rule_summary = _decode_rule_summary(
            effective_rule, labels, proposed=after is not None, current=before if isinstance(before, dict) else None
        )
    diff = _compute_policy_diff(before, after, labels)
    position = _policy_position(proposal.get("order"), str(policy_id) if policy_id else None)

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
    elif operation == "delete":
        callouts.append(
            {
                "level": "danger",
                "text": "Destructive action — this firewall policy will be permanently removed.",
            }
        )
    elif operation == "update":
        callouts.extend(_removed_filters(before, after))
        if isinstance(before, dict) and isinstance(after, dict):
            if before.get("enabled") is False and after.get("enabled") is True:
                callouts.append(
                    {
                        "level": "warning",
                        "text": "Activating rule — approving this update enables the policy immediately.",
                    }
                )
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
    metadata = before.get("metadata") if isinstance(before, dict) else None
    metadata = metadata if isinstance(metadata, dict) else {}
    rule_origin = metadata.get("origin")
    configurable = metadata.get("configurable")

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
    if isinstance(configurable, bool):
        subtitle_parts.append("configurable" if configurable else "not configurable")
    if policy_id:
        subtitle_parts.append(_short_id(str(policy_id)))
    base_view.update(
        {
            "kind": "unifi_policy",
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
    return *_visible_page(base_view, ordered_details, proposal), page_title, page_heading


def _pve_worker_report(row: Mapping[str, Any]) -> dict[str, Any] | None:
    """Return what the worker or the executor claims about the operation, or ``None`` before the pickup.

    An executor announces no report, so without its result there is nothing to show.
    """
    if not pve_picked_up(row):
        return None
    state = row["result_state"]
    if state is None:
        if pve_is_pull(row):
            return None
        note = "no report yet" if row["report_expected"] else "no report, and the worker did not announce one"
        return {"state": None, "code": None, "reported_at": None, "level": "neutral", "note": note}
    return {
        "state": state,
        "code": row["result_code"],
        "reported_at": row["reported_at"],
        "level": _PVE_REPORT_LEVELS.get(state, "danger"),
        "note": _PVE_PULL_REPORT_NOTE if pve_is_pull(row) else _PVE_REPORT_NOTE,
    }


def build_pve_approval_view(
    *,
    request_id: str,
    req: Mapping[str, Any],
    snapshot_retention_days: int,
    pve_labels: PveDisplayLabels,
    now: int,
    grant_ttl_seconds: int,
    hold_seconds: int = 0,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build the structured view model and raw details for a PVE operation approval."""
    action = str(req["action"])
    ct_id = int(req["ct_id"])
    ct_label = pve_labels.ct_label(ct_id)
    ct_display = f"CT {ct_id} ({ct_label})" if ct_label else f"CT {ct_id}"
    severity = pve_severity(action)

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
        canonical_pretty = _pretty_json(raw_canonical_str)

    is_pull = pve_is_pull(req)
    arguments_digest = req.get("arguments_digest") if is_pull else None
    proposal_params: dict[str, Any] = {}
    if is_pull:
        try:
            proposal = json.loads(req.get("proposal_json") or "{}")
            if isinstance(proposal, dict) and isinstance(proposal.get("params"), dict):
                proposal_params = proposal["params"]
        except (TypeError, ValueError):
            proposal_params = {}
        ordered_details["arguments_digest"] = arguments_digest
        ordered_details["parameters"] = proposal_params

    view: dict[str, Any] = {
        "kind": "pve_operation",
        "provider": "pve",
        "operation": action,
        "severity": severity,
        **_hold_fields(str(req["status"]), severity, req.get("hold_until"), hold_seconds),
        "title": ct_display,
        "subtitle": f"{action} · Request {_short_id(request_id)}",
        "status": str(req["status"]),
        "ineligible_reason": None,
        "execution_state": None,
        "result": None,
        "execution_note": _PVE_EXECUTION_NOTE,
        "worker_report": _pve_worker_report(req),
        "pickup_state": req["pickup_state"],
        "pickup_deadline": req["pickup_deadline"],
        "pickup_texts": _PVE_PULL_PICKUP_TEXTS if pve_is_pull(req) else _PVE_PICKUP_TEXTS,
        "approved_by": req["approved_by"],
        "execution_mode": "pull" if is_pull else "ssh",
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
    if is_pull:
        view["arguments_digest"] = arguments_digest
        view["proposal_params"] = proposal_params
        view["verification"]["arguments_digest"] = arguments_digest
    return _visible_page(view, ordered_details, view["requester_context"])


def build_pve_history_item(
    row: Mapping[str, Any],
    pve_labels: PveDisplayLabels,
    now: int,
    *,
    grant_ttl_seconds: int,
) -> dict[str, Any]:
    """Build a unified history row for one PVE request without mutating storage."""
    status = "expired" if pve_row_expired(row, now) else str(row["status"])
    expires_at = int(row["expires_at"])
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
    item = {
        "request_id": request_id,
        "provider": "pve",
        "operation": action,
        "severity": pve_severity(action),
        "title": target_text,
        "subtitle": str(row["reason"]),
        "reason": str(row["reason"]),
        "requester": str(row["mtls_identity"]),
        "status": status,
        "approved_by": row["approved_by"],
        "execution_state": pve_execution_state(row, now) if pve_is_pull(row) else None,
        "execution_code": None,
        "worker_report": _pve_worker_report(row),
        "execution_mode": "pull" if pve_is_pull(row) else "ssh",
        "certificate_fetched": bool(row["certificate_fetched"]),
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
                str(row["result_code"] or ""),
            )
            if part
        ).lower(),
    }
    # A search must match the stored text.
    return {**_visible(item), "search_text": item["search_text"]}


def _unifi_change_snippet(proposal: Mapping[str, Any], labels: UniFiDisplayLabels) -> tuple[str, str, str]:
    """Return (title, subtitle, search_extra) for a UniFi proposal."""
    operation = str(proposal.get("operation", "unknown"))
    if operation == "policy_batch":
        target = proposal.get("target") if isinstance(proposal.get("target"), dict) else {}
        site_ref, src_ref, dst_ref = _zone_pair_refs(target, labels)
        steps = proposal.get("steps") if isinstance(proposal.get("steps"), list) else []
        creates, updates, deletes, has_reorder = _batch_counts(steps, proposal.get("after_order"))
        title = f"{src_ref['display']} → {dst_ref['display']}"
        parts_text = _batch_parts_text(creates, updates, deletes, has_reorder)
        subtitle = f"{len(steps)} {'step' if len(steps) == 1 else 'steps'} ({parts_text})"
        step_ids: list[str] = []
        for step in steps:
            if not isinstance(step, Mapping):
                continue
            if step.get("policy_id"):
                step_ids.append(str(step["policy_id"]))
            if step.get("client_ref"):
                step_ids.append(str(step["client_ref"]))
            effective = step.get("after") if isinstance(step.get("after"), Mapping) else step.get("before")
            if isinstance(effective, Mapping) and effective.get("name"):
                step_ids.append(str(effective["name"]))
        extra = " ".join(
            part
            for part in (
                src_ref["label"] or "",
                dst_ref["label"] or "",
                site_ref["id"] or "",
                src_ref["id"] or "",
                dst_ref["id"] or "",
                *step_ids,
            )
            if part
        )
        return title, subtitle, extra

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
        return title, subtitle, extra

    if operation in _TRAFFIC_LIST_OPS:
        site_id = str(proposal.get("site_id", ""))
        list_id = str(proposal.get("list_id") or "")
        site_ref = _format_ref(site_id, labels.site_label(site_id))
        tlist = _compute_traffic_list_view(operation, proposal.get("before"), proposal.get("after"))
        name = tlist["after_name"] or tlist["before_name"] or _short_id(proposal.get("list_id"))
        if operation == "traffic_list_create":
            snippet = f"{tlist['list_type']} · +{tlist['after_count']} items (site-wide)"
        elif operation == "traffic_list_delete":
            snippet = f"{tlist['list_type']} · delete {tlist['before_count']} items (site-wide)"
        else:
            parts = [tlist["list_type"]]
            if tlist["name_changed"]:
                parts.append("renamed")
            added = len(tlist["added"])
            removed = len(tlist["removed"])
            parts.append(f"+{added} / -{removed} items")
            parts.append("site-wide")
            snippet = " · ".join(parts)
        extra = " ".join(part for part in (site_ref["label"] or "", site_id, list_id, tlist["list_type"]) if part)
        return str(name), snippet, extra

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
        return rule_name, f"{zone_flow} · staged disabled", policy_extra
    if operation == "delete":
        return rule_name, f"{zone_flow} · delete policy", policy_extra

    diff = _compute_policy_diff(before, after, labels)
    changed = diff["changed"]
    if len(changed) == 1:
        item = changed[0]
        change_text = f"{_key_text(item['field'])}: {item['before_text']} → {item['after_text']}"
    elif changed:
        names = ", ".join(_key_text(item["field"]) for item in changed[:3])
        if len(changed) > 3:
            names += f" +{len(changed) - 3}"
        change_text = f"{len(changed)} changes: {names}"
    else:
        change_text = "no write-field diff"
    return rule_name, f"{zone_flow} · {change_text}", policy_extra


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
    title, subtitle, search_extra = _unifi_change_snippet(proposal, labels)

    item = {
        "request_id": request_id,
        "provider": "unifi",
        "operation": operation,
        "severity": unifi_severity(proposal, labels),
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
    # A search must match the stored text.
    return {**_visible(item), "search_text": item["search_text"]}


def summarize_unifi_notification(
    proposal: Mapping[str, Any], labels: UniFiDisplayLabels, form: Callable[[str], str] = str
) -> tuple[str, str]:
    """Return (target_summary, change_summary) for a UniFi notification.

    *form* is what the message does to a text of the requester. The limit of each such text applies after it
    and after the escapes of the quotes, so that a new value cannot push the current name out of the message.
    """
    message_form = form

    def form(text: str) -> str:
        return message_form(json.dumps(text, ensure_ascii=False))[1:-1]

    def with_name(change: str, name: str) -> str:
        """Put the current name last, and clip only the text before it."""
        end = f"; {name}"
        return _clip(change, lambda text: message_form(text + end), CHANGE_LIMIT) + end

    operation = str(proposal.get("operation", "unknown"))
    if operation == "policy_batch":
        target = proposal.get("target") if isinstance(proposal.get("target"), dict) else {}
        _, src_ref, dst_ref = _zone_pair_refs(target, labels)
        steps = proposal.get("steps") if isinstance(proposal.get("steps"), list) else []
        creates, updates, deletes, has_reorder = _batch_counts(steps, proposal.get("after_order"))
        parts_text = _batch_parts_text(creates, updates, deletes, False)
        details_parts = [f"{len(steps)} {'step' if len(steps) == 1 else 'steps'}: {parts_text}"]
        if has_reorder:
            details_parts.append("reorder")
        if _batch_has_activation(steps):
            details_parts.append("activates rule")
        target_summary = f"{src_ref['label'] or src_ref['short_id']} -> {dst_ref['label'] or dst_ref['short_id']}"
        return target_summary, f"Batch ({'; '.join(details_parts)})"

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
        # As for a policy, the counts come first and the name of the current list comes last.
        name = _quoted(str(tlist["before_name"] or name), form)
        target_summary = f"Site {site_ref['label'] or site_ref['short_id']} (site-wide)"
        if operation == "traffic_list_create":
            return target_summary, f"Create {tlist['list_type']} list ({tlist['after_count']} items): {name}"
        if operation == "traffic_list_delete":
            return target_summary, f"Delete {tlist['list_type']} list ({tlist['before_count']} items): {name}"
        added = len(tlist["added"])
        removed = len(tlist["removed"])
        renamed = ""
        if tlist["name_changed"]:
            after_name, before_name = (visible_text(str(tlist[key])) for key in ("after_name", "before_name"))
            names = _clip_pair(after_name, before_name, form)
            new, old = (json.dumps(text, ensure_ascii=False) for text in names)
            renamed = f"; name is now {new} (was {old})"
        change = f"Update {tlist['list_type']} list (+{added} / -{removed}){renamed}"
        return target_summary, with_name(change, f"list {name}")

    target = proposal.get("target") if isinstance(proposal.get("target"), dict) else {}
    _, src_ref, dst_ref = _zone_pair_refs(target, labels)
    target_summary = f"{src_ref['label'] or src_ref['short_id']} -> {dst_ref['label'] or dst_ref['short_id']}"
    before = proposal.get("before") if isinstance(proposal.get("before"), dict) else None
    after = proposal.get("after") if isinstance(proposal.get("after"), dict) else None
    effective = after if after is not None else (before or {})
    # For an update, name the rule that exists now. The proposed name is only a change.
    named = before if operation == "update" and before is not None else effective
    rule_name = _quoted(str(named.get("name") or _short_id(proposal.get("policy_id"))), form)

    if operation == "create":
        return target_summary, f"Create disabled rule {rule_name}"
    if operation == "delete":
        return target_summary, f"Delete rule {rule_name}"

    def key_text(key: str) -> str:
        return _clip(_key_text(key), message_form)

    # The notification has a length limit, so the most important text comes first and the name comes last.
    def change_text(item: Mapping[str, Any]) -> str:
        key = item["field"]
        values = ((after or {}).get(key), (before or {}).get(key))
        texts = (item["after_text"], item["before_text"])
        shown = (visible_text(value if isinstance(value, str) else text) for value, text in zip(values, texts))
        new, old = (
            json.dumps(text, ensure_ascii=False) if isinstance(value, str) else text
            for value, text in zip(values, _clip_pair(*shown, form=form))
        )
        return f"{key_text(key)} is now {new} (was {old})"

    changed = {item["field"]: item for item in _compute_policy_diff(before, after, labels)["changed"]}
    parts = [change_text(changed.pop(key)) for key in ("enabled", "action") if key in changed]
    for side, removed_keys, _, remains in _removed_filter_keys(before, after):
        keys = ", ".join(map(key_text, removed_keys))
        parts.append(f"removes {side} {keys}{'' if remains else ' (no filter remains)'}")
    if len(changed) == 1:
        parts.extend(change_text(item) for item in changed.values())
    elif changed:
        more = ", …" if len(changed) > 4 else ""
        parts.append(f"changes {len(changed)} fields ({', '.join(map(key_text, list(changed)[:4]))}{more})")
    return target_summary, with_name("; ".join(parts or ["no field changes"]), f"rule {rule_name}")

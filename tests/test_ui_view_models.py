"""Unit tests for trusted display labels and semantic approval view models."""

from __future__ import annotations

import copy
import functools
import json
import operator
import re
from importlib.resources import files
from pathlib import Path

import pytest
from pydantic import ValidationError

from privilege_broker.notifications import CHANGE_LIMIT, inert, neutralise, unifi_approval_message
from privilege_broker.pve.service import BROKER_GRANT_TTL_SECONDS
from privilege_broker.ui.labels import PveDisplayLabels, UniFiDisplayLabels, load_pve_labels
from privilege_broker.ui.view_models import (
    _ID_SELECTORS,
    _SINGLE_ID_KEYS,
    build_pve_approval_view,
    build_pve_history_item,
    build_unifi_approval_view,
    build_unifi_history_item,
    render_template,
    summarize_unifi_notification,
    visible_text,
)
from privilege_broker.unifi import GRANT_TTL, REQUEST_TTL

SITE = "a0000000-0000-4000-8000-000000000001"
SRC = "a0000000-0000-4000-8000-000000000002"
DST = "a0000000-0000-4000-8000-000000000003"
RULE_1 = "a0000000-0000-4000-8000-000000000004"
RULE_2 = "a0000000-0000-4000-8000-000000000005"
RULE_3 = "a0000000-0000-4000-8000-000000000006"
RULE_4 = "a0000000-0000-4000-8000-000000000007"
TLIST = "a0000000-0000-4000-8000-000000000008"


def _row(**overrides):
    base = {
        "requester": "agent-example",
        "digest": "a" * 64,
        "approved_by": None,
        "created_at": 1_800_000_000,
        "expires_at": 1_800_000_300,
        "claimed_at": None,
        "result": None,
        "pickup_state": None,
        "pickup_deadline": None,
    }
    base.update(overrides)
    return base


def _labels() -> UniFiDisplayLabels:
    return UniFiDisplayLabels(
        sites={SITE: "Lab Site"},
        zones={SRC: "Zone A", DST: "Zone B"},
    )


def test_render_template_single_pass_leaves_braces_and_prevents_recursion():
    rendered = render_template(
        "body { color: #fff; } __TITLE__ __BODY__",
        {"__TITLE__": "__BODY__", "__BODY__": "safe"},
    )
    assert rendered == "body { color: #fff; } __BODY__ safe"


def test_load_pve_labels_valid_and_fail_closed(tmp_path: Path):
    valid = tmp_path / "labels.json"
    valid.write_text(json.dumps({"version": 1, "containers": {"9001": "  app-example  "}}), encoding="utf-8")
    loaded = load_pve_labels(valid)
    assert loaded.ct_label(9001) == "app-example"
    assert loaded.ct_label(9002) is None

    for bad_name, content in [
        ("not-object", "[]"),
        ("bad-json", "{"),
        ("extra-key", json.dumps({"version": 1, "containers": {}, "extra": True})),
        ("bool-version", json.dumps({"version": True, "containers": {}})),
        ("wrong-version", json.dumps({"version": 2, "containers": {}})),
        ("bad-containers-type", json.dumps({"version": 1, "containers": []})),
        ("zero-id", json.dumps({"version": 1, "containers": {"0": "bad"}})),
        ("leading-zero", json.dumps({"version": 1, "containers": {"0901": "bad"}})),
        ("negative-id", json.dumps({"version": 1, "containers": {"-1": "bad"}})),
        ("alpha-id", json.dumps({"version": 1, "containers": {"abc": "bad"}})),
        ("non-str-label", json.dumps({"version": 1, "containers": {"9001": 123}})),
        ("empty-label", json.dumps({"version": 1, "containers": {"9001": "   "}})),
        ("long-label", json.dumps({"version": 1, "containers": {"9001": "x" * 129}})),
    ]:
        bad = tmp_path / f"{bad_name}.json"
        bad.write_text(content, encoding="utf-8")
        with pytest.raises(ValueError):
            load_pve_labels(bad)

    with pytest.raises(ValueError):
        load_pve_labels(tmp_path / "missing.json")


def test_unifi_display_labels_rejects_extra_and_invalid_uuid():
    with pytest.raises(ValidationError):
        UniFiDisplayLabels(sites={SITE: "ok"}, unknown={})  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        UniFiDisplayLabels(zones={"not-a-uuid": "bad"})  # type: ignore[dict-item]
    labels = _labels()
    assert labels.site_label(SITE) == "Lab Site"
    assert labels.site_label("invalid") is None
    assert labels.zone_label(None) is None


def test_unifi_policy_update_diff_activation_negation_and_extra_fields():
    before = {
        "id": RULE_1,
        "index": 10015,
        "metadata": {"origin": "USER_DEFINED"},
        "name": "Allow DNS",
        "description": "synthetic rule",
        "enabled": False,
        "loggingEnabled": True,
        "reportFlowEnabled": True,
        "action": {"type": "ALLOW", "allowReturnTraffic": True},
        "ipProtocolScope": {"ipVersion": "IPV4", "protocolFilter": {"type": "PRESET", "preset": {"name": "TCP_UDP"}}},
        "source": {
            "zoneId": SRC,
            "trafficFilter": {
                "type": "IP_ADDRESS",
                "ipAddressFilter": {
                    "type": "IP_ADDRESSES",
                    "matchOpposite": True,
                    "items": [
                        {"type": "IP_ADDRESS", "value": "192.0.2.20"},
                        {"type": "IP_ADDRESS", "value": "192.0.2.10"},
                    ],
                },
            },
        },
        "destination": {
            "zoneId": DST,
            "trafficFilter": {
                "type": "IP_ADDRESS",
                "ipAddressFilter": {
                    "type": "IP_ADDRESSES",
                    "matchOpposite": False,
                    "items": [{"type": "IP_ADDRESS", "value": "198.51.100.53"}],
                },
                "portFilter": {
                    "type": "PORTS",
                    "matchOpposite": False,
                    "items": [{"type": "PORT_NUMBER", "value": 53}],
                },
            },
        },
        "futureField": {"a": 1},
    }
    # Reordered items in source must NOT register as a change; only enabled changes.
    after = {
        k: v
        for k, v in before.items()
        if k not in ("id", "index", "metadata")
    }
    after["enabled"] = True
    after["source"] = {
        "zoneId": SRC,
        "trafficFilter": {
            "type": "IP_ADDRESS",
            "ipAddressFilter": {
                "type": "IP_ADDRESSES",
                "matchOpposite": True,
                "items": [
                    {"type": "IP_ADDRESS", "value": "192.0.2.10"},
                    {"type": "IP_ADDRESS", "value": "192.0.2.20"},
                ],
            },
        },
    }
    proposal = {
        "operation": "update",
        "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
        "policy_id": RULE_1,
        "before": before,
        "after": after,
        "order": {"beforeSystemDefined": [RULE_2, RULE_1], "afterSystemDefined": []},
        "reason": "Enable rule for testing",
    }

    view, details, title, heading = build_unifi_approval_view(
        request_id="req-1",
        proposal=proposal,
        row=_row(),
        status="pending",
        execution_state="not_executed",
        result=None,
        ineligible_reason=None,
        labels=_labels(),
        now=1_800_000_010,
        request_ttl_seconds=REQUEST_TTL,
    )
    assert title == "UniFi firewall policy approval"
    assert heading == "UniFi firewall policy approval"
    # Logical key order preserved (NOT alphabetical).
    detail_keys = list(details.keys())
    assert detail_keys.index("action") < detail_keys.index("reason") < detail_keys.index("before")
    assert detail_keys.index("before") < detail_keys.index("after")

    assert view["severity"] == "warning"
    assert len(view["diff"]["changed"]) == 1
    assert view["diff"]["changed"][0]["field"] == "enabled"
    assert view["diff"]["changed"][0]["is_activation"] is True
    assert sorted(view["diff"]["omitted_readonly"]) == ["id", "index", "metadata"]
    assert view["position"]["index"] == 2
    assert view["position"]["total_in_section"] == 2
    assert view["verification"]["source_zone"]["label"] == "Zone A"
    assert view["verification"]["destination_zone"]["label"] == "Zone B"
    assert view["rule"]["source"]["negated"] is True
    assert view["rule"]["extra_fields"] == {"futureField": '{"a":1}'}
    callout_texts = " ".join(c["text"] for c in view["callouts"])
    assert "Activating rule" in callout_texts
    assert "matchOpposite" in callout_texts

    target_sum, change_sum = summarize_unifi_notification(proposal, _labels())
    assert target_sum == "Zone A -> Zone B"
    assert "enabled is now true (was false)" in change_sum


def test_unifi_policy_create_and_delete_callouts():
    base_rule = {
        "name": "New Rule",
        "enabled": False,
        "loggingEnabled": True,
        "action": {"type": "BLOCK"},
        "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
        "source": {"zoneId": SRC},
        "destination": {"zoneId": DST},
    }
    create_prop = {
        "operation": "create",
        "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
        "policy_id": None,
        "before": None,
        "after": base_rule,
        "order": {"beforeSystemDefined": [], "afterSystemDefined": []},
        "reason": "Stage rule",
    }
    c_view, _, _, _ = build_unifi_approval_view(
        request_id="c1",
        proposal=create_prop,
        row=_row(),
        status="pending",
        execution_state="not_executed",
        result=None,
        ineligible_reason=None,
        labels=_labels(),
        now=1_800_000_000,
        request_ttl_seconds=REQUEST_TTL,
    )
    assert c_view["severity"] == "info"
    assert any("Staged disabled" in c["text"] for c in c_view["callouts"])

    delete_prop = {
        "operation": "delete",
        "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
        "policy_id": RULE_1,
        "before": {**base_rule, "id": RULE_1, "metadata": {"origin": "USER_DEFINED"}},
        "after": None,
        "order": {"beforeSystemDefined": [RULE_1], "afterSystemDefined": []},
        "reason": "Remove rule",
    }
    d_view, _, _, _ = build_unifi_approval_view(
        request_id="d1",
        proposal=delete_prop,
        row=_row(),
        status="pending",
        execution_state="not_executed",
        result=None,
        ineligible_reason=None,
        labels=_labels(),
        now=1_800_000_000,
        request_ttl_seconds=REQUEST_TTL,
    )
    assert d_view["severity"] == "danger"
    assert any("permanently removed" in c["text"] for c in d_view["callouts"])


def test_unifi_reorder_lis_minimal_move_and_cross_section():
    proposal = {
        "operation": "reorder",
        "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
        "order": {"beforeSystemDefined": [RULE_1, RULE_2, RULE_3], "afterSystemDefined": [RULE_4]},
        "after_order": {"beforeSystemDefined": [RULE_3, RULE_1, RULE_2], "afterSystemDefined": [RULE_4]},
        "reason": "Move rule 3 to top",
    }
    view, details, title, _ = build_unifi_approval_view(
        request_id="r1",
        proposal=proposal,
        row=_row(),
        status="pending",
        execution_state="not_executed",
        result=None,
        ineligible_reason=None,
        labels=_labels(),
        now=1_800_000_000,
        request_ttl_seconds=REQUEST_TTL,
    )
    assert title == "UniFi firewall policy reorder"
    assert view["kind"] == "unifi_reorder"
    # LIS keeps [RULE_1, RULE_2] in place; only RULE_3 moved!
    moved = view["reorder"]["moved"]
    assert len(moved) == 1
    assert moved[0]["policy_id"] == RULE_3
    assert moved[0]["before_index"] == 3
    assert moved[0]["after_index"] == 1
    assert moved[0]["delta"] == -2
    assert moved[0]["cross_section"] is False
    assert "after_ordering" in details


def test_unifi_traffic_list_diff_normalizes_ipv6_and_flags_blast_radius():
    proposal = {
        "operation": "traffic_list_update",
        "site_id": SITE,
        "list_id": TLIST,
        "before": {
            "id": TLIST,
            "name": "Old List",
            "type": "IPV6_ADDRESSES",
            "items": [
                {"type": "IP_ADDRESS", "value": "2001:0db8:0000:0000::1"},
                {"type": "IP_ADDRESS", "value": "2001:db8::2"},
            ],
        },
        "after": {
            "name": "New List",
            "type": "IPV6_ADDRESSES",
            "items": [
                {"type": "IP_ADDRESS", "value": "2001:db8::1"},
                {"type": "SUBNET", "value": "2001:db8:1::/48"},
            ],
        },
        "reason": "Update IPv6 prefixes",
    }
    view, details, title, _ = build_unifi_approval_view(
        request_id="t1",
        proposal=proposal,
        row=_row(),
        status="pending",
        execution_state="not_executed",
        result=None,
        ineligible_reason=None,
        labels=_labels(),
        now=1_800_000_000,
        request_ttl_seconds=REQUEST_TTL,
    )
    assert title == "UniFi traffic list approval"
    assert view["traffic_list"]["name_changed"] is True
    assert view["traffic_list"]["added"] == ["2001:db8:1::/48"]
    assert view["traffic_list"]["removed"] == ["2001:db8::2"]
    assert view["traffic_list"]["unchanged_count"] == 1
    assert "Site-wide traffic list:" in details["effect"]
    assert any("Site-wide traffic list:" in c["text"] for c in view["callouts"])


def test_pve_approval_view_separates_verified_and_self_declared_fields():
    req = {
        "action": "ct.snapshot_prune",
        "ct_id": 9001,
        "reason": "Clean old snapshots",
        "requester": "declared-agent",
        "self_reported_hostname": "declared-host",
        "mtls_identity": "verified-agent",
        "observed_source_ip": "192.0.2.10",
        "ssh_fingerprint": "SHA256:synthetic",
        "digest": "b" * 64,
        "status": "pending",
        "approved_by": None,
        "certificate_fetched": 0,
        "pickup_state": None,
        "pickup_deadline": None,
        "created_at": 1_800_000_000,
        "expires_at": 1_800_000_300,
        "canonical": json.dumps({"action": "ct.snapshot_prune", "ct_id": 9001}),
    }
    view, details = build_pve_approval_view(
        request_id="pve-1",
        req=req,
        snapshot_retention_days=14,
        pve_labels=PveDisplayLabels(version=1, containers={9001: "app-example"}),
        now=1_800_000_010,
        grant_ttl_seconds=BROKER_GRANT_TTL_SECONDS,
    )
    assert view["severity"] == "danger"
    assert view["title"] == "CT 9001 (app-example)"
    assert view["execution_state"] is None
    assert "does not observe PVE execution" in view["execution_note"]
    assert details["effect"] == "removes broker-* snapshots older than 14 days"
    assert view["requester_context"]["requester"] == "declared-agent"
    assert view["verification"]["mtls_identity"] == "verified-agent"


def test_unifi_history_search_text_includes_raw_ids():
    base_row = _row(request_id="u-1", status="pending")
    policy_prop = {
        "operation": "delete",
        "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
        "policy_id": RULE_1,
        "before": {
            "id": RULE_1,
            "name": "Rule One",
            "enabled": False,
            "source": {"zoneId": SRC},
            "destination": {"zoneId": DST},
            "metadata": {"origin": "USER_DEFINED"},
        },
        "after": None,
        "order": {"beforeSystemDefined": [RULE_1], "afterSystemDefined": []},
        "reason": "Remove rule",
    }
    policy_item = build_unifi_history_item(
        {**base_row, "proposal": json.dumps(policy_prop)},
        _labels(),
        1_800_000_010,
        request_ttl_seconds=REQUEST_TTL,
        grant_ttl_seconds=GRANT_TTL,
    )
    for raw_id in (SITE, SRC, DST, RULE_1):
        assert raw_id.lower() in policy_item["search_text"]

    reorder_prop = {
        "operation": "reorder",
        "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
        "order": {"beforeSystemDefined": [RULE_1, RULE_2, RULE_3], "afterSystemDefined": [RULE_4]},
        "after_order": {"beforeSystemDefined": [RULE_3, RULE_1, RULE_2], "afterSystemDefined": [RULE_4]},
        "reason": "Move rule 3",
    }
    reorder_item = build_unifi_history_item(
        {**base_row, "request_id": "u-2", "proposal": json.dumps(reorder_prop)},
        _labels(),
        1_800_000_010,
        request_ttl_seconds=REQUEST_TTL,
        grant_ttl_seconds=GRANT_TTL,
    )
    for raw_id in (SITE, SRC, DST, RULE_3):
        assert raw_id.lower() in reorder_item["search_text"]

    tlist_prop = {
        "operation": "traffic_list_delete",
        "site_id": SITE,
        "list_id": TLIST,
        "before": {
            "id": TLIST,
            "name": "Ports",
            "type": "PORTS",
            "items": [{"type": "PORT_NUMBER", "value": 443}],
        },
        "after": None,
        "reason": "Delete list",
    }
    tlist_item = build_unifi_history_item(
        {**base_row, "request_id": "u-3", "proposal": json.dumps(tlist_prop)},
        _labels(),
        1_800_000_010,
        request_ttl_seconds=REQUEST_TTL,
        grant_ttl_seconds=GRANT_TTL,
    )
    for raw_id in (SITE, TLIST):
        assert raw_id.lower() in tlist_item["search_text"]


def _view(proposal, **row):
    view, _, _, _ = build_unifi_approval_view(
        request_id="req-1",
        proposal=proposal,
        row=_row(**row),
        status="pending",
        execution_state="not_executed",
        result=None,
        ineligible_reason=None,
        labels=_labels(),
        now=1_800_000_000,
        request_ttl_seconds=REQUEST_TTL,
    )
    return view


def _dangers(view):
    return [c["text"] for c in view["callouts"] if c["level"] == "danger"]


def _traffic_list(operation, list_type, *, before=None, after=None):
    body = {"name": "Synthetic list", "type": list_type}
    return _view(
        {
            "operation": f"traffic_list_{operation}",
            "site_id": SITE,
            "list_id": None if operation == "create" else TLIST,
            "before": None if before is None else {**body, "id": TLIST, "items": before},
            "after": None if after is None else {**body, "items": after},
            "reason": "Synthetic change",
        }
    )


def _hosts(count):
    return [{"type": "IP_ADDRESS", "value": f"198.18.{n // 256}.{n % 256}"} for n in range(count)]


def _subnet(value):
    return {"type": "SUBNET", "value": value}


def _ports(start, stop):
    return {"type": "PORT_NUMBER_RANGE", "start": start, "stop": stop}


@pytest.mark.parametrize("operation", ["create", "update", "delete"])
def test_traffic_list_shows_every_entry_with_the_widest_first(operation):
    items = [*_hosts(1998), _subnet("198.51.100.0/24"), _subnet("0.0.0.0/0")]
    kept = [{"type": "IP_ADDRESS", "value": "192.0.2.1"}]
    view = _traffic_list(
        operation,
        "IPV4_ADDRESSES",
        before={"create": None, "update": kept, "delete": items}[operation],
        after={"create": items, "update": [*kept, *items], "delete": None}[operation],
    )
    shown = view["traffic_list"]["added" if operation == "update" else "items"]
    assert len(shown) == 2000
    assert set(shown) == {item["value"] for item in items}
    assert shown[:2] == ["0.0.0.0/0", "198.51.100.0/24"]
    assert view["traffic_list"]["unchanged"] == (["192.0.2.1"] if operation == "update" else [])
    assert any("every IPv4 address" in text for text in _dangers(view))


@pytest.mark.parametrize(
    ("list_type", "items", "expected"),
    [
        ("IPV4_ADDRESSES", [_subnet("0.0.0.0/0")], "every IPv4 address"),
        ("IPV4_ADDRESSES", [_subnet("192.0.2.1/0")], "every IPv4 address"),
        ("IPV4_ADDRESSES", [_subnet("0.0.0.0/1"), _subnet("128.0.0.0/1")], "every IPv4 address"),
        (
            "IPV4_ADDRESSES",
            [{"type": "IP_ADDRESS_RANGE", "start": "0.0.0.0", "stop": "255.255.255.255"}],
            "every IPv4 address",
        ),
        ("IPV4_ADDRESSES", [_subnet("198.18.0.0/16")], "IPv4 addresses as a /16"),
        ("IPV4_ADDRESSES", [_subnet("198.18.0.0/17"), _subnet("198.18.128.0/17")], "IPv4 addresses as a /16"),
        ("IPV4_ADDRESSES", [_subnet("198.18.0.0/17"), _subnet("198.18.0.0/17")], None),
        ("IPV4_ADDRESSES", [_subnet("198.18.0.0/17")], None),
        ("IPV6_ADDRESSES", [_subnet("::/0")], "every IPv6 address"),
        ("IPV6_ADDRESSES", [_subnet("2001:db8::/32")], "IPv6 addresses as a /32"),
        ("IPV6_ADDRESSES", [_subnet("2001:db8::/33")], None),
        ("PORTS", [_ports(1, 65535)], "every port"),
        ("PORTS", [_ports(1, 1023), _ports(1024, 65535)], "every port"),
        ("PORTS", [_ports(1024, 65535)], "64,512 of 65,535 ports"),
        ("PORTS", [_ports(8000, 9000)], None),
        ("IPV4_ADDRESSES", [_subnet("192.0.2.0/24"), _subnet("not-a-network")], "a range of unknown size (1 entry)"),
    ],
)
def test_traffic_list_breadth_callout(list_type, items, expected):
    dangers = _dangers(_traffic_list("create", list_type, after=items))
    if expected is None:
        assert dangers == []
    else:
        assert len(dangers) == 1 and expected in dangers[0]


@pytest.mark.parametrize(
    ("list_type", "before", "after", "expected"),
    [
        pytest.param(
            "IPV4_ADDRESSES",
            [_subnet("198.18.0.0/17")],
            [_subnet("198.18.0.0/17"), _subnet("198.18.128.0/17")],
            ["After this change, the list matches at least as many IPv4 addresses as a /16 network."],
            id="narrow-parts",
        ),
        pytest.param(
            "IPV4_ADDRESSES",
            [_subnet("0.0.0.0/1")],
            [_subnet("0.0.0.0/1"), _subnet("128.0.0.0/1")],
            [
                "Added entries match at least as many IPv4 addresses as a /1 network.",
                "After this change, the list matches every IPv4 address.",
            ],
            id="broad-parts",
        ),
        pytest.param(
            "PORTS",
            [_ports(1, 32767)],
            [_ports(1, 32767), _ports(32768, 65535)],
            [
                "Added entries match 32,768 of 65,535 ports.",
                "After this change, the list matches every port.",
            ],
            id="ports",
        ),
        pytest.param(
            "IPV4_ADDRESSES",
            [_subnet("198.18.0.0/16"), _subnet("198.19.0.0/17")],
            [_subnet("198.19.0.0/17"), _subnet("198.19.128.0/17")],
            [
                "After this change, the list matches at least as many IPv4 addresses as a /16 network.",
                "Removed entries match at least as many IPv4 addresses as a /16 network.",
            ],
            id="replaced",
        ),
        pytest.param(
            "IPV4_ADDRESSES",
            [_subnet("0.0.0.0/0")],
            [_subnet("0.0.0.0/0")],
            ["After this change, the list matches every IPv4 address."],
            id="entries-unchanged",
        ),
        pytest.param(
            "IPV4_ADDRESSES",
            [_subnet("192.0.2.0/24")],
            [_subnet("192.0.2.0/24"), _subnet("0.0.0.0/0")],
            ["Added entries match every IPv4 address."],
            id="no-repeated-callout",
        ),
    ],
)
def test_traffic_list_update_reports_the_breadth_of_the_resulting_list(list_type, before, after, expected):
    assert _dangers(_traffic_list("update", list_type, before=before, after=after)) == expected


@pytest.mark.parametrize(
    ("traffic", "expected"),
    [
        ({"items": [_subnet("192.0.2.0/24"), _subnet("0.0.0.0/0")]}, "every IPv4 address"),
        ({"items": [_subnet("192.0.2.0/24")], "matchOpposite": True}, "IPv4 addresses as a /1 "),
        ({"items": [_subnet("0.0.0.0/0")], "matchOpposite": True}, None),
        ({"items": [_subnet("192.0.2.0/24")]}, None),
    ],
)
def test_policy_breadth_callout_for_inline_addresses(traffic, expected):
    dangers = _dangers(_policy_with_source({"ipAddressFilter": {"type": "IP_ADDRESSES", **traffic}}))
    if expected is None:
        assert dangers == []
    else:
        assert len(dangers) == 1 and expected in dangers[0]


def test_policy_inline_selectors_list_the_widest_entry_first():
    view = _policy_with_source(
        {
            "ipAddressFilter": {"type": "IP_ADDRESSES", "items": [*_hosts(60), _subnet("0.0.0.0/0")]},
            "portFilter": {"type": "PORTS", "items": [{"type": "PORT_NUMBER", "value": 443}, _ports(1, 65535)]},
        }
    )
    source = view["rule"]["source"]
    assert source["target_text"].startswith("IP: 0.0.0.0/0, 198.18.0.0, ")
    assert source["target_text"].count(",") == 60
    assert source["port_text"] == "1–65535, 443"
    assert _dangers(view) == [
        "Source IP selector matches every IPv4 address.",
        "Source port selector matches every port.",
    ]


def _policy_with_source(traffic):
    return _view(
        {
            "operation": "create",
            "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
            "policy_id": None,
            "before": None,
            "after": {
                "name": "Synthetic rule",
                "enabled": False,
                "action": {"type": "ALLOW", "allowReturnTraffic": True},
                "source": {"zoneId": SRC, "trafficFilter": {"type": "IP_ADDRESS", **traffic}},
                "destination": {"zoneId": DST},
            },
            "order": {"beforeSystemDefined": [], "afterSystemDefined": []},
            "reason": "Synthetic change",
        }
    )


def _ip_filter(**extra):
    return {"type": "IP_ADDRESSES", "matchOpposite": False, "items": [_subnet("192.0.2.0/24")], **extra}


_PORT_FILTER = {
    "type": "PORTS",
    "matchOpposite": False,
    "items": [{"type": "PORT_NUMBER", "value": 443}, _ports(8000, 8100)],
}
_LIST_FILTER = {"type": "TRAFFIC_MATCHING_LIST", "matchOpposite": False, "trafficMatchingListId": TLIST}
_MAC = "00:00:5e:00:53:01"
_MAC_FILTER = {"macAddresses": [_MAC]}
_SELECTORS = {
    "none": None,
    "ip": {"type": "IP_ADDRESS", "ipAddressFilter": _ip_filter(), "portFilter": _PORT_FILTER},
    "ip-list": {"type": "IP_ADDRESS", "ipAddressFilter": _LIST_FILTER, "portFilter": _LIST_FILTER},
    "network": {"type": "NETWORK", "networkFilter": {"matchOpposite": False, "networkIds": [RULE_1, RULE_2]}},
    "ip-mac": {"type": "IP_ADDRESS", "ipAddressFilter": _ip_filter(), "macAddressFilter": _MAC},
    "ip-mac-object": {"type": "IP_ADDRESS", "ipAddressFilter": _ip_filter(), "macAddressFilter": _MAC_FILTER},
    "network-mac": {
        "type": "NETWORK",
        "networkFilter": {"matchOpposite": False, "networkIds": [RULE_1]},
        "macAddressFilter": _MAC,
    },
    "mac": {"type": "MAC_ADDRESS", "macAddressFilter": _MAC_FILTER},
    "vpn": {"type": "VPN_SERVER", "vpnServerFilter": {"matchOpposite": True, "vpnServerIds": [RULE_3]}},
    "port": {"type": "PORT", "portFilter": _PORT_FILTER},
    "ipv6-iid": {
        "type": "IPV6_IID",
        "ipv6IidFilter": {"matchOpposite": True, "ipv6Iid": "2001:db8::1/::ffff:ffff:ffff:ffff"},
        "macAddressFilter": _MAC,
        "portFilter": _PORT_FILTER,
    },
    "region": {"type": "REGION", "regionFilter": {"regions": ["AQ", "BV"]}, "portFilter": None},
    "tunnel": {
        "type": "SITE_TO_SITE_VPN_TUNNEL",
        "siteToSiteVpnTunnelFilter": {"siteToSiteVpnTunnelId": RULE_2},
    },
    "application": {"type": "APPLICATION", "applicationFilter": {"applicationIds": [1, 2]}},
    "category": {"type": "APPLICATION_CATEGORY", "applicationCategoryFilter": {"applicationCategoryIds": [1, 2]}},
    "domain": {"type": "DOMAIN", "domainFilter": {"type": "DOMAINS", "domains": ["example.com", "example.net"]}},
}
_TIME = {"startTime": "08:00", "stopTime": "17:00"}
_PROTOCOLS = {
    "all": {"ipVersion": "IPV4"},
    "preset": {"ipVersion": "IPV4", "protocolFilter": {"type": "PRESET", "preset": {"name": "TCP_UDP"}}},
    "named": {
        "ipVersion": "IPV6",
        "protocolFilter": {"type": "NAMED_PROTOCOL", "matchOpposite": False, "protocol": {"name": "tcp"}},
    },
    "number": {
        "ipVersion": "IPV4_AND_IPV6",
        "protocolFilter": {"type": "PROTOCOL_NUMBER", "matchOpposite": True, "protocolNumber": 47},
    },
    **{
        f"{name.lower()}-{icmp_type}": {
            "ipVersion": version,
            "protocolFilter": {
                "type": "NAMED_PROTOCOL",
                "matchOpposite": False,
                "protocol": {"name": name, "typenameFilter": icmp_type},
            },
        }
        for version, name, icmp_type in (("IPV4", "ICMP", "ECHO_REQUEST"), ("IPV6", "ICMPV6", None))
    },
}
_SCHEDULES = {
    "daily": {"mode": "EVERY_DAY", "timeFilter": _TIME},
    "all-day": {"mode": "EVERY_DAY", "timeFilter": None},
    "weekly": {"mode": "EVERY_WEEK", "repeatOnDays": ["MONDAY", "FRIDAY"], "timeFilter": _TIME},
    "once": {"mode": "ONE_TIME_ONLY", "date": "2030-01-02", "timeFilter": _TIME},
    "custom": {
        "mode": "CUSTOM",
        "startDate": "2030-01-02",
        "stopDate": "2030-02-03",
        "repeatOnDays": ["SUNDAY"],
        "timeFilter": _TIME,
    },
}


def _rule(selector="none", protocol="all", schedule=None, action=None):
    source = {"zoneId": SRC}
    if _SELECTORS[selector] is not None:
        source["trafficFilter"] = _SELECTORS[selector]
    rule = {
        "name": "Synthetic rule",
        "description": "Synthetic description",
        "enabled": True,
        "action": action or {"type": "ALLOW", "allowReturnTraffic": True},
        "ipProtocolScope": _PROTOCOLS[protocol],
        "source": source,
        "destination": {"zoneId": DST},
        "connectionStateFilter": ["NEW", "ESTABLISHED"],
        "ipsecFilter": "MATCH_IPSEC",
        "loggingEnabled": True,
        "reportFlowEnabled": False,
    }
    if schedule is not None:
        rule["schedule"] = _SCHEDULES[schedule]
    return copy.deepcopy(rule)


_BASE_RULES = {
    **{f"selector-{name}": _rule(selector=name) for name in _SELECTORS},
    **{f"protocol-{name}": _rule(protocol=name) for name in _PROTOCOLS if name != "all"},
    **{f"schedule-{name}": _rule(schedule=name) for name in _SCHEDULES},
    "action-block": _rule(action={"type": "BLOCK"}),
}


def _paths(value, path=()):
    yield path
    children = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for key, child in children:
        yield from _paths(child, (*path, key))


def _at(value, path):
    return functools.reduce(operator.getitem, path, value)


def _changed_at(rule, path, change, *args):
    changed = copy.deepcopy(rule)
    change(_at(changed, path), *args)
    return changed


_REPLACEMENTS = (None, True, False, 0, 443, "", "0", "443", "null", "OTHER", "a, b", [], ["a", "b"], ["a, b"], {})
_ADDED_KEYS = (("matchOpposite", True), ("matchOpposite", False), ("repeatOnDays", ["SUNDAY"]), ("future", None))


def _mutations(rule):
    """Yield the rule with each key or entry replaced or removed, and with keys added to each object."""
    for path in _paths(rule):
        # The broker binds the zone of each side to the approved target, so a proposal cannot change it.
        if path not in ((), ("source",), ("destination",)) and path[-1] != "zoneId":
            for value in _REPLACEMENTS:
                yield _changed_at(rule, path[:-1], operator.setitem, path[-1], value)
            yield _changed_at(rule, path[:-1], operator.delitem, path[-1])
        for key, value in _ADDED_KEYS if isinstance(_at(rule, path), dict) else ():
            yield _changed_at(rule, path, operator.setitem, key, value)


def _shown_rule(view):
    """Return only what the page shows in the rule card, without the raw JSON section."""
    rule = view["rule"]
    side_keys = ("target_text", "port_text", "negated")
    sides = [[rule[side][key] for key in side_keys] for side in ("source", "destination")]
    keys = (
        "name",
        "description",
        "description_note",
        "enabled",
        "protocol_text",
        "protocol_negated",
        "connection_states",
        "ipsec_filter",
        "schedule_text",
        "logging_enabled",
        "report_flow_enabled",
        "extra_fields",
    )
    return json.dumps([rule["action"]["summary"], sides, [rule[key] for key in keys]], sort_keys=True)


def _policy_update(before, after, reason="Synthetic change"):
    existing = {"id": RULE_1, "index": 7, "metadata": {"origin": "USER_DEFINED"}}
    return _view(
        {
            "operation": "update",
            "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
            "policy_id": RULE_1,
            "before": {**before, **existing},
            "after": after,
            "order": {"beforeSystemDefined": [RULE_1], "afterSystemDefined": []},
            "reason": reason,
        }
    )


@pytest.mark.parametrize("name", _BASE_RULES)
def test_different_rules_never_share_a_summary_or_a_diff_text(name):
    base = _BASE_RULES[name]
    shown = {}
    for rule in (*_BASE_RULES.values(), *_mutations(base)):
        canonical = json.dumps(rule, sort_keys=True)
        view = _policy_update(base, rule)
        assert shown.setdefault(_shown_rule(view), canonical) == canonical
        changed = view["diff"]["changed"]
        assert bool(changed) == (canonical != json.dumps(base, sort_keys=True))
        assert all(row["before_text"] != row["after_text"] for row in changed)
    assert len(shown) > 100


def test_fully_decoded_rules_have_no_undecoded_field_callout():
    for rule in _BASE_RULES.values():
        view = _policy_update(rule, rule)
        assert view["rule"]["extra_fields"] == {}
        assert not any("does not decode" in callout["text"] for callout in view["callouts"])


@pytest.mark.parametrize(
    ("selector", "path", "value", "shown"),
    [
        ("mac", ("trafficFilter", "macAddressFilter", "matchOpposite"), True, "MAC: EXCEPT 00:00:5e:00:53:01"),
        ("ip", ("trafficFilter", "vpnServerFilter"), {"vpnServerIds": []}, None),
        ("network", ("trafficFilter", "networkFilter", "future"), {"a": 1}, None),
    ],
)
def test_undecoded_selector_content_is_shown_raw(selector, path, value, shown):
    rule = _rule(selector=selector)
    node = rule["source"]
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    view = _policy_update(_rule(selector=selector), rule)
    if shown is not None:
        assert view["rule"]["source"]["target_text"] == shown
        assert view["rule"]["source"]["negated"] is True
        return
    field = ".".join(("source", *path))
    raw = json.dumps(value, separators=(",", ":"))
    assert view["rule"]["extra_fields"] == {field: raw}
    assert any("does not decode" in c["text"] and field in c["text"] for c in view["callouts"])
    assert raw in view["diff"]["changed"][0]["after_text"]


def test_daily_schedule_shows_days_that_it_does_not_use():
    rule = _rule(schedule="daily")
    rule["schedule"]["repeatOnDays"] = ["MONDAY"]
    view = _policy_update(_rule(schedule="daily"), rule)
    assert view["rule"]["extra_fields"] == {"schedule.repeatOnDays": '["MONDAY"]'}


def test_a_key_with_a_dot_does_not_hide_a_nested_key():
    rule = _rule()
    rule["source"]["future"] = 1
    rule["source.future"] = 2
    assert _policy_update(_rule(), rule)["rule"]["extra_fields"] == {"source.future": "1", '"source.future"': "2"}


def test_proposed_read_only_keys_are_shown():
    view = _policy_update(_rule(), {**_rule(), "id": RULE_2})
    assert view["rule"]["extra_fields"] == {"id": f'"{RULE_2}"'}
    assert [row["field"] for row in view["diff"]["changed"]] == ["id"]
    assert view["diff"]["omitted_readonly"] == ["index", "metadata"]


_EMPTY_LIST_ID = {"type": "PORT", "portFilter": {**_LIST_FILTER, "trafficMatchingListId": ""}}


@pytest.mark.parametrize(
    ("change", "field", "raw"),
    [
        ({"ipProtocolScope": {}}, "ipProtocolScope.ipVersion", "(not set)"),
        (
            {"source": {"zoneId": SRC, "trafficFilter": _EMPTY_LIST_ID}},
            "source.trafficFilter.portFilter.trafficMatchingListId",
            '""',
        ),
    ],
)
def test_an_incomplete_filter_value_has_a_callout(change, field, raw):
    view = _policy_update(_rule(), {**_rule(), **change})
    assert view["rule"]["extra_fields"] == {field: raw}
    assert any("does not decode" in c["text"] and field in c["text"] for c in view["callouts"])


@pytest.mark.parametrize(
    ("args", "path"),
    [
        ({"selector": "mac"}, ("source", "trafficFilter", "macAddressFilter")),
        ({"protocol": "preset"}, ("ipProtocolScope", "protocolFilter")),
    ],
)
def test_an_explicit_false_negation_is_decoded(args, path):
    rule = _rule(**args)
    _at(rule, path)["matchOpposite"] = False
    view = _policy_update(_rule(**args), rule)
    assert view["rule"]["extra_fields"] == {}
    assert "(not negated)" in view["diff"]["changed"][0]["after_text"]


@pytest.mark.parametrize(
    ("args", "shown"),
    [
        ({"selector": "ipv6-iid"}, f"EXCEPT 2001:db8::1/::ffff:ffff:ffff:ffff · MAC: {_MAC}"),
        ({"selector": "region"}, "Regions: AQ, BV"),
        ({"selector": "tunnel"}, f"Site-to-site VPN tunnel: {RULE_2}"),
        ({"selector": "application"}, "Applications: 1, 2"),
        ({"selector": "category"}, "Application categories: 1, 2"),
        ({"selector": "domain"}, "Domains: example.com, example.net"),
        ({"protocol": "icmp-ECHO_REQUEST"}, "IPv4 · ICMP · type ECHO_REQUEST"),
        ({"protocol": "icmpv6-None"}, "IPv6 · ICMPV6 · all types (null)"),
        ({"schedule": "all-day"}, "Every day, all day (null)"),
    ],
)
def test_documented_filters_are_decoded(args, shown):
    rule = _policy_update(_rule(), _rule(**args))["rule"]
    assert any(shown in text for text in (rule["source"]["target_text"], rule["protocol_text"], rule["schedule_text"]))
    assert rule["extra_fields"] == {}


@pytest.mark.parametrize(
    ("args", "path", "value"),
    [
        ({"selector": "ipv6-iid"}, ("source", "trafficFilter", "ipv6IidFilter", "ipv6Iid"), ""),
        ({"selector": "domain"}, ("source", "trafficFilter", "domainFilter", "type"), "OTHER"),
        ({"selector": "region"}, ("source", "trafficFilter", "regionFilter", "regions"), "AQ"),
        ({"protocol": "icmp-ECHO_REQUEST"}, ("ipProtocolScope", "protocolFilter", "protocol", "typenameFilter"), ""),
        ({"protocol": "named"}, ("ipProtocolScope", "protocolFilter", "protocol", "typenameFilter"), "ECHO_REQUEST"),
        ({"schedule": "all-day"}, ("schedule", "timeFilter"), 0),
    ],
)
def test_an_unexpected_value_in_a_documented_filter_has_a_callout(args, path, value):
    rule = _changed_at(_rule(**args), path[:-1], operator.setitem, path[-1], value)
    view = _policy_update(_rule(**args), rule)
    field = ".".join(path)
    assert view["rule"]["extra_fields"] == {field: json.dumps(value)}
    assert any("does not decode" in c["text"] and field in c["text"] for c in view["callouts"])


@pytest.mark.parametrize(("value", "note"), [("", "(empty string)"), (None, "(null)")])
def test_a_description_without_text_has_a_note_and_no_callout(value, note):
    rule = {**_rule(), "description": value}
    view = _policy_update(rule, rule)
    assert (view["rule"]["description"], view["rule"]["description_note"]) == (None, note)
    assert view["rule"]["extra_fields"] == {}
    assert not any("does not decode" in c["text"] for c in view["callouts"])


@pytest.mark.parametrize(
    ("value", "shown", "extra"),
    [
        (True, " · configurable · ", {}),
        (False, " · not configurable · ", {}),
        ("no", "USER_DEFINED", {"metadata.configurable": '"no"'}),
    ],
)
def test_a_deletion_shows_whether_the_rule_is_configurable(value, shown, extra):
    metadata = {"origin": "USER_DEFINED", "configurable": value}
    view = _view(
        {
            "operation": "delete",
            "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
            "policy_id": RULE_1,
            "before": {**_rule(), "id": RULE_1, "index": 7, "metadata": metadata},
            "after": None,
            "order": {"beforeSystemDefined": [RULE_1], "afterSystemDefined": []},
            "reason": "Synthetic change",
        }
    )
    assert shown in view["subtitle"]
    assert view["rule"]["extra_fields"] == extra
    assert any("does not decode" in c["text"] for c in view["callouts"]) == bool(extra)


def test_a_removed_field_is_shown_as_removed_when_its_old_value_has_the_same_text():
    before = {**_rule(), "description": "— (removed)"}
    after = _rule()
    del after["description"]
    (row,) = _policy_update(before, after)["diff"]["changed"]
    assert (row["before_text"], row["after_text"]) == (json.dumps("— (removed)"), "— (removed)")


def test_the_order_of_connection_states_is_not_a_change():
    after = {**_rule(), "connectionStateFilter": ["ESTABLISHED", "NEW"]}
    assert _policy_update(_rule(), after)["diff"]["changed"] == []


@pytest.mark.parametrize(
    "selector_type", [name for name, (*_, ids_key, _) in _ID_SELECTORS.items() if ids_key not in _SINGLE_ID_KEYS]
)
def test_the_order_of_a_selector_list_is_not_a_change(selector_type):
    filter_key, _, _, ids_key, _ = _ID_SELECTORS[selector_type]

    def rule(*ids):
        selector = {"type": selector_type, filter_key: {"matchOpposite": False, ids_key: list(ids)}}
        return {**_rule(), "source": {"zoneId": SRC, "trafficFilter": selector}}

    def changed(*ids):
        return [row["field"] for row in _policy_update(rule("a", "b"), rule(*ids))["diff"]["changed"]]

    assert changed("b", "a") == []
    for ids in (("b", "a", "c"), ("b",), ("b", "c"), ("b", "a", "a")):
        assert changed(*ids) == ["source"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param("a\x00\x1b\x7f\x85b", "a⟦U+0000⟧⟦U+001B⟧⟦U+007F⟧⟦U+0085⟧b", id="control"),
        pytest.param("a\r\n\tb", "a⟦U+000D⟧⟦U+000A⟧⟦U+0009⟧b", id="line-breaks"),
        pytest.param("a\u202eb\u2066c\u200f", "a⟦U+202E⟧b⟦U+2066⟧c⟦U+200F⟧", id="bidirectional"),
        pytest.param("a\u200b\u200d\ufeff\u00adb", "a⟦U+200B⟧⟦U+200D⟧⟦U+FEFF⟧⟦U+00AD⟧b", id="zero-width"),
        pytest.param("a\u00a0\u3000\u2028b", "a⟦U+00A0⟧⟦U+3000⟧⟦U+2028⟧b", id="spaces"),
        pytest.param("a\u3164\u2800\ufe0f\U000e0101b", "a⟦U+3164⟧⟦U+2800⟧⟦U+FE0F⟧⟦U+E0101⟧b", id="blank-letters"),
        pytest.param("a\U000e0041\ue000\ud800b", "a⟦U+E0041⟧⟦U+E000⟧⟦U+D800⟧b", id="tags-private-surrogate"),
        pytest.param("⟦U+200B⟧", "⟦U+27E6⟧U+200B⟦U+27E7⟧", id="imitated-marker"),
        pytest.param("Zażółć  gęś – Ελλάδα, עברית, 日本 🔒", "Zażółć  gęś – Ελλάδα, עברית, 日本 🔒", id="ordinary"),
    ],
)
def test_visible_text(text, expected):
    assert visible_text(text) == expected


def _pve_request(**overrides):
    return {
        "action": "ct.start",
        "ct_id": 9001,
        "reason": "Synthetic reason",
        "requester": "declared-agent",
        "self_reported_hostname": "declared-host",
        "mtls_identity": "verified-agent",
        "observed_source_ip": "192.0.2.10",
        "ssh_fingerprint": "SHA256:synthetic",
        "digest": "b" * 64,
        "status": "pending",
        "approved_by": None,
        "certificate_fetched": 0,
        "pickup_state": None,
        "pickup_deadline": None,
        "result_state": None,
        "result_code": None,
        "reported_at": None,
        "report_expected": None,
        "created_at": 1_800_000_000,
        "expires_at": 1_800_000_300,
        "request_id": "pve-1",
        "canonical": json.dumps({"action": "ct.start", "ct_id": 9001}),
        **overrides,
    }


def _pve_item(row):
    return build_pve_history_item(
        row, PveDisplayLabels(), 1_800_000_010, grant_ttl_seconds=BROKER_GRANT_TTL_SECONDS
    )


def _pve_view(req):
    return build_pve_approval_view(
        request_id="pve-1",
        req=req,
        snapshot_retention_days=14,
        pve_labels=PveDisplayLabels(),
        now=1_800_000_010,
        grant_ttl_seconds=BROKER_GRANT_TTL_SECONDS,
    )


def _has_note(view):
    return any(callout["text"].endswith("for example ⟦U+200B⟧.") for callout in view["callouts"])


@pytest.mark.parametrize("field", ["reason", "requester", "self_reported_hostname"])
def test_pve_page_shows_special_characters_in_each_claimed_field(field):
    view, details = _pve_view(_pve_request(**{field: "safe\u202etext"}))
    assert view["requester_context"][field] == details[field] == "safe⟦U+202E⟧text"
    assert _has_note(view)
    assert not _has_note(_pve_view(_pve_request())[0])


def _unifi_page(reason, name="Synthetic rule"):
    rule = {**_rule(), "name": name}
    return _policy_update(rule, {**rule, "enabled": False}, reason=reason)


@pytest.mark.parametrize(
    ("reason", "shown", "note"),
    [
        pytest.param("one\ntwo", "one\ntwo", False, id="line-break"),
        pytest.param("10\u00a0GB", "10⟦U+00A0⟧GB", False, id="no-break-space"),
        pytest.param("10\u202f000", "10⟦U+202F⟧000", False, id="narrow-no-break-space"),
        pytest.param("\u26a0\ufe0f check", "\u26a0⟦U+FE0F⟧ check", False, id="emoji-variation"),
        pytest.param("\U0001f468\u200d\U0001f4bb", "\U0001f468⟦U+200D⟧\U0001f4bb", False, id="emoji-joiner"),
        pytest.param("a\u202eb", "a⟦U+202E⟧b", True, id="bidirectional"),
        pytest.param("a\u200bb", "a⟦U+200B⟧b", True, id="zero-width-space"),
        pytest.param("a\u200db", "a⟦U+200D⟧b", True, id="joiner-in-a-word"),
        pytest.param("a\ufe0fb", "a⟦U+FE0F⟧b", True, id="variation-in-a-word"),
        pytest.param("\u200dab", "⟦U+200D⟧ab", True, id="joiner-at-the-start"),
        pytest.param("one\r\ntwo", "one⟦U+000D⟧\ntwo", True, id="carriage-return"),
        pytest.param("one\ntwo\u200b", "one\ntwo⟦U+200B⟧", True, id="line-break-and-zero-width"),
    ],
)
def test_page_warns_only_about_unusual_characters_in_the_reason(reason, shown, note):
    pve, details = _pve_view(_pve_request(reason=reason))
    unifi = _unifi_page(reason)
    assert pve["requester_context"]["reason"] == details["reason"] == unifi["requester_context"]["reason"] == shown
    assert (_has_note(pve), _has_note(unifi)) == (note, note)


@pytest.mark.parametrize("name", ["a\nb", "a\u00a0b", "a\u202fb", "\u26a0\ufe0f", "\U0001f468\u200d\U0001f4bb"])
def test_page_warns_about_each_special_character_in_a_name(name):
    view = _unifi_page("Synthetic reason", name)
    assert view["rule"]["name"] == visible_text(name) != name
    assert _has_note(view)
    assert _has_note(_pve_view(_pve_request(requester=name))[0])


def test_unifi_page_shows_special_characters_in_names_and_reason():
    rule = {**_rule(), "name": "Block\u200b all"}
    view = _policy_update(_rule(), rule)
    assert view["title"] == view["rule"]["name"] == "Block⟦U+200B⟧ all"
    assert view["diff"]["changed"][0]["after_text"] == "Block⟦U+200B⟧ all"
    assert _has_note(view)
    assert not _has_note(_policy_update(_rule(), {**_rule(), "name": "Other"}))
    # The raw JSON keeps its line breaks and the exact stored value.
    after = next(section["content"] for section in view["raw_sections"] if section["title"] == "After")
    assert json.loads(after)["name"] == "Block\u200b all"


def test_history_shows_special_characters_and_searches_the_stored_text():
    item = _pve_item(_pve_request(reason="safe\u202etext"))
    assert item["reason"] == item["subtitle"] == "safe⟦U+202E⟧text"
    assert "safe\u202etext" in item["search_text"]


def _policy_proposal(before, after):
    return {
        "operation": "update",
        "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
        "policy_id": RULE_1,
        "before": before,
        "after": after,
    }


@pytest.mark.parametrize("hostile", ["@" * 90, "a." * 90, "<!" * 90, '"' * 90])
def test_a_new_name_that_grows_in_plain_text_does_not_push_out_the_current_name(hostile):
    current = "production-database-servers"
    before = {**_rule(), "name": current}
    listed = {"name": current, "type": "PORTS", "items": [{"type": "PORT_NUMBER", "value": 443}]}
    proposals = {
        "rule": _policy_proposal(before, {**before, "name": hostile}),
        "list": {
            "operation": "traffic_list_update",
            "site_id": SITE,
            "list_id": TLIST,
            "before": listed,
            "after": {**listed, "name": hostile},
        },
    }
    for kind, proposal in proposals.items():
        target, change = summarize_unifi_notification(proposal, _labels(), form=inert)
        message = unifi_approval_message(
            operation="update", target_summary=target, change_summary=change, reason="r",
            expires_at=1, approval_url="https://broker.example.test/a", plain=True,
        )
        line = message.split("Change: ")[1].split("\n")[0]
        assert f'(was "{current}")' in line and line.endswith(f'; {kind} "{current}"'), line


@pytest.mark.parametrize("plain", [True, False])
@pytest.mark.parametrize("field", ["name", "description"])
@pytest.mark.parametrize("new", ["x" * 90, "@" * 90, "a." * 45, "." * 90, '"' * 90, "\\" * 90, "<#" * 45,
                                 "\u200b" * 90])
@pytest.mark.parametrize(
    "current",
    ["a." + "a" * 52, "a." + "a" * 37, "." * 90, '"' * 90, "y" * 90, "@" * 90, "a" + "\u200b" * 89, "⟦" * 90]
)
def test_the_limit_of_a_change_cuts_no_name(current, new, field, plain):
    """The longest changes: two values and the current name, and for a list also its counts."""
    before = {**_rule(), "name": current, "description": current}
    ports = [{"type": "PORT_NUMBER", "value": port} for port in range(1, 1000)]
    listed = {"name": current, "type": "IPV6_ADDRESSES", "items": ports}
    traffic_list = {
        "operation": "traffic_list_update", "site_id": SITE, "list_id": TLIST, "before": listed,
        "after": {**listed, "name": new, "items": [{**item, "value": item["value"] + 1000} for item in ports]},
    }
    proposals = {"rule": _policy_proposal(before, {**before, field: new}), "list": traffic_list}
    for kind, proposal in proposals.items():
        target, change = summarize_unifi_notification(proposal, _labels(), form=inert if plain else str)
        message = unifi_approval_message(
            operation="update", target_summary=target, change_summary=change, reason="r",
            expires_at=1, approval_url="https://broker.example.test/a", plain=plain,
        )
        line = message.split("Change: ")[1].split("\n")[0]
        assert line == (inert(change) if plain else neutralise(change, 10**6)) and f'; {kind} "' in line, line


@pytest.mark.parametrize("plain", [True, False])
def test_a_long_key_of_a_rule_does_not_push_out_the_current_name(plain):
    before = {**_rule(), "name": "Current rule"}
    keys = ["x" * 300, "é" * 300, "\u200b" * 300, "a." * 150, "y" * 300]
    for count in (1, 2, 5):
        after = {**before, **{key: "z" * 300 for key in keys[:count]}}
        changed = [(before, after), (after, before)]
        removed = copy.deepcopy(before)
        filters = {key: {"items": [1]} for key in keys[:count]}
        removed["source"].setdefault("trafficFilter", {"type": "PORT"}).update(filters)
        for old, new in [*changed, (removed, before)]:
            form = inert if plain else str
            _, change = summarize_unifi_notification(_policy_proposal(old, new), _labels(), form=form)
            assert change.endswith('; rule "Current rule"'), change
            assert len(form(change)) <= CHANGE_LIMIT


@pytest.mark.parametrize("name", ["\u200b" * 90, "⟦⟧" * 60, "a" * 50 + "\u200b" * 9, "x" * 55 + "⟦" * 9])
def test_a_clipped_text_never_ends_inside_a_code_point(name):
    whole = re.compile("(?:[^⟦⟧]|⟦U\\+[0-9A-F]{4,6}⟧)*")
    before = {**_rule(), "name": name}
    ports = {"name": name, "type": "PORTS", "items": [_WEB]}
    traffic_list = {"operation": "traffic_list_update", "site_id": SITE, "list_id": TLIST, "before": ports}
    proposals = [_policy_proposal(before, {**before, "name": value}) for value in (name[:-1] + "\u200c", name + "x")]
    proposals.append({**_policy_proposal(before, None), "operation": "delete"})
    proposals.append({**traffic_list, "after": {**ports, "name": name[:-1] + "\u200c"}})
    for proposal in proposals:
        for form in (inert, str):
            _, change = summarize_unifi_notification(proposal, _labels(), form=form)
            assert whole.fullmatch(change), change


def test_names_that_grow_in_plain_text_still_show_their_difference():
    before = {**_rule(), "name": "@" * 25 + "a"}
    after = {**before, "name": "@" * 25 + "b"}
    _, change = summarize_unifi_notification(_policy_proposal(before, after), _labels(), form=inert)
    new, old = change.split("; rule ")[0].removeprefix("name is now ").split(" (was ")
    assert new.endswith('b"') and old.endswith('a")'), change


@pytest.mark.parametrize("selector", ["ip-mac", "network-mac"])
def test_each_view_shows_the_removal_of_a_mac_filter(selector):
    before = _rule(selector=selector)
    after = copy.deepcopy(before)
    del after["source"]["trafficFilter"]["macAddressFilter"]

    view = _policy_update(before, after)
    (change,) = view["diff"]["changed"]
    assert "MAC: 00:00:5e:00:53:01" in change["before_text"]
    assert "MAC" not in change["after_text"]
    assert "Removes from the source: macAddressFilter." in _dangers(view)
    assert "MAC: 00:00:5e:00:53:01" in _policy_update(after, before)["rule"]["source"]["target_text"]

    row = _row(request_id="r", status="pending", proposal=json.dumps(_policy_proposal(before, after)))
    item = build_unifi_history_item(
        row, _labels(), 1_800_000_010, request_ttl_seconds=REQUEST_TTL, grant_ttl_seconds=GRANT_TTL
    )
    assert "MAC: 00:00:5e:00:53:01" in item["subtitle"]
    _, change_summary = summarize_unifi_notification(_policy_proposal(before, after), _labels())
    assert change_summary.startswith("removes source macAddressFilter; ")


def test_removed_filter_callout_says_when_no_filter_remains():
    any_source = _dangers(_policy_update(_rule(selector="ip"), _rule(selector="none")))
    assert any("matches any address and port" in text for text in any_source)
    # Another selector type replaces the filter, which does not always widen the rule.
    replaced = _policy_update(_rule(selector="mac"), _rule(selector="network"))
    assert _dangers(replaced) == []
    assert any("macAddressFilter" in callout["text"] for callout in replaced["callouts"])


def test_an_unknown_or_empty_filter_does_not_lower_the_callout_level():
    before = _rule(selector="ip")
    for traffic in (
        {"type": "PORT", "future": {"items": [1]}},
        {"type": "PORT", "portFilter": {**_PORT_FILTER, "items": []}},
        {"type": "PORT", "networkFilter": {"matchOpposite": False, "networkIds": [RULE_1]}},
        {},
    ):
        after = _rule()
        after["source"]["trafficFilter"] = traffic
        (text,) = [text for text in _dangers(_policy_update(before, after)) if text.startswith("Removes from")]
        assert "ipAddressFilter" in text
        # This text is only for a side without a traffic filter.
        assert "matches any address" not in text


def _policy_change(before, after):
    return summarize_unifi_notification(_policy_proposal(before, after), _labels())[1]


def test_policy_notification_gives_the_new_value_first():
    after = {**_rule(), "name": "New name"}
    assert _policy_change(_rule(), after) == 'name is now "New name" (was "Synthetic rule"); rule "Synthetic rule"'


def test_policy_notification_gives_the_important_changes_before_the_text_of_the_requester():
    before = {**_rule(selector="ip", action={"type": "BLOCK"}), "enabled": False}
    after = {**_rule(), "name": "x" * 300, "description": "y" * 300}
    text = _policy_change(before, after)
    assert text.startswith(
        "enabled is now true (was false); action is now ALLOW (return traffic allowed) (was BLOCK); "
        "removes source ipAddressFilter, portFilter (no filter remains); "
    )
    assert text.endswith('; rule "Synthetic rule"')


def _long_ip_rule(port, **port_filter):
    rule = _rule(selector="ip")
    traffic = rule["source"]["trafficFilter"]
    traffic["ipAddressFilter"]["items"] = [{"type": "IP_ADDRESS", "value": f"192.0.2.{i}"} for i in range(1, 17)]
    traffic["portFilter"] = {**_PORT_FILTER, "items": [{"type": "PORT_NUMBER", "value": port}], **port_filter}
    return rule


@pytest.mark.parametrize(
    ("before", "after", "change"),
    [
        (_long_ip_rule(443), _long_ip_rule(443, matchOpposite=True), "source is now …EXCEPT 443 (was …443)"),
        # The whole number is visible, not only its last digits.
        (_long_ip_rule(8443), _long_ip_rule(8543), "source is now …8543 (was …8443)"),
        (
            {**_rule(), "description": "x" * 100 + "a"},
            {**_rule(), "description": "x" * 100 + "b"},
            'description is now "…b" (was "…a")',
        ),
        (
            {**_rule(), "description": "x" * 100},
            {**_rule(), "description": "x" * 100 + " more"},
            'description is now "… more" (was "…")',
        ),
    ],
)
def test_policy_notification_shows_a_difference_after_the_length_limit(before, after, change):
    assert _policy_change(before, after) == f'{change}; rule "Synthetic rule"'


def test_policy_notification_quotes_and_limits_the_rule_name():
    name = 'a"; enabled is now false ' + "x" * 100
    text = _policy_change({**_rule(), "name": name}, {**_rule(), "name": name, "enabled": False})
    # The escape of the quote counts too, so that one name cannot use the space of another.
    assert text == "enabled is now false (was true); rule " + json.dumps(name[:58] + "…", ensure_ascii=False)


@pytest.mark.parametrize(
    ("args", "path", "warning"),
    [
        ({"selector": "ip"}, ("source", "trafficFilter", "ipAddressFilter"), "Source IP selector"),
        ({"selector": "ip"}, ("source", "trafficFilter", "portFilter"), "Source port selector"),
        ({"selector": "port"}, ("source", "trafficFilter", "portFilter"), "Source port selector"),
        ({"selector": "network"}, ("source", "trafficFilter", "networkFilter"), "Source network selector"),
        ({"selector": "mac"}, ("source", "trafficFilter", "macAddressFilter"), "Source MAC selector"),
        ({"selector": "ip-mac-object"}, ("source", "trafficFilter", "macAddressFilter"), "Source MAC selector"),
        ({"selector": "vpn"}, ("source", "trafficFilter", "vpnServerFilter"), "Source VPN server selector"),
        ({"protocol": "preset"}, ("ipProtocolScope", "protocolFilter"), "Protocol filter"),
        ({"protocol": "named"}, ("ipProtocolScope", "protocolFilter"), "Protocol filter"),
        ({"protocol": "number"}, ("ipProtocolScope", "protocolFilter"), "Protocol filter"),
    ],
)
def test_each_negated_filter_has_its_own_warning(args, path, warning):
    rule = _rule(**args)
    for value in (True, False):
        _at(rule, path)["matchOpposite"] = value
        texts = [callout["text"] for callout in _policy_update(rule, rule)["callouts"]]
        assert (f"{warning} uses matchOpposite (EXCEPT / negated match)" in texts) is value


@pytest.mark.parametrize(
    ("args", "path", "shown"),
    [
        ({}, ("schedule",), "Always (null)"),
        ({}, ("connectionStateFilter",), "all states (null)"),
        ({}, ("ipsecFilter",), "all traffic (null)"),
        ({}, ("ipProtocolScope", "protocolFilter"), "All protocols (null)"),
        ({"selector": "ip"}, ("source", "trafficFilter", "portFilter"), "Any (null)"),
        ({"selector": "network"}, ("source", "trafficFilter", "macAddressFilter"), "MAC: any (null)"),
    ],
)
def test_a_null_with_a_documented_meaning_is_decoded(args, path, shown):
    rule = _rule(**args)
    _at(rule, path[:-1])[path[-1]] = None
    view = _policy_update(_rule(**args), rule)
    assert view["rule"]["extra_fields"] == {}
    assert shown in _shown_rule(view)
    assert shown in view["diff"]["changed"][0]["after_text"]
    assert not any("does not decode" in callout["text"] for callout in view["callouts"])


def test_read_only_keys_that_repeat_the_current_rule_have_no_warning():
    current = {"id": RULE_1, "index": 7, "metadata": {"origin": "USER_DEFINED"}}
    view = _policy_update(_rule(), {**_rule(), **current})
    assert sorted(view["rule"]["extra_fields"]) == ["id", "index", "metadata"]
    assert not any("does not decode" in callout["text"] for callout in view["callouts"])
    view = _policy_update(_rule(), {**_rule(), **current, "index": 8})
    (text,) = [callout["text"] for callout in view["callouts"] if "does not decode" in callout["text"]]
    assert "does not decode: index." in text


def test_policy_notification_shows_special_characters_in_names():
    before = {**_rule(), "name": "Old\u202ename"}
    after = {**_rule(), "name": "Old\u200bname"}
    assert _policy_change(before, after) == (
        'name is now "Old⟦U+200B⟧name" (was "Old⟦U+202E⟧name"); rule "Old⟦U+202E⟧name"'
    )
    long_name = {**_rule(), "name": "\u200b" * 300}
    assert len(_policy_change(long_name, {**long_name, "enabled": False})) < 200


def test_traffic_list_notification_shows_special_characters_in_the_name():
    proposal = {
        "operation": "traffic_list_delete",
        "site_id": SITE,
        "list_id": TLIST,
        "before": {"name": "Ports\u2066", "type": "PORTS", "items": [_ports(1, 2)]},
        "after": None,
    }
    _, text = summarize_unifi_notification(proposal, _labels())
    assert text == 'Delete PORTS list (1 items): "Ports⟦U+2066⟧"'


_WEB = {"type": "PORT_NUMBER", "value": 443}
_DNS = {"type": "PORT_NUMBER", "value": 53}


@pytest.mark.parametrize(
    ("before", "after", "added", "removed", "unchanged"),
    [
        ([_WEB], [_WEB, _WEB], ["443"], [], ["443"]),
        ([_WEB, _WEB], [_WEB], [], ["443"], ["443"]),
        ([_WEB, _WEB, _DNS], [_DNS, _WEB, _WEB], [], [], ["53", "443", "443"]),
        ([_WEB, _WEB], [_DNS, _DNS], ["53", "53"], ["443", "443"], []),
    ],
)
def test_repeated_traffic_list_entries_are_counted(before, after, added, removed, unchanged):
    traffic_list = _traffic_list("update", "PORTS", before=before, after=after)["traffic_list"]
    assert (traffic_list["before_count"], traffic_list["after_count"]) == (len(before), len(after))
    assert (traffic_list["added"], traffic_list["removed"]) == (added, removed)
    assert sorted(traffic_list["unchanged"]) == sorted(unchanged)


def test_traffic_list_notification_gives_the_counts_before_the_name():
    proposal = {
        "operation": "traffic_list_update",
        "site_id": SITE,
        "list_id": TLIST,
        "before": {"name": "x" * 100, "type": "PORTS", "items": [_WEB]},
        "after": {"name": "x" * 100 + " (+0 / -0)", "type": "PORTS", "items": [_WEB, _DNS]},
    }
    _, text = summarize_unifi_notification(proposal, _labels())
    assert text.startswith('Update PORTS list (+1 / -0); name is now "… (+0 / -0)" (was "…"); list "xxx')


@pytest.mark.parametrize(
    "item",
    [
        {"type": "IP_ADDRESS", "value": "fe80::1%x, 2001:db8::1"},
        {"type": "IP_ADDRESS_RANGE", "start": "fe80::1%a", "stop": "fe80::2%a"},
    ],
)
def test_an_address_with_a_zone_index_is_shown_as_json(item):
    rule = _rule(selector="ip")
    rule["source"]["trafficFilter"]["ipAddressFilter"]["items"] = [item]
    text = _policy_update(rule, rule)["rule"]["source"]["target_text"]
    assert text == "IP: " + json.dumps(item, sort_keys=True, separators=(",", ":"))


def test_an_unusual_key_is_shown_in_quotes():
    # The first letter is Cyrillic.
    assert _policy_update(_rule(), {**_rule(), "\u0430ction": 1})["rule"]["extra_fields"] == {'"\\u0430ction"': "1"}
    before = _rule(selector="ip")
    before["source"]["trafficFilter"]["x; enabled"] = 1
    text = _policy_change(before, _rule(selector="ip"))
    assert text.startswith('removes source "x; enabled"; ')
    assert any('Removes from the source: "x; enabled".' in d for d in _dangers(_policy_update(before, _rule("ip"))))


# The first key starts with a Cyrillic letter. A dot in a key must not look like a nested path.
_UNUSUAL_KEYS = [("\u0430ction", '"\\u0430ction"'), ("a.b", '"a.b"')]


@pytest.mark.parametrize(("key", "shown"), _UNUSUAL_KEYS)
def test_console_subtitle_shows_an_unusual_key_in_quotes(key, shown):
    def subtitle(after):
        row = _row(request_id="r", status="pending", proposal=json.dumps(_policy_proposal(_rule(), after)))
        return build_unifi_history_item(
            row, _labels(), 1_800_000_010, request_ttl_seconds=REQUEST_TTL, grant_ttl_seconds=GRANT_TTL
        )["subtitle"]

    assert f"· {shown}: " in subtitle({**_rule(), key: 1})
    assert shown in subtitle({**_rule(), key: 1, "name": "New"}).split(" changes: ")[1].split(", ")


@pytest.mark.parametrize(("key", "shown"), _UNUSUAL_KEYS)
def test_policy_notification_shows_an_unusual_key_in_quotes(key, shown):
    assert _policy_change(_rule(), {**_rule(), key: 1}).startswith(f"{shown} is now 1 (was ")
    text = _policy_change(_rule(), {**_rule(), key: 1, "name": "New"})
    assert text.startswith("changes 2 fields (") and shown in text


@pytest.mark.parametrize(
    ("state", "pve_text", "unifi_text"),
    [
        ("waiting", "Waiting for the worker", "Waiting for the executor"),
        ("picked_up", "does not observe the execution", "claimed the request"),
        ("expired_unused", "expired unused", "expired unused"),
    ],
)
def test_page_shows_the_pickup_state_of_an_approval(state, pve_text, unifi_text):
    pickup = {"pickup_state": state, "pickup_deadline": 1_800_000_090}
    pve, _ = _pve_view(_pve_request(**pickup))
    order = {"beforeSystemDefined": [RULE_1], "afterSystemDefined": []}
    proposal = {**_policy_proposal(_rule(), _rule()), "order": order, "reason": "Synthetic change"}
    for view, text in ((pve, pve_text), (_view(proposal, **pickup), unifi_text)):
        assert {key: view[key] for key in pickup} == pickup
        assert text in view["pickup_texts"][state]
        assert "succe" not in view["pickup_texts"][state]


def _worker_reports(**columns):
    """Return the claim on the approval page and in the history."""
    row = _pve_request(status="approved", **columns)
    return [_pve_view(row)[0]["worker_report"], _pve_item(row)["worker_report"]]


@pytest.mark.parametrize(
    ("state", "level"),
    [("succeeded", "neutral"), ("refused", "warn"), ("failed", "danger"), ("uncertain", "danger"), ("x", "danger")],
)
def test_the_claim_of_a_worker_is_not_shown_as_proof(state, level):
    claim = {"state": state, "code": "DEMO_CODE", "reported_at": 1_800_000_005}
    shown = {**claim, "level": level, "note": "reported by the worker, not verified"}
    columns = {"result_state": state, "result_code": "DEMO_CODE", "reported_at": 1_800_000_005}
    assert _worker_reports(certificate_fetched=1, report_expected=1, **columns) == [shown, shown]


@pytest.mark.parametrize(
    ("expected", "note"),
    # An old request and a worker that does not report have the same columns.
    [(1, "no report yet"), (None, "no report, and the worker did not announce one")],
)
def test_a_missing_report_is_not_shown_as_a_result(expected, note):
    shown = {"state": None, "code": None, "reported_at": None, "level": "neutral", "note": note}
    assert _worker_reports(certificate_fetched=1, report_expected=expected) == [shown, shown]
    assert _worker_reports(certificate_fetched=0, report_expected=None) == [None, None]


@pytest.mark.parametrize("name", ["approval", "index"])
def test_the_pages_take_the_colour_of_a_claim_from_the_view_model(name):
    page = files("privilege_broker.ui").joinpath(f"templates/{name}.html").read_text(encoding="utf-8")
    assert page.count("'pill ' + report.level, report.state") == 1
    assert "report.note" in page


def test_page_makes_no_claim_about_an_unknown_pickup():
    view, _ = _pve_view(_pve_request(status="approved"))
    assert view["pickup_state"] is None
    assert None not in view["pickup_texts"]

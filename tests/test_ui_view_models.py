"""Unit tests for trusted display labels and semantic approval view models."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from privilege_broker.pve.service import BROKER_GRANT_TTL_SECONDS
from privilege_broker.ui.labels import PveDisplayLabels, UniFiDisplayLabels, load_pve_labels
from privilege_broker.ui.view_models import (
    build_pve_approval_view,
    build_unifi_approval_view,
    build_unifi_history_item,
    render_template,
    summarize_unifi_notification,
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
    assert "enabled false -> true" in change_sum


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

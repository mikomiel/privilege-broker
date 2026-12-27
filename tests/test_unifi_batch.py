"""Contract tests for single-zone-pair policy_batch firewall operations."""

from __future__ import annotations

import copy
import hashlib
import html
import json
import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from typing import Any

import pytest
from test_unifi import OPERATOR, OTHER, REQUESTER, WORKER, WORKER_V2, app_at, approve

from privilege_broker.core.codes import Code
from privilege_broker.notifications import unifi_approval_message
from privilege_broker.pve.authorization import LeaseSigner, b64decode
from privilege_broker.ui.labels import UniFiDisplayLabels
from privilege_broker.ui.view_models import (
    build_unifi_approval_view,
    build_unifi_history_item,
    summarize_unifi_notification,
)
from privilege_broker.unifi import (
    API_PREFIX,
    GRANT_SCHEMA,
    GRANT_TTL,
    MAX_PROPOSAL_BYTES,
    REQUEST_TTL,
    UniFiBatchCreatedID,
    UniFiBatchResult,
    UniFiResult,
)

SITE = "a1000000-0000-4000-8000-000000000001"
OTHER_SITE = "a1000000-0000-4000-8000-000000000099"
SRC = "a2000000-0000-4000-8000-000000000001"
DST = "a2000000-0000-4000-8000-000000000002"
OTHER_ZONE = "a2000000-0000-4000-8000-000000000099"
RULE_1 = "a4000000-0000-4000-8000-000000000001"
RULE_2 = "a4000000-0000-4000-8000-000000000002"
RULE_3 = "a4000000-0000-4000-8000-000000000003"
CREATED_ID = "a5000000-0000-4000-8000-000000000001"
TRAFFIC_LIST = "a5000000-0000-4000-8000-000000000099"
TARGET = {"site_id": SITE, "source_zone": SRC, "destination_zone": DST}
WORKER_BATCH = {**WORKER, "x-unifi-executor-capabilities": "policy,reorder,traffic_list,policy_batch"}
WORKER_BATCH_ONLY = {**WORKER, "x-unifi-executor-capabilities": "policy_batch"}


def _policy_body(
    *,
    name: str = "Allow synthetic web",
    enabled: bool = False,
    description: str | None = None,
    src_zone: str = SRC,
    dst_zone: str = DST,
    addr: str = "198.51.100.10",
    conn_states: list[str] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "action": {"type": "ALLOW", "allowReturnTraffic": True},
        "destination": {
            "matchOpposite": False,
            "trafficFilter": {
                "ipAddressFilter": {
                    "items": [{"type": "IP_ADDRESS", "value": addr}],
                    "matchOpposite": False,
                    "type": "IP_ADDRESSES",
                },
                "type": "IP_ADDRESS",
            },
            "zoneId": dst_zone,
        },
        "enabled": enabled,
        "ipProtocolScope": {"ipVersion": "IPV4"},
        "loggingEnabled": True,
        "name": name,
        "source": {"matchOpposite": False, "zoneId": src_zone},
    }
    if description is not None:
        body["description"] = description
    if conn_states is not None:
        body["connectionStateFilter"] = conn_states
    return body


def _snapshot(
    policy_id: str,
    *,
    index: int = 100,
    origin: str = "USER_DEFINED",
    **body_kwargs: Any,
) -> dict[str, Any]:
    return {
        "id": policy_id,
        "index": index,
        "metadata": {"origin": origin, "configurable": True},
        **_policy_body(**body_kwargs),
    }


def _batch_proposal(
    *,
    with_reorder: bool = True,
    steps: list[dict[str, Any]] | None = None,
    before_order: dict[str, list[str]] | None = None,
    after_order: dict[str, list[str]] | None = None,
    reason: str = "Add disabled rule, update rule 1, remove obsolete rule 2",
    target: dict[str, str] | None = None,
) -> dict[str, Any]:
    default_steps = [
        {"op": "create", "client_ref": "ref:allow-web", "after": _policy_body(name="Allow synthetic web")},
        {
            "op": "update",
            "policy_id": RULE_1,
            "before": _snapshot(RULE_1, name="Rule 1 old", index=100),
            "after": _policy_body(name="Rule 1 new", enabled=True, addr="198.51.100.20"),
        },
        {
            "op": "delete",
            "policy_id": RULE_2,
            "before": _snapshot(RULE_2, name="Rule 2 obsolete", index=200),
            "after": None,
        },
    ]
    default_before = {"beforeSystemDefined": [RULE_1, RULE_2], "afterSystemDefined": []}
    default_after = (
        {"beforeSystemDefined": ["ref:allow-web", RULE_1], "afterSystemDefined": []} if with_reorder else None
    )
    return {
        "operation": "policy_batch",
        "target": target if target is not None else copy.deepcopy(TARGET),
        "before_order": before_order if before_order is not None else default_before,
        "steps": steps if steps is not None else default_steps,
        "after_order": after_order if after_order is not None else default_after,
        "reason": reason,
    }


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def _create_approved_claimed(client, body: dict[str, Any], worker_headers: dict[str, str] = WORKER_BATCH) -> str:
    created = client.post(API_PREFIX, json=body, headers=REQUESTER)
    assert created.status_code == 201, created.text
    req_id = created.json()["request_id"]
    url = f"{API_PREFIX}/{req_id}"
    cred = approve(client, url)
    assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
    assert client.post(f"{url}/claim", headers=worker_headers).status_code == 200
    return req_id


def test_batch_approved_lifecycle_single_grant_and_detail_vs_summary(tmp_path):
    signer = LeaseSigner.generate()
    store, client = app_at(tmp_path / "batch.sqlite", signer, targets=[TARGET], allow_reorder=True)
    with closing(store):
        body = _batch_proposal(with_reorder=True)
        created = client.post(API_PREFIX, json=body, headers=REQUESTER)
        assert created.status_code == 201, created.text
        req_id = created.json()["request_id"]
        url = f"{API_PREFIX}/{req_id}"

        assert client.get(url, headers=OTHER).status_code == 404
        assert client.post(f"{url}/claim", headers=WORKER_BATCH).status_code == 409

        cred = approve(client, url)
        assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200

        with ThreadPoolExecutor(max_workers=2) as pool:
            claims = list(pool.map(lambda _: client.post(f"{url}/claim", headers=WORKER_BATCH), range(2)))
        assert sorted(resp.status_code for resp in claims) == [200, 409]
        claimed = next(resp.json() for resp in claims if resp.status_code == 200)

        grant = claimed["grant"]
        assert grant["schema"] == GRANT_SCHEMA
        assert 0 < grant["expires_at"] - grant["issued_at"] <= GRANT_TTL
        signer.private_key.public_key().verify(b64decode(claimed["signature"]), _canonical_bytes(grant))
        assert grant["proposal_digest"] == hashlib.sha256(_canonical_bytes(claimed["proposal"])).hexdigest()
        assert claimed["proposal"] == body

        batch_result = {
            "created_policy_ids": [
                {"step_index": 0, "client_ref": "ref:allow-web", "policy_id": CREATED_ID},
            ],
            "updated_policy_ids": [RULE_1],
            "deleted_policy_ids": [RULE_2],
            "reorder_status": "verified",
            "steps_total": 3,
            "steps_attempted": 3,
            "steps_verified": 3,
            "failed_step_index": None,
            "steps": [
                {
                    "index": 0,
                    "op": "create",
                    "client_ref": "ref:allow-web",
                    "policy_id": CREATED_ID,
                    "status": "verified",
                },
                {"index": 1, "op": "update", "policy_id": RULE_1, "status": "verified"},
                {"index": 2, "op": "delete", "policy_id": RULE_2, "status": "verified"},
            ],
        }
        result_body = {"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": batch_result}
        posted = client.post(f"{url}/result", json=result_body, headers=WORKER_BATCH)
        assert posted.status_code == 200, posted.text
        # Idempotent repeat succeeds.
        assert client.post(f"{url}/result", json=result_body, headers=WORKER_BATCH).status_code == 200

        detail = client.get(url, headers=REQUESTER).json()
        assert detail["execution_state"] == "succeeded"
        assert detail["result"] == result_body
        assert "observed_policy_id" not in detail["result"]
        assert "observed_list_id" not in detail["result"]
        assert len(detail["result"]["batch"]["steps"]) == 3

        listed = client.get(API_PREFIX, headers=REQUESTER).json()["requests"]
        summary = next(item for item in listed if item["request_id"] == req_id)
        assert summary["operation"] == "policy_batch"
        for detail_only in ("steps", "created_policy_ids", "updated_policy_ids", "deleted_policy_ids"):
            assert detail_only not in summary["result"]["batch"]
        expected_compact = {
            k: batch_result[k]
            for k in ("reorder_status", "steps_total", "steps_attempted", "steps_verified", "failed_step_index")
        }
        assert summary["result"]["batch"] == expected_compact


def test_batch_list_summary_stays_under_64kib_for_20_max_step_batches(tmp_path):
    store, client = app_at(tmp_path / "batch_size.sqlite", LeaseSigner.generate(), targets=[TARGET])
    with closing(store):
        for batch_idx in range(20):
            refs = [f"ref:r{batch_idx:02d}-{i:02d}-" + ("a" * 53) for i in range(20)]
            assert all(len(ref) == 64 for ref in refs)
            steps = [
                {
                    "op": "create",
                    "client_ref": refs[i],
                    "after": _policy_body(name=f"Rule {i}"),
                }
                for i in range(20)
            ]
            body = _batch_proposal(
                with_reorder=False,
                steps=steps,
                before_order={"beforeSystemDefined": [], "afterSystemDefined": []},
                after_order=None,
            )
            req_id = _create_approved_claimed(client, body, WORKER_BATCH_ONLY)
            created_ids = [
                {
                    "step_index": i,
                    "client_ref": refs[i],
                    "policy_id": f"a5000000-0000-4000-8000-{batch_idx:06x}{i:06x}",
                }
                for i in range(20)
            ]
            step_results = [
                {
                    "index": i,
                    "op": "create",
                    "client_ref": refs[i],
                    "policy_id": f"a5000000-0000-4000-8000-{batch_idx:06x}{i:06x}",
                    "status": "verified",
                }
                for i in range(20)
            ]
            resp = client.post(
                f"{API_PREFIX}/{req_id}/result",
                json={
                    "state": "succeeded",
                    "code": "UNIFI_VERIFIED",
                    "batch": {
                        "created_policy_ids": created_ids,
                        "updated_policy_ids": [],
                        "deleted_policy_ids": [],
                        "reorder_status": "none",
                        "steps_total": 20,
                        "steps_attempted": 20,
                        "steps_verified": 20,
                        "failed_step_index": None,
                        "steps": step_results,
                    },
                },
                headers=WORKER_BATCH_ONLY,
            )
            assert resp.status_code == 200, resp.text
        listed = client.get(f"{API_PREFIX}?limit=20", headers=REQUESTER)
        assert listed.status_code == 200
        assert len(listed.content) < 65_536
        rows = listed.json()["requests"]
        for item in rows:
            for detail_only in ("steps", "created_policy_ids", "updated_policy_ids", "deleted_policy_ids"):
                assert detail_only not in item["result"]["batch"]
        hundred = json.dumps({"requests": rows * 5}, separators=(",", ":")).encode()
        assert len(hundred) < 65_536


def test_batch_schema_refusals_and_accepted_edge_cases(tmp_path):
    store, client = app_at(tmp_path / "schema.sqlite", LeaseSigner.generate(), targets=[TARGET], allow_reorder=True)
    with closing(store):
        # Accepted: null client_ref when after_order is null; padded 500-codepoint reason trimmed.
        no_ref = _batch_proposal(
            with_reorder=False,
            steps=[{"op": "create", "client_ref": None, "after": _policy_body()}],
            before_order={"beforeSystemDefined": [], "afterSystemDefined": []},
            reason="  " + ("x" * 500) + "  ",
        )
        assert client.post(API_PREFIX, json=no_ref, headers=REQUESTER).status_code == 201

        # Accepted: 1 create step with after_order keeping natural order.
        create_with_order = _batch_proposal(
            with_reorder=True,
            steps=[{"op": "create", "client_ref": "ref:a-1_z", "after": _policy_body()}],
            before_order={"beforeSystemDefined": [RULE_1], "afterSystemDefined": []},
            after_order={"beforeSystemDefined": [RULE_1, "ref:a-1_z"], "afterSystemDefined": []},
        )
        assert client.post(API_PREFIX, json=create_with_order, headers=REQUESTER).status_code == 201

        invalid_cases: list[dict[str, Any]] = []

        def add_case(mutator) -> None:
            case = _batch_proposal()
            mutator(case)
            invalid_cases.append(case)

        # enabled: true on create
        add_case(lambda p: p["steps"][0]["after"].__setitem__("enabled", True))
        # Read-only keys in create/update after
        for key in ("id", "index", "metadata"):
            add_case(lambda p, k=key: p["steps"][0]["after"].__setitem__(k, "bad"))
            add_case(lambda p, k=key: p["steps"][1]["after"].__setitem__(k, "bad"))
        # 0 steps and 21 steps
        add_case(lambda p: p.__setitem__("steps", []))
        add_case(
            lambda p: p.__setitem__(
                "steps",
                [{"op": "create", "client_ref": f"ref:r{i}", "after": _policy_body()} for i in range(21)],
            )
        )
        # Missing required keys
        add_case(lambda p: p.pop("after_order"))
        add_case(lambda p: p["steps"][0].pop("client_ref"))
        add_case(lambda p: p["steps"][2].pop("after"))
        # Unknown keys
        add_case(lambda p: p.__setitem__("extra", 1))
        add_case(lambda p: p["target"].__setitem__("extra", 1))
        add_case(lambda p: p["before_order"].__setitem__("extra", 1))
        add_case(lambda p: p["after_order"].__setitem__("extra", 1))
        add_case(lambda p: p["steps"][0].__setitem__("extra", 1))
        add_case(lambda p: p["steps"][1].__setitem__("extra", 1))
        add_case(lambda p: p["steps"][2].__setitem__("extra", 1))
        # Bad client_ref values (including trailing newline)
        for bad_ref in (
            "",
            "ref:",
            "allow-web",
            "ref:Upper",
            "ref:-dash",
            "ref:_under",
            "ref:" + "a" * 61,
            "ref:ok\n",
            "ref:bad space",
            "ref:bad\u200b",
            RULE_1,
        ):
            add_case(
                lambda p, r=bad_ref: (
                    p["steps"][0].__setitem__("client_ref", r),
                    p["after_order"]["beforeSystemDefined"].__setitem__(0, r),
                )
            )
        # Duplicate client_ref
        add_case(
            lambda p: (
                p["steps"].append({"op": "create", "client_ref": "ref:allow-web", "after": _policy_body()}),
            )
        )
        # client_ref null on create when after_order is non-null
        add_case(lambda p: p["steps"][0].__setitem__("client_ref", None))
        # Duplicate policy_id across update and delete
        add_case(
            lambda p: (
                p["steps"][2].__setitem__("policy_id", RULE_1),
                p["steps"][2]["before"].__setitem__("id", RULE_1),
            )
        )
        # policy_id missing from before_order
        add_case(
            lambda p: (
                p["steps"][1].__setitem__("policy_id", RULE_3),
                p["steps"][1]["before"].__setitem__("id", RULE_3),
            )
        )
        # Uppercase UUIDs in target, before_order, after_order, policy_id
        add_case(lambda p: p["target"].__setitem__("site_id", SITE.upper()))
        add_case(lambda p: p["before_order"]["beforeSystemDefined"].__setitem__(0, RULE_1.upper()))
        add_case(lambda p: p["after_order"]["beforeSystemDefined"].__setitem__(1, RULE_1.upper()))
        add_case(lambda p: p["steps"][1].__setitem__("policy_id", RULE_1.upper()))
        # Trailing newline in after_order entry
        add_case(lambda p: p["after_order"]["beforeSystemDefined"].__setitem__(1, RULE_1 + "\n"))
        # Sentinel index 2147483647 and SYSTEM_DEFINED origin
        add_case(lambda p: p["steps"][1]["before"].__setitem__("index", 2_147_483_647))
        add_case(lambda p: p["steps"][2]["before"].__setitem__("index", 2_147_483_647))
        add_case(lambda p: p["steps"][1]["before"]["metadata"].__setitem__("origin", "SYSTEM_DEFINED"))
        add_case(lambda p: p["steps"][2]["before"]["metadata"].__setitem__("origin", "SYSTEM_DEFINED"))
        # Delete with non-null after
        add_case(lambda p: p["steps"][2].__setitem__("after", _policy_body()))
        # Out-of-target zone
        add_case(lambda p: p["steps"][0]["after"]["source"].__setitem__("zoneId", OTHER_ZONE))
        add_case(lambda p: p["steps"][1]["before"]["destination"].__setitem__("zoneId", OTHER_ZONE))
        add_case(lambda p: p["steps"][1]["after"]["source"].__setitem__("zoneId", OTHER_ZONE))
        add_case(lambda p: p["steps"][2]["before"]["destination"].__setitem__("zoneId", OTHER_ZONE))
        # No-op update (identical write fields, ignoring id/index/metadata)
        noop_step = {
            "op": "update",
            "policy_id": RULE_1,
            "before": _snapshot(RULE_1, name="Same"),
            "after": _policy_body(name="Same"),
        }
        add_case(lambda p: p["steps"].__setitem__(1, noop_step))
        # No-op update ignoring unordered connectionStateFilter order
        unordered_noop = {
            "op": "update",
            "policy_id": RULE_1,
            "before": _snapshot(RULE_1, name="Same", conn_states=["NEW", "ESTABLISHED"]),
            "after": _policy_body(name="Same", conn_states=["ESTABLISHED", "NEW"]),
        }
        add_case(lambda p: p["steps"].__setitem__(1, unordered_noop))
        # Invalid after_order permutation (missing ref, extra id, duplicate id)
        add_case(lambda p: p["after_order"]["beforeSystemDefined"].remove("ref:allow-web"))
        add_case(lambda p: p["after_order"]["beforeSystemDefined"].append(RULE_3))
        add_case(lambda p: p["after_order"]["beforeSystemDefined"].append(RULE_1))
        # No-op reorder with 0 create steps
        no_create_noop = _batch_proposal(
            with_reorder=True,
            steps=[
                {
                    "op": "delete",
                    "policy_id": RULE_2,
                    "before": _snapshot(RULE_2),
                    "after": None,
                }
            ],
            before_order={"beforeSystemDefined": [RULE_1, RULE_2], "afterSystemDefined": []},
            after_order={"beforeSystemDefined": [RULE_1], "afterSystemDefined": []},
        )
        invalid_cases.append(no_create_noop)
        only_delete_noop = _batch_proposal(
            with_reorder=True,
            steps=[
                {
                    "op": "delete",
                    "policy_id": RULE_1,
                    "before": _snapshot(RULE_1),
                    "after": None,
                }
            ],
            before_order={"beforeSystemDefined": [RULE_1], "afterSystemDefined": []},
            after_order={"beforeSystemDefined": [], "afterSystemDefined": []},
        )
        invalid_cases.append(only_delete_noop)
        # Invalid reason
        for bad_reason in ("", "   ", "r" * 501):
            add_case(lambda p, r=bad_reason: p.__setitem__("reason", r))

        for idx, bad in enumerate(invalid_cases):
            caller = REQUESTER if idx < 30 else OTHER
            resp = client.post(API_PREFIX, json=bad, headers=caller)
            assert resp.status_code == 422, (resp.status_code, resp.text, bad)
            assert resp.json()["code"] == Code.INVALID_REQUEST


def test_batch_oversized_proposal_returns_413(tmp_path):
    store, client = app_at(tmp_path / "oversized.sqlite", LeaseSigner.generate(), targets=[TARGET])
    with closing(store):
        oversized = _batch_proposal(
            with_reorder=False,
            steps=[
                {
                    "op": "create",
                    "client_ref": f"ref:big-{i}",
                    "after": _policy_body(name=f"Big {i}", description="d" * 1900),
                }
                for i in range(18)
            ],
            before_order={"beforeSystemDefined": [], "afterSystemDefined": []},
        )
        assert len(_canonical_bytes(oversized)) > MAX_PROPOSAL_BYTES
        resp = client.post(API_PREFIX, json=oversized, headers=REQUESTER)
        assert resp.status_code == 413
        assert resp.json()["code"] == Code.BODY_TOO_LARGE


def test_batch_policy_admission_two_scope_keys_and_live_toggle_off(tmp_path):
    db = tmp_path / "admission.sqlite"
    signer = LeaseSigner.generate()
    store, client = app_at(db, signer, targets=[TARGET], allow_reorder=True)
    try:
        # Out-of-target zone pair refused.
        other_target = {"site_id": OTHER_SITE, "source_zone": SRC, "destination_zone": DST}
        refused = client.post(API_PREFIX, json=_batch_proposal(target=other_target), headers=REQUESTER)
        assert refused.status_code == 403
        assert refused.json()["code"] == Code.POLICY_REFUSED

        # Create one batch without reorder and one with reorder, plus one pending reorder batch.
        plain_id = client.post(API_PREFIX, json=_batch_proposal(with_reorder=False), headers=REQUESTER).json()[
            "request_id"
        ]
        reorder_id = client.post(API_PREFIX, json=_batch_proposal(with_reorder=True), headers=REQUESTER).json()[
            "request_id"
        ]
        pending_reorder_id = client.post(
            API_PREFIX, json=_batch_proposal(with_reorder=True), headers=REQUESTER
        ).json()["request_id"]
        claimed_reorder_id = client.post(
            API_PREFIX, json=_batch_proposal(with_reorder=True), headers=REQUESTER
        ).json()["request_id"]
        for req_id in (plain_id, reorder_id, claimed_reorder_id):
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
        assert client.post(f"{API_PREFIX}/{claimed_reorder_id}/claim", headers=WORKER_BATCH).status_code == 200

        # Verify distinct scope keys persisted without SQLite schema migration.
        keys = {
            row["request_id"]: row["scope_key"]
            for row in store.connection.execute(
                "SELECT request_id, scope_key FROM unifi_broker_requests"
            ).fetchall()
        }
        assert keys[plain_id] == f"batch:{SITE}:{SRC}:{DST}"
        assert keys[reorder_id] == f"batch_reorder:{SITE}:{SRC}:{DST}"

        # Expire claimed reorder so recovery path is exercised.
        with store.transaction():
            store.connection.execute(
                "UPDATE unifi_broker_requests SET expires_at = 0 WHERE request_id = ?",
                (claimed_reorder_id,),
            )
    finally:
        store.close()

    # Reopen with allow_reorder=False: batch_reorder is blocked on submit, pending approval, work, claim, recovery.
    store2, client2 = app_at(db, signer, targets=[TARGET], allow_reorder=False)
    with closing(store2):
        assert client2.post(API_PREFIX, json=_batch_proposal(with_reorder=True), headers=REQUESTER).status_code == 403
        assert client2.post(API_PREFIX, json=_batch_proposal(with_reorder=False), headers=REQUESTER).status_code == 201

        assert (
            client2.get(f"{API_PREFIX}/{pending_reorder_id}/approval/options", headers=OPERATOR).status_code == 409
        )
        work = client2.get("/v1/unifi/work", headers=WORKER_BATCH).json()
        assert work == {"request_ids": [plain_id], "recover_ids": []}
        assert client2.post(f"{API_PREFIX}/{reorder_id}/claim", headers=WORKER_BATCH).status_code == 403
        assert client2.get(f"{API_PREFIX}/{claimed_reorder_id}/recovery", headers=WORKER_BATCH).status_code == 403
        assert client2.post(f"{API_PREFIX}/{plain_id}/claim", headers=WORKER_BATCH).status_code == 200


def test_batch_capability_gating_on_work_claim_and_recovery(tmp_path):
    store, client = app_at(tmp_path / "caps.sqlite", LeaseSigner.generate(), targets=[TARGET], allow_reorder=True)
    with closing(store):
        b_id = client.post(API_PREFIX, json=_batch_proposal(with_reorder=True), headers=REQUESTER).json()["request_id"]
        url = f"{API_PREFIX}/{b_id}"
        cred = approve(client, url)
        assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200

        # Omitted header (policy only) and v2 header (no policy_batch) hide work and refuse claim with 409.
        for old_headers in (WORKER, WORKER_V2):
            assert client.get("/v1/unifi/work", headers=old_headers).json() == {"request_ids": [], "recover_ids": []}
            refused = client.post(f"{url}/claim", headers=old_headers)
            assert refused.status_code == 409
            assert refused.json()["code"] == Code.CAPABILITY_MISSING

        # Capable executor discovers and claims.
        assert client.get("/v1/unifi/work", headers=WORKER_BATCH).json() == {
            "request_ids": [b_id],
            "recover_ids": [],
        }
        assert client.post(f"{url}/claim", headers=WORKER_BATCH).status_code == 200

        with store.transaction():
            store.connection.execute("UPDATE unifi_broker_requests SET expires_at = 0 WHERE request_id = ?", (b_id,))

        for old_headers in (WORKER, WORKER_V2):
            assert client.get("/v1/unifi/work", headers=old_headers).json() == {"request_ids": [], "recover_ids": []}
            rec_refused = client.get(f"{url}/recovery", headers=old_headers)
            assert rec_refused.status_code == 409
            assert rec_refused.json()["code"] == Code.CAPABILITY_MISSING

        assert client.get("/v1/unifi/work", headers=WORKER_BATCH).json() == {
            "request_ids": [],
            "recover_ids": [b_id],
        }
        rec = client.get(f"{url}/recovery", headers=WORKER_BATCH)
        assert rec.status_code == 200
        assert "grant" not in rec.json()
        assert rec.json()["proposal"]["operation"] == "policy_batch"


def test_batch_result_validation_partial_uncertain_open_case_and_single_op_unchanged(tmp_path):
    # Single-op encoded_dict() stays unchanged.
    single = UniFiResult(state="succeeded", code="UNIFI_VERIFIED", observed_policy_id=RULE_1)
    assert single.encoded_dict() == {
        "state": "succeeded",
        "code": "UNIFI_VERIFIED",
        "observed_policy_id": RULE_1,
    }
    single_list = UniFiResult(state="succeeded", code="UNIFI_VERIFIED", observed_list_id=TRAFFIC_LIST)
    assert single_list.encoded_dict() == {
        "state": "succeeded",
        "code": "UNIFI_VERIFIED",
        "observed_policy_id": None,
        "observed_list_id": TRAFFIC_LIST,
    }

    store, client = app_at(tmp_path / "results.sqlite", LeaseSigner.generate(), targets=[TARGET], allow_reorder=True)
    with closing(store):
        # Non-batch rejects batch payload.
        single_prop = {
            "operation": "create",
            "target": TARGET,
            "policy_id": None,
            "before": None,
            "after": _policy_body(),
            "order": {"beforeSystemDefined": [], "afterSystemDefined": []},
            "reason": "Single create",
        }
        s_id = _create_approved_claimed(client, single_prop, WORKER_BATCH)
        single_batch = {
            "created_policy_ids": [{"step_index": 0, "client_ref": None, "policy_id": CREATED_ID}],
            "updated_policy_ids": [],
            "deleted_policy_ids": [],
            "reorder_status": "none",
            "steps_total": 1,
            "steps_attempted": 1,
            "steps_verified": 1,
            "failed_step_index": None,
            "steps": [{"index": 0, "op": "create", "client_ref": None, "policy_id": CREATED_ID, "status": "verified"}],
        }
        assert (
            client.post(
                f"{API_PREFIX}/{s_id}/result",
                json={"state": "succeeded", "code": "UNIFI_VERIFIED", "batch": single_batch},
                headers=WORKER_BATCH,
            ).status_code
            == 422
        )

        # Batch refused without batch object is allowed.
        refused_id = _create_approved_claimed(client, _batch_proposal(with_reorder=True))
        assert (
            client.post(
                f"{API_PREFIX}/{refused_id}/result",
                json={"state": "refused", "code": "UNIFI_POLICY_CHANGED"},
                headers=WORKER_BATCH,
            ).status_code
            == 200
        )

        # Batch partial uncertain opens unknown-outcome case.
        uncertain_id = _create_approved_claimed(client, _batch_proposal(with_reorder=True))
        partial_batch = {
            "created_policy_ids": [{"step_index": 0, "client_ref": "ref:allow-web", "policy_id": CREATED_ID}],
            "updated_policy_ids": [],
            "deleted_policy_ids": [],
            "reorder_status": "not_attempted",
            "steps_total": 3,
            "steps_attempted": 2,
            "steps_verified": 1,
            "failed_step_index": 1,
            "steps": [
                {
                    "index": 0,
                    "op": "create",
                    "client_ref": "ref:allow-web",
                    "policy_id": CREATED_ID,
                    "status": "verified",
                },
                {"index": 1, "op": "update", "policy_id": RULE_1, "status": "uncertain"},
                {"index": 2, "op": "delete", "policy_id": RULE_2, "status": "not_attempted"},
            ],
        }
        assert (
            client.post(
                f"{API_PREFIX}/{uncertain_id}/result",
                json={"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": partial_batch},
                headers=WORKER_BATCH,
            ).status_code
            == 200
        )
        row = store.connection.execute(
            "SELECT outcome_unknown_at FROM unifi_broker_requests WHERE request_id = ?", (uncertain_id,)
        ).fetchone()
        assert row is not None and row["outcome_unknown_at"] is not None
        events = [e["event"] for e in store.audit_events(uncertain_id)]
        assert "unifi_execution_uncertain" in events

        # Read-only reconcile with uncertain create (policy_id: null) + verified update is accepted.
        recon_id = _create_approved_claimed(client, _batch_proposal(with_reorder=True))
        recon_batch = {
            "created_policy_ids": [],
            "updated_policy_ids": [RULE_1],
            "deleted_policy_ids": [],
            "reorder_status": "uncertain",
            "steps_total": 3,
            "steps_attempted": 2,
            "steps_verified": 1,
            "failed_step_index": 0,
            "steps": [
                {
                    "index": 0,
                    "op": "create",
                    "client_ref": "ref:allow-web",
                    "policy_id": None,
                    "status": "uncertain",
                },
                {"index": 1, "op": "update", "policy_id": RULE_1, "status": "verified"},
                {"index": 2, "op": "delete", "policy_id": RULE_2, "status": "not_attempted"},
            ],
        }
        assert (
            client.post(
                f"{API_PREFIX}/{recon_id}/result",
                json={"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": recon_batch},
                headers=WORKER_BATCH,
            ).status_code
            == 200
        )

        # Grant-expired-before-step-1 (not_attempted with failed_step_index: 1) is accepted.
        exp_id = _create_approved_claimed(client, _batch_proposal(with_reorder=True))
        exp_batch = copy.deepcopy(partial_batch)
        exp_batch["steps"][1]["status"] = "not_attempted"
        exp_batch["steps_attempted"] = 1
        assert (
            client.post(
                f"{API_PREFIX}/{exp_id}/result",
                json={"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": exp_batch},
                headers=WORKER_BATCH,
            ).status_code
            == 200
        )

        # Invalid results rejected with 422.
        bad_id = _create_approved_claimed(client, _batch_proposal(with_reorder=True))
        invalid_results: list[dict[str, Any]] = [
            {"state": "succeeded", "code": "UNIFI_VERIFIED"},
            {"state": "uncertain", "code": "UNIFI_READBACK_UNVERIFIED"},
            {"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_policy_id": RULE_1},
            {"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_list_id": TRAFFIC_LIST},
            {"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_policy_id": RULE_1, "batch": partial_batch},
            {
                "state": "uncertain",
                "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN",
                "batch": {**partial_batch, "reorder_status": "none"},
            },
            {
                "state": "succeeded",
                "code": "UNIFI_VERIFIED",
                "batch": partial_batch,
            },
        ]
        # client_ref present on update step result (even null)
        with_ref = copy.deepcopy(partial_batch)
        with_ref["steps"][1]["client_ref"] = None
        invalid_results.append({"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": with_ref})
        # unverified ID in created_policy_ids
        unverified_created = copy.deepcopy(recon_batch)
        unverified_created["created_policy_ids"] = [
            {"step_index": 0, "client_ref": "ref:allow-web", "policy_id": CREATED_ID}
        ]
        invalid_results.append(
            {"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": unverified_created}
        )
        # failed_step_index pointing to verified step
        bad_failed = copy.deepcopy(partial_batch)
        bad_failed["failed_step_index"] = 0
        invalid_results.append({"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": bad_failed})
        # Wrong step op
        wrong_op = copy.deepcopy(partial_batch)
        wrong_op["steps"][1]["op"] = "delete"
        invalid_results.append({"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": wrong_op})
        # Wrong client_ref
        wrong_ref = copy.deepcopy(partial_batch)
        wrong_ref["steps"][0]["client_ref"] = "ref:other"
        wrong_ref["created_policy_ids"][0]["client_ref"] = "ref:other"
        invalid_results.append({"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": wrong_ref})
        # Wrong policy_id
        wrong_pid = copy.deepcopy(partial_batch)
        wrong_pid["steps"][1]["policy_id"] = RULE_3
        invalid_results.append({"state": "uncertain", "code": "UNIFI_BATCH_PARTIAL_UNCERTAIN", "batch": wrong_pid})

        for payload in invalid_results:
            assert (
                client.post(f"{API_PREFIX}/{bad_id}/result", json=payload, headers=WORKER_BATCH).status_code == 422
            ), payload

        # Verified model enforces <= 20 arrays directly.
        with pytest.raises(ValueError):
            UniFiBatchResult.model_validate({**partial_batch, "steps_total": 21})


def test_batch_approval_ui_xss_invisible_chars_history_and_notifications(tmp_path):
    xss = "</script><script>alert(1)</script><img src=x onerror=alert(1)>"
    invisible = "Safe\u200bName\u202e"
    body = _batch_proposal(
        with_reorder=True,
        steps=[
            {
                "op": "create",
                "client_ref": "ref:web-1",
                "after": _policy_body(name=f"{xss} {invisible}", description=f"desc {xss}\u200b"),
            },
            {
                "op": "update",
                "policy_id": RULE_1,
                "before": _snapshot(RULE_1, name="Old Rule", enabled=False),
                "after": _policy_body(name="New Rule", enabled=True, addr="198.51.100.20"),
            },
            {
                "op": "delete",
                "policy_id": RULE_2,
                "before": _snapshot(RULE_2, name=f"Del {xss}"),
                "after": None,
            },
        ],
        before_order={"beforeSystemDefined": [RULE_1, RULE_2, RULE_3], "afterSystemDefined": []},
        after_order={"beforeSystemDefined": [RULE_3, "ref:web-1", RULE_1], "afterSystemDefined": []},
        reason=f"Batch {xss} \u202e",
    )
    labels = UniFiDisplayLabels(sites={SITE: "Lab Site"}, zones={SRC: "Zone A", DST: "Zone B"})
    raw_row = {
        "request_id": "b1",
        "proposal": json.dumps(body),
        "digest": hashlib.sha256(_canonical_bytes(body)).hexdigest(),
        "requester": "agent-example",
        "status": "pending",
        "approved_by": None,
        "claimed_at": None,
        "result": None,
        "pickup_state": None,
        "pickup_deadline": None,
        "created_at": 1_800_000_000,
        "expires_at": 1_800_000_300,
    }
    view, details, title, _ = build_unifi_approval_view(
        request_id="b1",
        proposal=body,
        row=raw_row,
        status="pending",
        execution_state="not_executed",
        result=None,
        ineligible_reason=None,
        labels=labels,
        now=1_800_000_010,
        request_ttl_seconds=REQUEST_TTL,
    )
    assert title == "UniFi firewall policy batch"
    assert view["kind"] == "unifi_policy_batch"
    assert view["severity"] == "danger"
    assert view["batch"]["steps_total"] == 3
    assert view["batch"]["proposal_digest"] == raw_row["digest"]
    assert view["batch"]["steps"][0]["rule"]["name"].count("⟦U+200B⟧") == 1
    assert "⟦U+202E⟧" in view["requester_context"]["reason"]
    assert any("special characters" in c["text"] for c in view["callouts"])
    assert any(d["field"] == "enabled" and d["is_activation"] for d in view["batch"]["steps"][1]["diff"]["changed"])
    ordering = view["batch"]["ordering"]
    assert ordering["has_after_order"] is True
    assert [e["policy_id"] for e in ordering["before_system_defined_before"] if e["deleted"]] == [RULE_2]
    assert [e["policy_id"] for e in ordering["before_system_defined_after"] if e["created"]] == ["ref:web-1"]
    assert [e["policy_id"] for e in ordering["before_system_defined_after"] if e["moved"]] == [RULE_3]
    assert ordering["after_system_defined_after"] == []
    assert {sec["title"] for sec in view["raw_sections"]} == {
        "Target",
        "Steps",
        "Current ordering",
        "Proposed ordering",
    }

    # History snippet & search_text
    hist = build_unifi_history_item(
        raw_row,
        labels,
        1_800_000_010,
        request_ttl_seconds=REQUEST_TTL,
        grant_ttl_seconds=GRANT_TTL,
    )
    assert hist["operation"] == "policy_batch"
    assert hist["severity"] == "danger"
    assert "3 steps (1 create, 1 update, 1 delete, reorder)" in hist["subtitle"]
    for token in (SITE, SRC, DST, RULE_1, RULE_2, "ref:web-1"):
        assert token.lower() in hist["search_text"]

    # Notifications (Discord + plain ntfy)
    target_summary, change_summary = summarize_unifi_notification(body, labels)
    assert target_summary == "Zone A -> Zone B"
    assert change_summary == "Batch (3 steps: 1 create, 1 update, 1 delete; reorder; activates rule)"
    msg = unifi_approval_message(
        operation="policy_batch",
        target_summary=target_summary,
        change_summary=change_summary,
        reason=body["reason"],
        expires_at=1_800_000_300,
        approval_url="https://broker.example.test/v1/unifi/requests/b1/approval",
    )
    assert "policy\\_batch" in msg
    assert "⟦U+202E⟧" in msg
    assert "\n" not in msg.split("Reason: ")[1].split("\n")[0]
    plain_msg = unifi_approval_message(
        operation="policy_batch",
        target_summary=target_summary,
        change_summary=change_summary,
        reason=body["reason"],
        expires_at=1_800_000_300,
        approval_url="https://broker.example.test/v1/unifi/requests/b1/approval",
        plain=True,
    )
    assert "Batch (3 steps: 1 create, 1 update, 1 delete; reorder; activates rule)" in plain_msg
    assert "⟦U+202E⟧" in plain_msg

    # Defense-in-depth: even if stored proposal had invisible chars or XSS in client_ref, view escapes/marks them.
    hostile_ref_body = _batch_proposal(
        with_reorder=True,
        steps=[{"op": "create", "client_ref": f"ref:{xss}\u200b", "after": _policy_body(name="Clean")}],
        before_order={"beforeSystemDefined": [], "afterSystemDefined": []},
        after_order={"beforeSystemDefined": [f"ref:{xss}\u200b"], "afterSystemDefined": []},
        reason="Clean reason",
    )
    hostile_view, _, _, _ = build_unifi_approval_view(
        request_id="b2",
        proposal=hostile_ref_body,
        row={**raw_row, "request_id": "b2", "proposal": json.dumps(hostile_ref_body)},
        status="pending",
        execution_state="not_executed",
        result=None,
        ineligible_reason=None,
        labels=labels,
        now=1_800_000_010,
        request_ttl_seconds=REQUEST_TTL,
    )
    assert hostile_view["severity"] == "warning"
    assert "⟦U+200B⟧" in hostile_view["batch"]["steps"][0]["client_ref"]
    assert any("special characters" in c["text"] for c in hostile_view["callouts"])

    # Create-only batch without reorder has severity info; with reorder has warning.
    create_only = _batch_proposal(
        with_reorder=False,
        steps=[{"op": "create", "client_ref": "ref:only", "after": _policy_body(name="Only")}],
        before_order={"beforeSystemDefined": [], "afterSystemDefined": []},
        reason="Create only",
    )
    co_view, _, _, _ = build_unifi_approval_view(
        request_id="b3",
        proposal=create_only,
        row={**raw_row, "request_id": "b3", "proposal": json.dumps(create_only)},
        status="pending",
        execution_state="not_executed",
        result=None,
        ineligible_reason=None,
        labels=labels,
        now=1_800_000_010,
        request_ttl_seconds=REQUEST_TTL,
    )
    assert co_view["severity"] == "info"
    assert co_view["batch"]["ordering"]["has_after_order"] is False

    # Rendered approval HTML escapes XSS, has zero innerHTML, and maps every details key to labels.
    store, client = app_at(tmp_path / "ui.sqlite", LeaseSigner.generate(), targets=[TARGET], allow_reorder=True)
    with closing(store):
        req_id = client.post(API_PREFIX, json=body, headers=REQUESTER).json()["request_id"]
        page = client.get(f"{API_PREFIX}/{req_id}/approval", headers=OPERATOR)
        assert page.status_code == 200
        assert "<script>alert(1)</script>" not in page.text
        assert "<img src=x onerror=alert(1)>" not in page.text
        for blocked in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
            assert blocked not in page.text
        details_match = re.search(r'data-details="([^"]+)"', page.text)
        assert details_match is not None
        parsed_details = json.loads(html.unescape(details_match.group(1)))
        labels_match = re.search(r"const labels = \{([^}]+)\};", page.text)
        assert labels_match is not None
        label_keys = set(re.findall(r"([a-z_]+):", labels_match.group(1)))
        assert set(parsed_details) <= label_keys
        assert set(details) <= label_keys


def test_batch_created_id_default_and_refused_batch_omits_observed_ids(tmp_path):
    created = UniFiBatchCreatedID(step_index=0, policy_id=CREATED_ID)
    assert created.client_ref is None
    assert created.encoded_dict() == {"step_index": 0, "client_ref": None, "policy_id": CREATED_ID}

    single_refused = UniFiResult(state="refused", code="UNIFI_POLICY_CHANGED").encoded_dict()
    assert single_refused == {
        "state": "refused",
        "code": "UNIFI_POLICY_CHANGED",
        "observed_policy_id": None,
    }

    store, client = app_at(tmp_path / "refused_batch.sqlite", LeaseSigner.generate(), targets=[TARGET])
    with closing(store):
        body = _batch_proposal(
            with_reorder=False,
            steps=[{"op": "create", "client_ref": None, "after": _policy_body()}],
            before_order={"beforeSystemDefined": [], "afterSystemDefined": []},
        )
        req_id = _create_approved_claimed(client, body, WORKER_BATCH_ONLY)
        url = f"{API_PREFIX}/{req_id}"
        refused_payload = {"state": "refused", "code": "UNIFI_POLICY_CHANGED"}
        first = client.post(f"{url}/result", json=refused_payload, headers=WORKER_BATCH_ONLY)
        assert first.status_code == 200, first.text
        repeat = client.post(f"{url}/result", json=refused_payload, headers=WORKER_BATCH_ONLY)
        assert repeat.status_code == 200, repeat.text

        detail = client.get(url, headers=REQUESTER).json()
        assert detail["result"] == refused_payload
        assert "observed_policy_id" not in detail["result"]
        assert "observed_list_id" not in detail["result"]

        listed = client.get(API_PREFIX, headers=REQUESTER).json()["requests"]
        summary = next(item for item in listed if item["request_id"] == req_id)
        assert summary["result"] == refused_payload
        assert "observed_policy_id" not in summary["result"]
        assert "observed_list_id" not in summary["result"]

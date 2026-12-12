from __future__ import annotations

import hashlib
import html
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from privilege_broker.pve.authorization import LeaseSigner, b64decode, b64encode
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerPasskey, BrokerStore, create_broker_app
from privilege_broker.unifi import API_PREFIX, UniFiPolicy

SITE = "a0000000-0000-4000-8000-000000000001"
OTHER_SITE = "a0000000-0000-4000-8000-000000000099"
SOURCE = "a0000000-0000-4000-8000-000000000002"
DESTINATION = "a0000000-0000-4000-8000-000000000003"
RULE = "a0000000-0000-4000-8000-000000000004"
RULE_TWO = "a0000000-0000-4000-8000-000000000005"
RULE_THREE = "a0000000-0000-4000-8000-000000000006"
TRAFFIC_LIST = "a0000000-0000-4000-8000-000000000010"
PROXY_TOKEN = "synthetic-operator-proxy-test-value"
PASSKEY_ID = b64encode(b"synthetic-passkey")
OPERATOR = {"x-unifi-broker-operator": PROXY_TOKEN, "origin": "https://broker.example.test"}


def headers(identity: str, address: str) -> dict[str, str]:
    return {"x-pve-broker-mtls-identity": identity, "x-pve-broker-mtls-source-ip": address}


REQUESTER = headers("agent-example", "192.0.2.10")
OTHER = headers("agent-other", "192.0.2.11")
WORKER = headers("executor-example", "192.0.2.12")


class TestVerifier:
    __test__ = False

    def verify(self, credential, challenge, passkey):
        if credential.get("challenge") != b64encode(challenge):
            raise ValueError("challenge does not match")
        return passkey.operator, passkey.sign_count + 1


def proposal(operation: str = "create") -> dict:
    rule = {
        "source": {"zoneId": SOURCE},
        "destination": {"zoneId": DESTINATION},
        "enabled": False,
    }
    before = None if operation == "create" else {**rule, "id": RULE, "metadata": {"origin": "USER_DEFINED"}}
    return {
        "operation": operation,
        "target": {"site_id": SITE, "source_zone": SOURCE, "destination_zone": DESTINATION},
        "policy_id": None if before is None else RULE,
        "before": before,
        "after": None if operation == "delete" else rule,
        "order": {"beforeSystemDefined": [], "afterSystemDefined": []},
        "reason": "Test a firewall change",
    }


def app_at(
    db: Path,
    signer: LeaseSigner,
    *,
    enabled: bool = True,
    targets: list[dict] | None = None,
    traffic_list_sites: list[str] | None = None,
):
    store = BrokerStore(db)
    if not store.has_passkey():
        store.add_passkey(BrokerPasskey(PASSKEY_ID, "operator-example", b"example", 0))
    policy = UniFiPolicy(
        requesters={"agent-example": "192.0.2.10", "agent-other": "192.0.2.11"},
        executor="executor-example",
        executor_sources=["192.0.2.12"],
        targets=targets if targets is not None else [proposal()["target"]],
        traffic_list_sites=traffic_list_sites or [],
    )
    app = create_broker_app(
        store,
        signer,
        policy=Policy({}, 7),
        verifier=TestVerifier(),
        unifi_policy=policy if enabled else None,
        unifi_operator_token=PROXY_TOKEN,
    )
    return store, TestClient(app, client=("127.0.0.1", 40000))


def approve(client, url: str) -> dict:
    options = client.get(f"{url}/approval/options", headers=OPERATOR)
    assert options.status_code == 200, options.text
    return {"credential": {"id": PASSKEY_ID, "challenge": options.json()["challenge"]}}


def test_optional_routes_are_absent_by_default(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate(), enabled=False)
    try:
        assert client.post(API_PREFIX, json=proposal(), headers=REQUESTER).status_code == 404
    finally:
        store.close()


@pytest.mark.parametrize("operation", ["create", "update", "delete"])
def test_approved_lifecycle(tmp_path, operation):
    signer = LeaseSigner.generate()
    store, client = app_at(tmp_path / "broker.sqlite", signer)
    try:
        created = client.post(API_PREFIX, json=proposal(operation), headers=REQUESTER)
        assert created.status_code == 201, created.text
        request_id = created.json()["request_id"]
        url = f"{API_PREFIX}/{request_id}"
        assert client.get(url, headers=OTHER).status_code == 404
        assert client.get(f"{url}/approval").status_code == 403
        page = client.get(f"{url}/approval", headers=OPERATOR)
        assert page.status_code == 200
        assert "Approval recorded." in page.text
        assert "PVE operation" not in page.text
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 409
        credential = approve(client, url)
        wrong_origin = {**OPERATOR, "origin": "https://other.example.test"}
        assert client.post(f"{url}/approval", json=credential, headers=wrong_origin).status_code == 403
        assert client.post(f"{url}/approval", json=credential, headers=OPERATOR).status_code == 200
        assert client.post(f"{url}/approval", json=credential, headers=OPERATOR).status_code == 409
        assert client.post(f"{url}/claim", headers=REQUESTER).status_code == 403
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {"request_ids": [request_id], "recover_ids": []}
        with ThreadPoolExecutor(max_workers=2) as workers:
            claims = list(workers.map(lambda _: client.post(f"{url}/claim", headers=WORKER), range(2)))
        assert sorted(response.status_code for response in claims) == [200, 409]
        claimed = next(response.json() for response in claims if response.status_code == 200)
        grant = claimed["grant"]
        signed_bytes = json.dumps(grant, sort_keys=True, separators=(",", ":")).encode()
        signer.private_key.public_key().verify(b64decode(claimed["signature"]), signed_bytes)
        proposed = json.dumps(claimed["proposal"], sort_keys=True, separators=(",", ":")).encode()
        assert grant["proposal_digest"] == hashlib.sha256(proposed).hexdigest()
        assert claimed["proposal"] == proposal(operation)
        assert client.get(url, headers=REQUESTER).json()["execution_state"] == "executing"
        result = {"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_policy_id": RULE}
        assert client.post(f"{url}/result", json=result, headers=REQUESTER).status_code == 403
        assert client.post(f"{url}/result", json=result, headers=WORKER).status_code == 200
        assert client.get(url, headers=REQUESTER).json()["result"] == result
        assert client.post(f"{url}/result", json=result, headers=WORKER).status_code == 200
    finally:
        store.close()
    reopened, client = app_at(tmp_path / "broker.sqlite", signer)
    try:
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 409
        assert client.get(url, headers=REQUESTER).json()["execution_state"] == "succeeded"
    finally:
        reopened.close()


def test_rejects_protected_rules_and_cross_request_assertions(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    try:
        invalid = proposal("delete")
        invalid["before"]["metadata"]["origin"] = "SYSTEM_DEFINED"
        assert client.post(API_PREFIX, json=invalid, headers=REQUESTER).status_code == 422
        first = client.post(API_PREFIX, json=proposal(), headers=REQUESTER).json()["request_id"]
        second = client.post(API_PREFIX, json=proposal(), headers=REQUESTER).json()["request_id"]
        credential = approve(client, f"{API_PREFIX}/{first}")
        approve(client, f"{API_PREFIX}/{second}")
        response = client.post(f"{API_PREFIX}/{second}/approval", json=credential, headers=OPERATOR)
        assert response.status_code == 409
    finally:
        store.close()


def test_expired_claim_only_offers_readback(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    try:
        request_id = client.post(API_PREFIX, json=proposal("update"), headers=REQUESTER).json()["request_id"]
        url = f"{API_PREFIX}/{request_id}"
        credential = approve(client, url)
        assert client.post(f"{url}/approval", json=credential, headers=OPERATOR).status_code == 200
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
        assert client.get(f"{url}/recovery", headers=WORKER).status_code == 409
        store.connection.execute("UPDATE unifi_broker_requests SET expires_at = 0")
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {
            "request_ids": [],
            "recover_ids": [request_id],
        }
        assert client.get(f"{url}/recovery", headers=WORKER).json() == {"proposal": proposal("update")}
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 409
        assert client.get(f"{url}/recovery", headers=REQUESTER).status_code == 403
    finally:
        store.close()


@pytest.mark.parametrize("expected_status", ["denied", "expired"])
def test_unapproved_requests_cannot_be_claimed(tmp_path, expected_status):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    try:
        request_id = client.post(API_PREFIX, json=proposal(), headers=REQUESTER).json()["request_id"]
        url = f"{API_PREFIX}/{request_id}"
        credential = approve(client, url)
        if expected_status == "denied":
            denied = client.post(f"{url}/denial", headers=OPERATOR)
            assert denied.json() == {"status": "denied"}
        else:
            store.connection.execute("UPDATE unifi_broker_requests SET expires_at = 0")
        status = client.get(url, headers=REQUESTER).json()
        assert status["status"] == expected_status
        assert status["execution_state"] == "not_executed"
        assert client.post(f"{url}/approval", json=credential, headers=OPERATOR).status_code == 409
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 409
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {
            "request_ids": [],
            "recover_ids": [],
        }
    finally:
        store.close()


def reorder_proposal(*, reason: str = "Reorder two rules") -> dict:
    return {
        "operation": "reorder",
        "target": {"site_id": SITE, "source_zone": SOURCE, "destination_zone": DESTINATION},
        "order": {"beforeSystemDefined": [RULE, RULE_TWO], "afterSystemDefined": []},
        "after_order": {"beforeSystemDefined": [RULE_TWO], "afterSystemDefined": [RULE]},
        "reason": reason,
    }


def traffic_list_proposal(
    operation: str = "traffic_list_create",
    *,
    site_id: str = SITE,
    list_type: str = "PORTS",
    items: list[dict] | None = None,
    after_items: list[dict] | None = None,
    reason: str = "Manage a traffic matching list",
) -> dict:
    if items is None:
        items = [
            {"type": "PORT_NUMBER", "value": 443},
            {"type": "PORT_NUMBER_RANGE", "start": 8000, "stop": 8080},
        ]
    if after_items is None:
        after_items = [{"type": "PORT_NUMBER", "value": 8443}]
    base = {"name": "Example List", "type": list_type, "items": items}
    if operation == "traffic_list_create":
        return {
            "operation": operation,
            "site_id": site_id,
            "list_id": None,
            "before": None,
            "after": base,
            "reason": reason,
        }
    before = {"id": TRAFFIC_LIST, **base}
    if operation == "traffic_list_delete":
        return {
            "operation": operation,
            "site_id": site_id,
            "list_id": TRAFFIC_LIST,
            "before": before,
            "after": None,
            "reason": reason,
        }
    return {
        "operation": operation,
        "site_id": site_id,
        "list_id": TRAFFIC_LIST,
        "before": before,
        "after": {"name": "Example List Updated", "type": list_type, "items": after_items},
        "reason": reason,
    }


def _extract_details_and_labels(page_html: str) -> tuple[dict, set[str]]:
    details_match = re.search(r'data-details="([^"]+)"', page_html)
    assert details_match is not None
    details = json.loads(html.unescape(details_match.group(1)))
    labels_match = re.search(r"const labels = \{([^}]+)\};", page_html)
    assert labels_match is not None
    label_keys = set(re.findall(r"([a-z_]+):", labels_match.group(1)))
    return details, label_keys


def test_reorder_approved_lifecycle_and_html_labels(tmp_path):
    signer = LeaseSigner.generate()
    store, client = app_at(tmp_path / "broker.sqlite", signer)
    payload = reorder_proposal(reason="Move rule <before> & verify")
    try:
        created = client.post(API_PREFIX, json=payload, headers=REQUESTER)
        assert created.status_code == 201, created.text
        request_id = created.json()["request_id"]
        url = f"{API_PREFIX}/{request_id}"
        page = client.get(f"{url}/approval", headers=OPERATOR)
        assert page.status_code == 200
        assert "<before>" not in page.text
        details, label_keys = _extract_details_and_labels(page.text)
        assert set(details) <= label_keys
        assert details["action"] == "reorder"
        assert "after_ordering" in details
        credential = approve(client, url)
        assert client.post(f"{url}/approval", json=credential, headers=OPERATOR).status_code == 200
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {"request_ids": [request_id], "recover_ids": []}
        claimed = client.post(f"{url}/claim", headers=WORKER)
        assert claimed.status_code == 200, claimed.text
        body = claimed.json()
        signed_bytes = json.dumps(body["grant"], sort_keys=True, separators=(",", ":")).encode()
        signer.private_key.public_key().verify(b64decode(body["signature"]), signed_bytes)
        proposed = json.dumps(body["proposal"], sort_keys=True, separators=(",", ":")).encode()
        assert body["grant"]["proposal_digest"] == hashlib.sha256(proposed).hexdigest()
        assert body["proposal"] == payload
        result = {"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_policy_id": None}
        assert client.post(f"{url}/result", json=result, headers=WORKER).status_code == 200
        assert client.get(url, headers=REQUESTER).json()["result"] == result
    finally:
        store.close()


@pytest.mark.parametrize(
    ("operation", "list_type", "items", "after_items"),
    [
        (
            "traffic_list_create",
            "PORTS",
            [{"type": "PORT_NUMBER", "value": 443}, {"type": "PORT_NUMBER_RANGE", "start": 8000, "stop": 8080}],
            None,
        ),
        (
            "traffic_list_update",
            "IPV4_ADDRESSES",
            [{"type": "IP_ADDRESS", "value": "192.0.2.10"}],
            [
                {"type": "IP_ADDRESS", "value": "192.0.2.10"},
                {"type": "SUBNET", "value": "198.51.100.0/24"},
                {"type": "IP_ADDRESS_RANGE", "start": "203.0.113.10", "stop": "203.0.113.20"},
            ],
        ),
        (
            "traffic_list_update",
            "IPV6_ADDRESSES",
            [{"type": "IP_ADDRESS", "value": "2001:db8::1"}],
            [
                {"type": "SUBNET", "value": "2001:db8::/64"},
                {"type": "IP_ADDRESS_RANGE", "start": "2001:db8::10", "stop": "2001:db8::20"},
            ],
        ),
        (
            "traffic_list_delete",
            "PORTS",
            [{"type": "PORT_NUMBER", "value": 53}],
            None,
        ),
    ],
)
def test_traffic_list_approved_lifecycle(tmp_path, operation, list_type, items, after_items):
    signer = LeaseSigner.generate()
    store, client = app_at(tmp_path / "broker.sqlite", signer, traffic_list_sites=[SITE])
    payload = traffic_list_proposal(
        operation,
        list_type=list_type,
        items=items,
        after_items=after_items,
        reason="Update <list> & verify",
    )
    try:
        created = client.post(API_PREFIX, json=payload, headers=REQUESTER)
        assert created.status_code == 201, created.text
        request_id = created.json()["request_id"]
        url = f"{API_PREFIX}/{request_id}"
        page = client.get(f"{url}/approval", headers=OPERATOR)
        assert page.status_code == 200
        assert "<list>" not in page.text
        details, label_keys = _extract_details_and_labels(page.text)
        assert set(details) <= label_keys
        assert details["site_id"] == SITE
        assert "list_id" in details
        credential = approve(client, url)
        assert client.post(f"{url}/approval", json=credential, headers=OPERATOR).status_code == 200
        claimed = client.post(f"{url}/claim", headers=WORKER)
        assert claimed.status_code == 200, claimed.text
        body = claimed.json()
        signed_bytes = json.dumps(body["grant"], sort_keys=True, separators=(",", ":")).encode()
        signer.private_key.public_key().verify(b64decode(body["signature"]), signed_bytes)
        proposed = json.dumps(body["proposal"], sort_keys=True, separators=(",", ":")).encode()
        assert body["grant"]["proposal_digest"] == hashlib.sha256(proposed).hexdigest()
        assert body["proposal"] == payload
        result = {"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_list_id": TRAFFIC_LIST}
        assert client.post(f"{url}/result", json=result, headers=WORKER).status_code == 200
        stored = client.get(url, headers=REQUESTER).json()["result"]
        assert stored == {
            "state": "succeeded",
            "code": "UNIFI_VERIFIED",
            "observed_policy_id": None,
            "observed_list_id": TRAFFIC_LIST,
        }
    finally:
        store.close()


def test_reorder_and_traffic_list_recovery_and_policy_revocation(tmp_path):
    signer = LeaseSigner.generate()
    db = tmp_path / "broker.sqlite"
    store, client = app_at(db, signer, traffic_list_sites=[SITE])
    reorder_body = reorder_proposal()
    tlist_body = traffic_list_proposal("traffic_list_update")
    try:
        r_id = client.post(API_PREFIX, json=reorder_body, headers=REQUESTER).json()["request_id"]
        t_id = client.post(API_PREFIX, json=tlist_body, headers=REQUESTER).json()["request_id"]
        for req_id in (r_id, t_id):
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
            assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
        store.connection.execute("UPDATE unifi_broker_requests SET expires_at = 0")
        assert client.get(f"{API_PREFIX}/{r_id}/recovery", headers=WORKER).json() == {"proposal": reorder_body}
        assert client.get(f"{API_PREFIX}/{t_id}/recovery", headers=WORKER).json() == {"proposal": tlist_body}

        # Approved but unclaimed requests must fail closed if policy narrows before claim.
        r_claim_id = client.post(API_PREFIX, json=reorder_body, headers=REQUESTER).json()["request_id"]
        t_claim_id = client.post(API_PREFIX, json=tlist_body, headers=REQUESTER).json()["request_id"]
        for req_id in (r_claim_id, t_claim_id):
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
    finally:
        store.close()

    other_target = {"site_id": OTHER_SITE, "source_zone": SOURCE, "destination_zone": DESTINATION}
    reopened, narrowed = app_at(db, signer, targets=[other_target], traffic_list_sites=[])
    try:
        assert narrowed.get(f"{API_PREFIX}/{r_id}/recovery", headers=WORKER).status_code == 403
        assert narrowed.get(f"{API_PREFIX}/{t_id}/recovery", headers=WORKER).status_code == 403
        assert narrowed.post(f"{API_PREFIX}/{r_claim_id}/claim", headers=WORKER).status_code == 403
        assert narrowed.post(f"{API_PREFIX}/{t_claim_id}/claim", headers=WORKER).status_code == 403
    finally:
        reopened.close()


def test_reorder_and_policy_refusals(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    try:
        # Unadmitted target -> 403
        out_of_scope = reorder_proposal()
        out_of_scope["target"]["site_id"] = OTHER_SITE
        assert client.post(API_PREFIX, json=out_of_scope, headers=REQUESTER).status_code == 403

        # Added UUID
        added = reorder_proposal()
        added["after_order"]["afterSystemDefined"] = [RULE, RULE_THREE]
        assert client.post(API_PREFIX, json=added, headers=REQUESTER).status_code == 422

        # Dropped UUID
        dropped = reorder_proposal()
        dropped["after_order"]["afterSystemDefined"] = []
        assert client.post(API_PREFIX, json=dropped, headers=REQUESTER).status_code == 422

        # Duplicate UUID in order or after_order
        dup_before = reorder_proposal()
        dup_before["order"] = {"beforeSystemDefined": [RULE], "afterSystemDefined": [RULE]}
        assert client.post(API_PREFIX, json=dup_before, headers=REQUESTER).status_code == 422

        dup_after = reorder_proposal()
        dup_after["after_order"] = {"beforeSystemDefined": [RULE, RULE], "afterSystemDefined": []}
        assert client.post(API_PREFIX, json=dup_after, headers=REQUESTER).status_code == 422

        # No-op reorder
        noop = reorder_proposal()
        noop["after_order"] = noop["order"]
        assert client.post(API_PREFIX, json=noop, headers=REQUESTER).status_code == 422

        # Empty zone pair
        empty = reorder_proposal()
        empty["order"] = {"beforeSystemDefined": [], "afterSystemDefined": []}
        empty["after_order"] = {"beforeSystemDefined": [], "afterSystemDefined": []}
        assert client.post(API_PREFIX, json=empty, headers=REQUESTER).status_code == 422

        # Policy proposal: sentinel index 2147483647 and duplicate order IDs rejected
        sentinel = proposal("update")
        sentinel["before"]["index"] = 2_147_483_647
        assert client.post(API_PREFIX, json=sentinel, headers=REQUESTER).status_code == 422

        dup_policy_order = proposal("create")
        dup_policy_order["order"] = {"beforeSystemDefined": [RULE], "afterSystemDefined": [RULE]}
        assert client.post(API_PREFIX, json=dup_policy_order, headers=REQUESTER).status_code == 422
    finally:
        store.close()


def test_traffic_list_refusals_and_result_exclusivity(tmp_path):
    # Default empty traffic_list_sites refuses with 403
    store_closed, closed_client = app_at(tmp_path / "closed.sqlite", LeaseSigner.generate())
    try:
        assert closed_client.post(API_PREFIX, json=traffic_list_proposal(), headers=REQUESTER).status_code == 403
    finally:
        store_closed.close()

    store, client = app_at(tmp_path / "open.sqlite", LeaseSigner.generate(), traffic_list_sites=[SITE])
    try:
        # Unadmitted site -> 403
        assert (
            client.post(
                API_PREFIX,
                json=traffic_list_proposal(site_id=OTHER_SITE),
                headers=REQUESTER,
            ).status_code
            == 403
        )

        # Invalid list shapes -> 422
        invalid_payloads = [
            traffic_list_proposal(list_type="DOMAINS", items=[{"type": "DOMAIN", "value": "example.test"}]),
            traffic_list_proposal(items=[]),
            traffic_list_proposal(list_type="PORTS", items=[{"type": "IP_ADDRESS", "value": "192.0.2.1"}]),
            traffic_list_proposal(list_type="PORTS", items=[{"type": "PORT_NUMBER", "value": 0}]),
            traffic_list_proposal(list_type="PORTS", items=[{"type": "PORT_NUMBER", "value": 65536}]),
            traffic_list_proposal(list_type="PORTS", items=[{"type": "PORT_NUMBER", "value": True}]),
            traffic_list_proposal(
                list_type="PORTS",
                items=[{"type": "PORT_NUMBER_RANGE", "start": 9000, "stop": 8000}],
            ),
            traffic_list_proposal(list_type="IPV4_ADDRESSES", items=[{"type": "PORT_NUMBER", "value": 443}]),
            traffic_list_proposal(
                list_type="IPV4_ADDRESSES",
                items=[{"type": "IP_ADDRESS_RANGE", "start": "192.0.2.20", "stop": "192.0.2.10"}],
            ),
            traffic_list_proposal(list_type="IPV4_ADDRESSES", items=[{"type": "SUBNET", "value": "192.0.2.1"}]),
            traffic_list_proposal(list_type="IPV6_ADDRESSES", items=[{"type": "IP_ADDRESS", "value": "192.0.2.1"}]),
        ]
        # id present in after
        with_id = traffic_list_proposal("traffic_list_create")
        with_id["after"]["id"] = TRAFFIC_LIST
        invalid_payloads.append(with_id)

        # type change on update
        type_change = traffic_list_proposal("traffic_list_update")
        type_change["after"]["type"] = "IPV4_ADDRESSES"
        type_change["after"]["items"] = [{"type": "IP_ADDRESS", "value": "192.0.2.1"}]
        invalid_payloads.append(type_change)

        # no-op update
        noop_update = traffic_list_proposal("traffic_list_update")
        noop_update["after"] = {k: v for k, v in noop_update["before"].items() if k != "id"}
        invalid_payloads.append(noop_update)

        # delete with non-null after
        bad_delete = traffic_list_proposal("traffic_list_delete")
        bad_delete["after"] = {"name": "Nope", "type": "PORTS", "items": [{"type": "PORT_NUMBER", "value": 80}]}
        invalid_payloads.append(bad_delete)

        # mismatched list_id vs before.id
        mismatch = traffic_list_proposal("traffic_list_delete")
        mismatch["before"]["id"] = RULE
        invalid_payloads.append(mismatch)

        for bad in invalid_payloads:
            assert client.post(API_PREFIX, json=bad, headers=REQUESTER).status_code == 422, bad

        # UniFiResult rejects setting both observed_policy_id and observed_list_id
        req_id = client.post(API_PREFIX, json=traffic_list_proposal(), headers=REQUESTER).json()["request_id"]
        url = f"{API_PREFIX}/{req_id}"
        cred = approve(client, url)
        assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
        both = {
            "state": "succeeded",
            "code": "UNIFI_VERIFIED",
            "observed_policy_id": RULE,
            "observed_list_id": TRAFFIC_LIST,
        }
        assert client.post(f"{url}/result", json=both, headers=WORKER).status_code == 422
    finally:
        store.close()


def test_work_filters_revoked_rows_before_page_limit(tmp_path):
    signer = LeaseSigner.generate()
    db = tmp_path / "broker.sqlite"
    store, client = app_at(db, signer, traffic_list_sites=[SITE, OTHER_SITE])
    revoked_body = traffic_list_proposal("traffic_list_update", site_id=OTHER_SITE)
    allowed_body = traffic_list_proposal("traffic_list_update", site_id=SITE)
    revoked_recover_ids: list[str] = []
    revoked_claim_ids: list[str] = []
    try:
        # Create 21 revoked recovery rows and 21 revoked unclaimed approved rows ahead of 1 allowed row each.
        for _ in range(21):
            req_id = client.post(API_PREFIX, json=revoked_body, headers=REQUESTER).json()["request_id"]
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
            assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
            revoked_recover_ids.append(req_id)
        allowed_recover_id = client.post(API_PREFIX, json=allowed_body, headers=REQUESTER).json()["request_id"]
        url = f"{API_PREFIX}/{allowed_recover_id}"
        cred = approve(client, url)
        assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
        store.connection.execute("UPDATE unifi_broker_requests SET expires_at = 0")

        for _ in range(21):
            req_id = client.post(API_PREFIX, json=revoked_body, headers=REQUESTER).json()["request_id"]
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
            revoked_claim_ids.append(req_id)
        allowed_claim_id = client.post(API_PREFIX, json=allowed_body, headers=REQUESTER).json()["request_id"]
        url = f"{API_PREFIX}/{allowed_claim_id}"
        cred = approve(client, url)
        assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
    finally:
        store.close()

    reopened, narrowed = app_at(db, signer, traffic_list_sites=[SITE])
    try:
        work = narrowed.get("/v1/unifi/work", headers=WORKER).json()
        assert work == {
            "request_ids": [allowed_claim_id],
            "recover_ids": [allowed_recover_id],
        }
        assert narrowed.get(f"{API_PREFIX}/{revoked_recover_ids[0]}/recovery", headers=WORKER).status_code == 403
        assert narrowed.post(f"{API_PREFIX}/{revoked_claim_ids[0]}/claim", headers=WORKER).status_code == 403
    finally:
        reopened.close()


def test_traffic_list_only_policy_starts_and_refuses_empty_policy(tmp_path):
    with pytest.raises(ValidationError):
        UniFiPolicy(
            requesters={"agent-example": "192.0.2.10"},
            executor="executor-example",
            executor_sources=["192.0.2.12"],
            targets=[],
            traffic_list_sites=[],
        )

    store, client = app_at(
        tmp_path / "broker.sqlite",
        LeaseSigner.generate(),
        targets=[],
        traffic_list_sites=[SITE],
    )
    try:
        assert client.post(API_PREFIX, json=traffic_list_proposal(), headers=REQUESTER).status_code == 201
        assert client.post(API_PREFIX, json=proposal("create"), headers=REQUESTER).status_code == 403
        assert client.post(API_PREFIX, json=reorder_proposal(), headers=REQUESTER).status_code == 403
    finally:
        store.close()


def test_legacy_v030_row_allows_recovery_but_not_new_claim(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    legacy = proposal("update")
    legacy["order"] = {"beforeSystemDefined": [RULE], "afterSystemDefined": [RULE]}
    legacy["before"]["index"] = 2_147_483_647
    encoded = json.dumps(legacy, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    recover_id = "b0000000-0000-4000-8000-000000000001"
    unclaimed_id = "b0000000-0000-4000-8000-000000000002"
    future = int(time.time()) + 300
    try:
        with store._lock, store._transaction():
            store.connection.execute(
                """
                INSERT INTO unifi_broker_requests
                    (request_id, proposal, digest, requester, source, status, expires_at,
                     approved_by, claimed_at, claimed_by)
                VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'approved', 0,
                        'operator-example', 0, 'executor-example')
                """,
                (recover_id, encoded, digest),
            )
            store.connection.execute(
                """
                INSERT INTO unifi_broker_requests
                    (request_id, proposal, digest, requester, source, status, expires_at, approved_by)
                VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'approved', ?, 'operator-example')
                """,
                (unclaimed_id, encoded, digest, future),
            )
        work = client.get("/v1/unifi/work", headers=WORKER).json()
        assert work == {"request_ids": [], "recover_ids": [recover_id]}
        recovered = client.get(f"{API_PREFIX}/{recover_id}/recovery", headers=WORKER)
        assert recovered.status_code == 200, recovered.text
        assert recovered.json() == {"proposal": legacy}
        assert client.post(f"{API_PREFIX}/{unclaimed_id}/claim", headers=WORKER).status_code == 409
    finally:
        store.close()

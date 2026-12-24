from __future__ import annotations

import hashlib
import html
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from privilege_broker import unifi as unifi_mod
from privilege_broker.core.ceremony import Purpose, begin
from privilege_broker.core.migrations import migrate
from privilege_broker.pve.authorization import LeaseSigner, b64decode, b64encode
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerPasskey, BrokerStore, create_broker_app
from privilege_broker.unifi import (
    _PRUNE_TERMINAL_SQL,
    _PRUNE_UNCLAIMED_SQL,
    API_PREFIX,
    GRANT_TTL,
    UniFiPolicy,
    _missing_scope_sql,
    _prune_terminal_requests,
    _work_approved_sql,
    _work_recover_sql,
)

SITE = "a0000000-0000-4000-8000-000000000001"
OTHER_SITE = "a0000000-0000-4000-8000-000000000099"
SOURCE = "a0000000-0000-4000-8000-000000000002"
DESTINATION = "a0000000-0000-4000-8000-000000000003"
RULE = "a0000000-0000-4000-8000-000000000004"
RULE_TWO = "a0000000-0000-4000-8000-000000000005"
RULE_THREE = "a0000000-0000-4000-8000-000000000006"
TRAFFIC_LIST = "a0000000-0000-4000-8000-000000000007"
PROXY_TOKEN = "synthetic-operator-proxy-test-value"
PASSKEY_ID = b64encode(b"synthetic-passkey")
OPERATOR = {"x-unifi-broker-operator": PROXY_TOKEN, "origin": "https://broker.example.test"}


def headers(identity: str, address: str) -> dict[str, str]:
    return {"x-pve-broker-mtls-identity": identity, "x-pve-broker-mtls-source-ip": address}


REQUESTER = headers("agent-example", "192.0.2.10")
OTHER = headers("agent-other", "192.0.2.11")
WORKER = headers("executor-example", "192.0.2.12")
WORKER_V2 = {**WORKER, "x-unifi-executor-capabilities": "policy,reorder,traffic_list"}


class TestVerifier:
    __test__ = False

    def verify(self, credential, challenge, passkey):
        if credential.get("challenge") != b64encode(challenge):
            raise ValueError("challenge does not match")
        return passkey.operator, passkey.sign_count + 1


def proposal(operation: str = "create", *, site_id: str = SITE) -> dict:
    rule = {
        "source": {"zoneId": SOURCE},
        "destination": {"zoneId": DESTINATION},
        "enabled": False,
    }
    before = None if operation == "create" else {**rule, "id": RULE, "metadata": {"origin": "USER_DEFINED"}}
    return {
        "operation": operation,
        "target": {"site_id": site_id, "source_zone": SOURCE, "destination_zone": DESTINATION},
        "policy_id": None if before is None else RULE,
        "before": before,
        "after": None if operation == "delete" else rule,
        "order": {"beforeSystemDefined": [], "afterSystemDefined": []},
        "reason": "Test a firewall change",
    }


def reorder_proposal(*, site_id: str = SITE, reason: str = "Reorder <rules> & verify") -> dict:
    return {
        "operation": "reorder",
        "target": {"site_id": site_id, "source_zone": SOURCE, "destination_zone": DESTINATION},
        "order": {"beforeSystemDefined": [RULE], "afterSystemDefined": [RULE_TWO]},
        "after_order": {"beforeSystemDefined": [RULE_TWO, RULE], "afterSystemDefined": []},
        "reason": reason,
    }


def traffic_list_proposal(
    operation: str = "traffic_list_create",
    *,
    site_id: str = SITE,
    list_type: str = "PORTS",
    items: list[dict] | None = None,
    after_items: list[dict] | None = None,
    reason: str = "Manage traffic list",
) -> dict:
    base_items = [{"type": "PORT_NUMBER", "value": 443}] if items is None else items
    next_items = [{"type": "PORT_NUMBER_RANGE", "start": 8000, "stop": 8080}] if after_items is None else after_items
    before = (
        None
        if operation == "traffic_list_create"
        else {"id": TRAFFIC_LIST, "name": "Example List", "type": list_type, "items": base_items}
    )
    after = (
        None
        if operation == "traffic_list_delete"
        else {
            "name": "Example List Updated" if operation == "traffic_list_update" else "Example List",
            "type": list_type,
            "items": next_items if operation == "traffic_list_update" else base_items,
        }
    )
    return {
        "operation": operation,
        "site_id": site_id,
        "list_id": None if before is None else TRAFFIC_LIST,
        "before": before,
        "after": after,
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


def app_at(
    db: Path,
    signer: LeaseSigner,
    *,
    enabled: bool = True,
    targets: list[dict] | None = None,
    allow_reorder: bool = False,
    traffic_list_sites: list[str] | None = None,
):
    store = BrokerStore(db)
    migrate(store)
    if not store.has_passkey():
        store.add_passkey(BrokerPasskey(PASSKEY_ID, "operator-example", b"example", 0))
    policy = UniFiPolicy(
        requesters={"agent-example": "192.0.2.10", "agent-other": "192.0.2.11"},
        executor="executor-example",
        executor_sources=["192.0.2.12"],
        targets=targets if targets is not None else [proposal()["target"]],
        allow_reorder=allow_reorder,
        traffic_list_sites=traffic_list_sites if traffic_list_sites is not None else [],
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
    return assertion(options.json()["challenge"])


def assertion(challenge: str) -> dict:
    """Return the body with a fake assertion and the client data of a browser."""
    client_data = b64encode(json.dumps({"challenge": challenge}).encode())
    return {"credential": {"id": PASSKEY_ID, "challenge": challenge, "response": {"clientDataJSON": client_data}}}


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


@pytest.mark.parametrize(("remaining", "lifetime"), [(30, 30), (GRANT_TTL + 30, GRANT_TTL)])
def test_grant_of_an_approval_from_an_earlier_version_keeps_its_end(tmp_path, monkeypatch, remaining, lifetime):
    clock = [1_000_000]
    monkeypatch.setattr(unifi_mod.time, "time", lambda: clock[0])
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    try:
        url = f"{API_PREFIX}/{client.post(API_PREFIX, json=proposal(), headers=REQUESTER).json()['request_id']}"
        assert client.post(f"{url}/approval", json=approve(client, url), headers=OPERATOR).status_code == 200
        deadline = clock[0] + unifi_mod.REQUEST_TTL
        store.connection.execute(
            "UPDATE unifi_broker_requests SET expires_at = ?, pickup_deadline = NULL", (deadline,)
        )

        clock[0] = deadline - remaining
        grant = client.post(f"{url}/claim", headers=WORKER).json()["grant"]
        assert grant["expires_at"] - grant["issued_at"] == lifetime
    finally:
        store.close()


def test_pickup_window_starts_at_approval_and_the_grant_at_claim(tmp_path, monkeypatch):
    clock = [1_000_000]
    monkeypatch.setattr(unifi_mod.time, "time", lambda: clock[0])
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    try:
        urls = []
        for _ in range(2):
            request_id = client.post(API_PREFIX, json=proposal(), headers=REQUESTER).json()["request_id"]
            urls.append(f"{API_PREFIX}/{request_id}")
        used, unused = urls
        pending = client.get(used, headers=REQUESTER).json()
        assert (pending["pickup_state"], pending["pickup_deadline"]) == (None, None)

        clock[0] += unifi_mod.REQUEST_TTL - 1
        for url in urls:
            assert client.post(f"{url}/approval", json=approve(client, url), headers=OPERATOR).status_code == 200
        pickup_deadline = clock[0] + unifi_mod.UNIFI_PICKUP_WINDOW_SECONDS
        clock[0] = pickup_deadline - 1
        browser = client.get(f"{used}/status", headers=OPERATOR).json()
        assert browser == {"status": "approved", "pickup_state": "waiting", "pickup_deadline": pickup_deadline}
        assert len(client.get("/v1/unifi/work", headers=WORKER).json()["request_ids"]) == 2

        grant = client.post(f"{used}/claim", headers=WORKER).json()["grant"]
        assert grant["expires_at"] - grant["issued_at"] == GRANT_TTL
        claimed = client.get(used, headers=REQUESTER).json()
        assert (claimed["pickup_state"], claimed["execution_state"]) == ("picked_up", "executing")

        clock[0] = pickup_deadline
        assert client.post(f"{unused}/claim", headers=WORKER).status_code == 409
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {"request_ids": [], "recover_ids": []}
        expired = client.get(unused, headers=REQUESTER).json()
        assert (expired["status"], expired["pickup_state"]) == ("expired", "expired_unused")

        clock[0] = grant["expires_at"] - 1
        assert client.get(f"{used}/recovery", headers=WORKER).status_code == 409
        clock[0] = grant["expires_at"]
        assert client.get(f"{used}/recovery", headers=WORKER).status_code == 200
        uncertain = client.get(used, headers=REQUESTER).json()
        assert (uncertain["status"], uncertain["execution_state"]) == ("approved", "uncertain")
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


def test_work_filters_revoked_targets_in_sqlite_before_limit(tmp_path):
    signer = LeaseSigner.generate()
    db = tmp_path / "broker.sqlite"
    primary_target = proposal(site_id=SITE)["target"]
    other_target = proposal(site_id=OTHER_SITE)["target"]
    store, client = app_at(db, signer, targets=[primary_target, other_target])
    revoked_recover_ids: list[str] = []
    revoked_claim_ids: list[str] = []
    future = int(time.time()) + 300
    try:
        for _ in range(21):
            req_id = client.post(API_PREFIX, json=proposal("update", site_id=OTHER_SITE), headers=REQUESTER).json()[
                "request_id"
            ]
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
            assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
            revoked_recover_ids.append(req_id)

        allowed_recover_id = client.post(API_PREFIX, json=proposal("update", site_id=SITE), headers=REQUESTER).json()[
            "request_id"
        ]
        url = f"{API_PREFIX}/{allowed_recover_id}"
        cred = approve(client, url)
        assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 200

        # Deterministic sort keys: every revoked recovery row sorts strictly before the allowed row.
        with store.transaction():
            for req_id in revoked_recover_ids:
                store.connection.execute(
                    "UPDATE unifi_broker_requests SET claimed_at = 100, expires_at = 100 WHERE request_id = ?",
                    (req_id,),
                )
            store.connection.execute(
                "UPDATE unifi_broker_requests SET claimed_at = 200, expires_at = 200 WHERE request_id = ?",
                (allowed_recover_id,),
            )

        for _ in range(21):
            req_id = client.post(API_PREFIX, json=proposal("create", site_id=OTHER_SITE), headers=REQUESTER).json()[
                "request_id"
            ]
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
            revoked_claim_ids.append(req_id)

        allowed_claim_id = client.post(API_PREFIX, json=proposal("create", site_id=SITE), headers=REQUESTER).json()[
            "request_id"
        ]
        url = f"{API_PREFIX}/{allowed_claim_id}"
        cred = approve(client, url)
        assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200

        # Deterministic sort keys: every revoked unclaimed row expires strictly before the allowed row.
        with store.transaction():
            for req_id in revoked_claim_ids:
                store.connection.execute(
                    "UPDATE unifi_broker_requests SET expires_at = ? WHERE request_id = ?",
                    (future, req_id),
                )
            store.connection.execute(
                "UPDATE unifi_broker_requests SET expires_at = ? WHERE request_id = ?",
                (future + 60, allowed_claim_id),
            )
    finally:
        store.close()

    reopened, narrowed = app_at(db, signer, targets=[primary_target])
    try:
        assert narrowed.get("/v1/unifi/work", headers=WORKER).json() == {
            "request_ids": [allowed_claim_id],
            "recover_ids": [allowed_recover_id],
        }
        assert narrowed.get(f"{API_PREFIX}/{revoked_recover_ids[0]}/recovery", headers=WORKER).status_code == 403
        assert narrowed.post(f"{API_PREFIX}/{revoked_claim_ids[0]}/claim", headers=WORKER).status_code == 403
    finally:
        reopened.close()


def test_legacy_table_without_scope_key_is_migrated_and_backfilled(tmp_path, monkeypatch):
    monkeypatch.setattr(unifi_mod, "_BACKFILL_BATCH_SIZE", 1)
    db = tmp_path / "legacy.sqlite"
    store = BrokerStore(db)
    allowed_prop = proposal("update", site_id=SITE)
    revoked_prop = proposal("update", site_id=OTHER_SITE)
    allowed_json = json.dumps(allowed_prop, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    revoked_json = json.dumps(revoked_prop, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    allowed_id = "b0000000-0000-4000-8000-000000000001"
    revoked_id = "b0000000-0000-4000-8000-000000000002"
    corrupt_id = "b0000000-0000-4000-8000-000000000003"
    tampered_id = "b0000000-0000-4000-8000-000000000004"
    try:
        with store.transaction():
            store.connection.execute(
                """
                CREATE TABLE unifi_broker_requests (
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
                    result TEXT
                )
                """
            )
            for req_id, raw, digest in (
                (revoked_id, revoked_json, hashlib.sha256(revoked_json.encode()).hexdigest()),
                (allowed_id, allowed_json, hashlib.sha256(allowed_json.encode()).hexdigest()),
                (corrupt_id, "not-valid-json", hashlib.sha256(b"not-valid-json").hexdigest()),
                (tampered_id, allowed_json, "0" * 64),
            ):
                store.connection.execute(
                    """
                    INSERT INTO unifi_broker_requests
                        (request_id, proposal, digest, requester, source, status, expires_at,
                         approved_by, claimed_at, claimed_by)
                    VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'approved', 100,
                            'operator-example', 100, 'executor-example')
                    """,
                    (req_id, raw, digest),
                )
    finally:
        store.close()

    reopened, client = app_at(db, LeaseSigner.generate(), targets=[allowed_prop["target"]])
    try:
        rows = {
            row["request_id"]: row["scope_key"]
            for row in reopened.connection.execute(
                "SELECT request_id, scope_key FROM unifi_broker_requests"
            ).fetchall()
        }
        assert rows[allowed_id] == f"zone:{SITE}:{SOURCE}:{DESTINATION}"
        assert rows[revoked_id] == f"zone:{OTHER_SITE}:{SOURCE}:{DESTINATION}"
        assert rows[corrupt_id] is None
        assert rows[tampered_id] is None
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {
            "request_ids": [],
            "recover_ids": [allowed_id],
        }
        assert client.get(f"{API_PREFIX}/{allowed_id}/recovery", headers=WORKER).json() == {"proposal": allowed_prop}
        assert client.get(f"{API_PREFIX}/{revoked_id}/recovery", headers=WORKER).status_code == 403
    finally:
        reopened.close()


def test_work_queries_use_covering_scope_indexes(tmp_path):
    store, _ = app_at(
        tmp_path / "plan.sqlite",
        LeaseSigner.generate(),
        targets=[proposal(site_id=SITE)["target"], proposal(site_id=OTHER_SITE)["target"]],
    )
    try:
        for scopes in (
            (f"zone:{SITE}:{SOURCE}:{DESTINATION}",),
            (f"zone:{SITE}:{SOURCE}:{DESTINATION}", f"reorder:{SITE}:{SOURCE}:{DESTINATION}"),
            (
                f"zone:{SITE}:{SOURCE}:{DESTINATION}",
                f"reorder:{SITE}:{SOURCE}:{DESTINATION}",
                f"traffic_list:{SITE}",
            ),
        ):
            approved_plan = "\n".join(
                row["detail"]
                for row in store.connection.execute(
                    f"EXPLAIN QUERY PLAN {_work_approved_sql(len(scopes))}",
                    (*scopes, 1000),
                ).fetchall()
            )
            recover_plan = "\n".join(
                row["detail"]
                for row in store.connection.execute(
                    f"EXPLAIN QUERY PLAN {_work_recover_sql(len(scopes))}",
                    ("executor-example", *scopes, 90, 1000),
                ).fetchall()
            )
            assert "COVERING INDEX idx_unifi_work_approved" in approved_plan, approved_plan
            assert "COVERING INDEX idx_unifi_work_recover" in recover_plan, recover_plan

        first_missing_plan = "\n".join(
            row["detail"]
            for row in store.connection.execute(
                f"EXPLAIN QUERY PLAN {_missing_scope_sql(after_cursor=False)}",
                (100,),
            ).fetchall()
        )
        next_missing_plan = "\n".join(
            row["detail"]
            for row in store.connection.execute(
                f"EXPLAIN QUERY PLAN {_missing_scope_sql(after_cursor=True)}",
                ("0", 100),
            ).fetchall()
        )
        assert "INDEX idx_unifi_scope_key_missing" in first_missing_plan, first_missing_plan
        assert "INDEX idx_unifi_scope_key_missing" in next_missing_plan, next_missing_plan
    finally:
        store.close()


def test_recovery_rejects_tampered_proposal_digest(tmp_path):
    store, client = app_at(tmp_path / "digest.sqlite", LeaseSigner.generate())
    try:
        request_id = client.post(API_PREFIX, json=proposal("update"), headers=REQUESTER).json()["request_id"]
        url = f"{API_PREFIX}/{request_id}"
        credential = approve(client, url)
        assert client.post(f"{url}/approval", json=credential, headers=OPERATOR).status_code == 200
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
        altered = proposal("update")
        altered["reason"] = "Altered after approval"
        encoded = json.dumps(altered, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        with store.transaction():
            store.connection.execute(
                "UPDATE unifi_broker_requests SET expires_at = 0, proposal = ? WHERE request_id = ?",
                (encoded, request_id),
            )
        assert client.get(f"{url}/recovery", headers=WORKER).status_code == 409
    finally:
        store.close()


def test_interrupted_backfill_resumes_and_creates_missing_index(tmp_path, monkeypatch):
    monkeypatch.setattr(unifi_mod, "_BACKFILL_BATCH_SIZE", 1)
    db = tmp_path / "resumed.sqlite"
    store = BrokerStore(db)
    allowed_prop = proposal("update", site_id=SITE)
    encoded = json.dumps(allowed_prop, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    already_done_id = "c0000000-0000-4000-8000-000000000001"
    remaining_id = "c0000000-0000-4000-8000-000000000002"
    scope = f"zone:{SITE}:{SOURCE}:{DESTINATION}"
    try:
        with store.transaction():
            store.connection.execute(
                """
                CREATE TABLE unifi_broker_requests (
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
            store.connection.execute(
                """
                INSERT INTO unifi_broker_requests
                    (request_id, proposal, digest, requester, source, status, expires_at,
                     approved_by, claimed_at, claimed_by, scope_key)
                VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'approved', 100,
                        'operator-example', 100, 'executor-example', ?)
                """,
                (already_done_id, encoded, digest, scope),
            )
            store.connection.execute(
                """
                INSERT INTO unifi_broker_requests
                    (request_id, proposal, digest, requester, source, status, expires_at,
                     approved_by, claimed_at, claimed_by, scope_key)
                VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'approved', 100,
                        'operator-example', 100, 'executor-example', NULL)
                """,
                (remaining_id, encoded, digest),
            )
    finally:
        store.close()

    reopened, client = app_at(db, LeaseSigner.generate(), targets=[allowed_prop["target"]])
    try:
        idx = reopened.connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_unifi_scope_key_missing'"
        ).fetchone()
        assert idx is not None
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {
            "request_ids": [],
            "recover_ids": [already_done_id, remaining_id],
        }
    finally:
        reopened.close()


def test_work_multi_scope_global_order_and_limit_cap(tmp_path):
    signer = LeaseSigner.generate()
    primary_target = proposal(site_id=SITE)["target"]
    other_target = proposal(site_id=OTHER_SITE)["target"]
    store, client = app_at(tmp_path / "multi.sqlite", signer, targets=[primary_target, other_target])
    future = int(time.time()) + 300
    expected_claims: list[tuple[int, str]] = []
    expected_recovers: list[tuple[int, str]] = []
    try:
        # 24 approved-unclaimed rows interleaved across both targets.
        for idx in range(24):
            site = SITE if idx % 2 == 0 else OTHER_SITE
            req_id = client.post(API_PREFIX, json=proposal("create", site_id=site), headers=REQUESTER).json()[
                "request_id"
            ]
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
            expires_at = future + idx
            expected_claims.append((expires_at, req_id))
            with store.transaction():
                store.connection.execute(
                    "UPDATE unifi_broker_requests SET expires_at = ? WHERE request_id = ?",
                    (expires_at, req_id),
                )

        # 24 expired claimed recovery rows interleaved across both targets.
        for idx in range(24):
            site = OTHER_SITE if idx % 2 == 0 else SITE
            req_id = client.post(API_PREFIX, json=proposal("update", site_id=site), headers=REQUESTER).json()[
                "request_id"
            ]
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
            assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
            claimed_at = 100 + idx
            expected_recovers.append((claimed_at, req_id))
            with store.transaction():
                store.connection.execute(
                    "UPDATE unifi_broker_requests SET claimed_at = ?, expires_at = ? WHERE request_id = ?",
                    (claimed_at, claimed_at, req_id),
                )

        work = client.get("/v1/unifi/work", headers=WORKER).json()
        assert len(work["request_ids"]) == 20
        assert len(work["recover_ids"]) == 20
        assert work["request_ids"] == [req_id for _, req_id in sorted(expected_claims)[:20]]
        assert work["recover_ids"] == [req_id for _, req_id in sorted(expected_recovers)[:20]]
    finally:
        store.close()


def test_reorder_approved_lifecycle(tmp_path):
    signer = LeaseSigner.generate()
    store, client = app_at(tmp_path / "reorder.sqlite", signer, allow_reorder=True)
    payload = reorder_proposal()
    try:
        created = client.post(API_PREFIX, json=payload, headers=REQUESTER)
        assert created.status_code == 201, created.text
        request_id = created.json()["request_id"]
        url = f"{API_PREFIX}/{request_id}"
        page = client.get(f"{url}/approval", headers=OPERATOR)
        assert page.status_code == 200
        assert "<rules>" not in page.text
        details, label_keys = _extract_details_and_labels(page.text)
        assert set(details) <= label_keys
        assert "after_ordering" in details
        credential = approve(client, url)
        assert client.post(f"{url}/approval", json=credential, headers=OPERATOR).status_code == 200
        assert client.get("/v1/unifi/work", headers=WORKER_V2).json() == {
            "request_ids": [request_id],
            "recover_ids": [],
        }
        claimed = client.post(f"{url}/claim", headers=WORKER_V2)
        assert claimed.status_code == 200, claimed.text
        body = claimed.json()
        signed_bytes = json.dumps(body["grant"], sort_keys=True, separators=(",", ":")).encode()
        signer.private_key.public_key().verify(b64decode(body["signature"]), signed_bytes)
        proposed = json.dumps(body["proposal"], sort_keys=True, separators=(",", ":")).encode()
        assert body["grant"]["proposal_digest"] == hashlib.sha256(proposed).hexdigest()
        assert body["proposal"] == payload
        result = {"state": "succeeded", "code": "UNIFI_VERIFIED"}
        assert client.post(f"{url}/result", json=result, headers=WORKER_V2).status_code == 200
        assert client.get(url, headers=REQUESTER).json()["result"] == {
            "state": "succeeded",
            "code": "UNIFI_VERIFIED",
            "observed_policy_id": None,
        }
    finally:
        store.close()


@pytest.mark.parametrize(
    ("operation", "list_type", "items", "after_items"),
    [
        ("traffic_list_create", "PORTS", [{"type": "PORT_NUMBER", "value": 443}], None),
        (
            "traffic_list_update",
            "IPV4_ADDRESSES",
            [{"type": "IP_ADDRESS", "value": "192.0.2.10"}],
            [
                {"type": "SUBNET", "value": "192.0.2.0/24"},
                {"type": "IP_ADDRESS_RANGE", "start": "192.0.2.1", "stop": "192.0.2.5"},
            ],
        ),
        (
            "traffic_list_update",
            "IPV6_ADDRESSES",
            [{"type": "IP_ADDRESS", "value": "2001:db8::1"}],
            [
                {"type": "SUBNET", "value": "2001:db8::/64"},
                {"type": "IP_ADDRESS_RANGE", "start": "2001:db8::1", "stop": "2001:db8::10"},
            ],
        ),
        ("traffic_list_delete", "PORTS", [{"type": "PORT_NUMBER", "value": 53}], None),
    ],
)
def test_traffic_list_approved_lifecycle(tmp_path, operation, list_type, items, after_items):
    signer = LeaseSigner.generate()
    store, client = app_at(tmp_path / "tlist.sqlite", signer, traffic_list_sites=[SITE])
    payload = traffic_list_proposal(
        operation, list_type=list_type, items=items, after_items=after_items, reason="Update <list> & verify"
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
        assert "Site-wide traffic list:" in details["effect"]
        credential = approve(client, url)
        assert client.post(f"{url}/approval", json=credential, headers=OPERATOR).status_code == 200
        claimed = client.post(f"{url}/claim", headers=WORKER_V2)
        assert claimed.status_code == 200, claimed.text
        body = claimed.json()
        signed_bytes = json.dumps(body["grant"], sort_keys=True, separators=(",", ":")).encode()
        signer.private_key.public_key().verify(b64decode(body["signature"]), signed_bytes)
        proposed = json.dumps(body["proposal"], sort_keys=True, separators=(",", ":")).encode()
        assert body["grant"]["proposal_digest"] == hashlib.sha256(proposed).hexdigest()
        assert body["proposal"] == payload
        result = {"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_list_id": TRAFFIC_LIST}
        assert client.post(f"{url}/result", json=result, headers=WORKER_V2).status_code == 200
        assert client.get(url, headers=REQUESTER).json()["result"] == {
            "state": "succeeded",
            "code": "UNIFI_VERIFIED",
            "observed_policy_id": None,
            "observed_list_id": TRAFFIC_LIST,
        }
    finally:
        store.close()


def test_reorder_and_traffic_list_recovery_and_policy_revocation(tmp_path):
    signer = LeaseSigner.generate()
    db = tmp_path / "revoke.sqlite"
    store, client = app_at(db, signer, allow_reorder=True, traffic_list_sites=[SITE])
    reorder_body = reorder_proposal()
    tlist_body = traffic_list_proposal("traffic_list_update")
    try:
        r_id = client.post(API_PREFIX, json=reorder_body, headers=REQUESTER).json()["request_id"]
        t_id = client.post(API_PREFIX, json=tlist_body, headers=REQUESTER).json()["request_id"]
        for req_id in (r_id, t_id):
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
            assert client.post(f"{url}/claim", headers=WORKER_V2).status_code == 200
        store.connection.execute("UPDATE unifi_broker_requests SET expires_at = 0")
        assert client.get(f"{API_PREFIX}/{r_id}/recovery", headers=WORKER_V2).json() == {"proposal": reorder_body}
        assert client.get(f"{API_PREFIX}/{t_id}/recovery", headers=WORKER_V2).json() == {"proposal": tlist_body}

        r_claim_id = client.post(API_PREFIX, json=reorder_body, headers=REQUESTER).json()["request_id"]
        t_claim_id = client.post(API_PREFIX, json=tlist_body, headers=REQUESTER).json()["request_id"]
        for req_id in (r_claim_id, t_claim_id):
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
    finally:
        store.close()

    other_target = {"site_id": OTHER_SITE, "source_zone": SOURCE, "destination_zone": DESTINATION}
    reopened, narrowed = app_at(db, signer, targets=[other_target], allow_reorder=True, traffic_list_sites=[])
    try:
        assert narrowed.get("/v1/unifi/work", headers=WORKER_V2).json() == {"request_ids": [], "recover_ids": []}
        assert narrowed.get(f"{API_PREFIX}/{r_id}/recovery", headers=WORKER_V2).status_code == 403
        assert narrowed.get(f"{API_PREFIX}/{t_id}/recovery", headers=WORKER_V2).status_code == 403
        assert narrowed.post(f"{API_PREFIX}/{r_claim_id}/claim", headers=WORKER_V2).status_code == 403
        assert narrowed.post(f"{API_PREFIX}/{t_claim_id}/claim", headers=WORKER_V2).status_code == 403
    finally:
        reopened.close()


def test_reorder_and_policy_refusals(tmp_path):
    store, client = app_at(tmp_path / "refusals.sqlite", LeaseSigner.generate(), allow_reorder=True)
    try:
        out_of_scope = reorder_proposal(site_id=OTHER_SITE)
        assert client.post(API_PREFIX, json=out_of_scope, headers=REQUESTER).status_code == 403

        invalid_payloads = []
        added = reorder_proposal()
        added["after_order"]["afterSystemDefined"] = [RULE, RULE_THREE]
        invalid_payloads.append(added)

        dropped = reorder_proposal()
        dropped["after_order"]["beforeSystemDefined"] = [RULE_TWO]
        invalid_payloads.append(dropped)

        dup_before = reorder_proposal()
        dup_before["order"] = {"beforeSystemDefined": [RULE], "afterSystemDefined": [RULE]}
        invalid_payloads.append(dup_before)

        dup_after = reorder_proposal()
        dup_after["after_order"] = {"beforeSystemDefined": [RULE, RULE], "afterSystemDefined": []}
        invalid_payloads.append(dup_after)

        noop = reorder_proposal()
        noop["after_order"] = noop["order"]
        invalid_payloads.append(noop)

        empty = reorder_proposal()
        empty["order"] = {"beforeSystemDefined": [], "afterSystemDefined": []}
        empty["after_order"] = {"beforeSystemDefined": [], "afterSystemDefined": []}
        invalid_payloads.append(empty)

        sentinel = proposal("update")
        sentinel["before"]["index"] = 2_147_483_647
        invalid_payloads.append(sentinel)

        dup_policy_order = proposal("create")
        dup_policy_order["order"] = {"beforeSystemDefined": [RULE], "afterSystemDefined": [RULE]}
        invalid_payloads.append(dup_policy_order)

        for bad in invalid_payloads:
            assert client.post(API_PREFIX, json=bad, headers=REQUESTER).status_code == 422, bad
    finally:
        store.close()


def test_traffic_list_refusals_and_result_exclusivity(tmp_path):
    store_closed, closed_client = app_at(tmp_path / "closed.sqlite", LeaseSigner.generate())
    try:
        assert closed_client.post(API_PREFIX, json=traffic_list_proposal(), headers=REQUESTER).status_code == 403
    finally:
        store_closed.close()

    store, client = app_at(tmp_path / "open.sqlite", LeaseSigner.generate(), traffic_list_sites=[SITE])
    try:
        assert (
            client.post(API_PREFIX, json=traffic_list_proposal(site_id=OTHER_SITE), headers=REQUESTER).status_code
            == 403
        )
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
            traffic_list_proposal(list_type="IPV6_ADDRESSES", items=[{"type": "IP_ADDRESS", "value": "fe80::1%eth0"}]),
            traffic_list_proposal(list_type="IPV6_ADDRESSES", items=[{"type": "SUBNET", "value": "fe80::1%eth0/64"}]),
            traffic_list_proposal(
                list_type="IPV6_ADDRESSES",
                items=[{"type": "IP_ADDRESS_RANGE", "start": "fe80::1%eth0", "stop": "fe80::2%eth0"}],
            ),
        ]
        with_id = traffic_list_proposal("traffic_list_create")
        with_id["after"]["id"] = TRAFFIC_LIST
        invalid_payloads.append(with_id)

        type_change = traffic_list_proposal("traffic_list_update")
        type_change["after"]["type"] = "IPV4_ADDRESSES"
        type_change["after"]["items"] = [{"type": "IP_ADDRESS", "value": "192.0.2.1"}]
        invalid_payloads.append(type_change)

        noop_update = traffic_list_proposal("traffic_list_update")
        noop_update["after"] = {k: v for k, v in noop_update["before"].items() if k != "id"}
        invalid_payloads.append(noop_update)

        semantic_noop_ipv6 = traffic_list_proposal(
            "traffic_list_update",
            list_type="IPV6_ADDRESSES",
            items=[{"type": "IP_ADDRESS", "value": "2001:0db8:0000::1"}],
            after_items=[{"type": "IP_ADDRESS", "value": "2001:db8::1"}],
        )
        semantic_noop_ipv6["after"]["name"] = semantic_noop_ipv6["before"]["name"]
        invalid_payloads.append(semantic_noop_ipv6)

        bad_delete = traffic_list_proposal("traffic_list_delete")
        bad_delete["after"] = {"name": "Nope", "type": "PORTS", "items": [{"type": "PORT_NUMBER", "value": 80}]}
        invalid_payloads.append(bad_delete)

        mismatch = traffic_list_proposal("traffic_list_delete")
        mismatch["before"]["id"] = RULE
        invalid_payloads.append(mismatch)

        for bad in invalid_payloads:
            assert client.post(API_PREFIX, json=bad, headers=REQUESTER).status_code == 422, bad

        req_id = client.post(API_PREFIX, json=traffic_list_proposal(), headers=REQUESTER).json()["request_id"]
        url = f"{API_PREFIX}/{req_id}"
        cred = approve(client, url)
        assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
        assert client.post(f"{url}/claim", headers=WORKER_V2).status_code == 200
        both = {
            "state": "succeeded",
            "code": "UNIFI_VERIFIED",
            "observed_policy_id": RULE,
            "observed_list_id": TRAFFIC_LIST,
        }
        assert client.post(f"{url}/result", json=both, headers=WORKER_V2).status_code == 422
    finally:
        store.close()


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
        tmp_path / "site_only.sqlite",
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
    db = tmp_path / "legacy_v030.sqlite"
    store = BrokerStore(db)
    legacy = proposal("update")
    legacy["order"] = {"beforeSystemDefined": [RULE], "afterSystemDefined": [RULE]}
    legacy["before"]["index"] = 2_147_483_647
    encoded = json.dumps(legacy, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    recover_id = "d0000000-0000-4000-8000-000000000001"
    unclaimed_id = "d0000000-0000-4000-8000-000000000002"
    future = int(time.time()) + 300
    try:
        with store.transaction():
            store.connection.execute(
                """
                CREATE TABLE unifi_broker_requests (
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
                    result TEXT
                )
                """
            )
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
    finally:
        store.close()

    reopened, client = app_at(db, LeaseSigner.generate())
    try:
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {
            "request_ids": [],
            "recover_ids": [recover_id],
        }
        recovered = client.get(f"{API_PREFIX}/{recover_id}/recovery", headers=WORKER)
        assert recovered.status_code == 200, recovered.text
        assert recovered.json() == {"proposal": legacy}
        assert client.post(f"{API_PREFIX}/{unclaimed_id}/claim", headers=WORKER).status_code == 409
    finally:
        reopened.close()


def test_already_indexed_upgrade_revalidates_populated_scope_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(unifi_mod, "_BACKFILL_BATCH_SIZE", 1)
    db = tmp_path / "indexed_upgrade.sqlite"
    store = BrokerStore(db)
    scope = f"zone:{SITE}:{SOURCE}:{DESTINATION}"
    legacy = proposal("update")
    legacy["order"] = {"beforeSystemDefined": [RULE], "afterSystemDefined": [RULE]}
    legacy["before"]["index"] = 2_147_483_647
    legacy_json = json.dumps(legacy, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    legacy_digest = hashlib.sha256(legacy_json.encode()).hexdigest()

    invalid_origin = proposal("update")
    invalid_origin["before"]["metadata"]["origin"] = "SYSTEM_DEFINED"
    invalid_json = json.dumps(invalid_origin, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    invalid_digest = hashlib.sha256(invalid_json.encode()).hexdigest()

    recover_id = "e0000000-0000-4000-8000-000000000001"
    unclaimed_id = "e0000000-0000-4000-8000-000000000002"
    bad_recover_id = "e0000000-0000-4000-8000-000000000003"
    future = int(time.time()) + 300
    try:
        with store.transaction():
            store.connection.execute(
                """
                CREATE TABLE unifi_broker_requests (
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
            store.connection.execute(
                """
                CREATE INDEX idx_unifi_scope_key_missing
                    ON unifi_broker_requests (request_id)
                    WHERE scope_key IS NULL
                """
            )
            store.connection.execute(
                """
                INSERT INTO unifi_broker_requests
                    (request_id, proposal, digest, requester, source, status, expires_at,
                     approved_by, claimed_at, claimed_by, scope_key)
                VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'approved', 0,
                        'operator-example', 0, 'executor-example', ?)
                """,
                (recover_id, legacy_json, legacy_digest, scope),
            )
            store.connection.execute(
                """
                INSERT INTO unifi_broker_requests
                    (request_id, proposal, digest, requester, source, status, expires_at,
                     approved_by, scope_key)
                VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'approved', ?,
                        'operator-example', ?)
                """,
                (unclaimed_id, legacy_json, legacy_digest, future, scope),
            )
            store.connection.execute(
                """
                INSERT INTO unifi_broker_requests
                    (request_id, proposal, digest, requester, source, status, expires_at,
                     approved_by, claimed_at, claimed_by, scope_key)
                VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'approved', 0,
                        'operator-example', 0, 'executor-example', ?)
                """,
                (bad_recover_id, invalid_json, invalid_digest, scope),
            )
    finally:
        store.close()

    reopened, client = app_at(db, LeaseSigner.generate())
    try:
        rows = {
            row["request_id"]: row["scope_key"]
            for row in reopened.connection.execute(
                "SELECT request_id, scope_key FROM unifi_broker_requests"
            ).fetchall()
        }
        assert rows[recover_id] == f"zone:{SITE}:{SOURCE}:{DESTINATION}"
        assert rows[unclaimed_id] is None
        assert rows[bad_recover_id] is None
        meta = reopened.connection.execute(
            "SELECT value FROM unifi_broker_meta WHERE key = 'scope_key_version'"
        ).fetchone()
        assert meta is not None and meta["value"] == "2"
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {
            "request_ids": [],
            "recover_ids": [recover_id],
        }
        assert client.get(f"{API_PREFIX}/{recover_id}/recovery", headers=WORKER).json() == {"proposal": legacy}
        assert client.get(f"{API_PREFIX}/{bad_recover_id}/recovery", headers=WORKER).status_code == 409
        assert client.post(f"{API_PREFIX}/{unclaimed_id}/claim", headers=WORKER).status_code == 409
    finally:
        reopened.close()


def test_reorder_requires_explicit_opt_in_and_targets(tmp_path):
    with pytest.raises(ValidationError):
        UniFiPolicy(
            requesters={"agent-example": "192.0.2.10"},
            executor="executor-example",
            executor_sources=["192.0.2.12"],
            targets=[],
            allow_reorder=True,
            traffic_list_sites=[SITE],
        )

    store, client = app_at(tmp_path / "opt_in.sqlite", LeaseSigner.generate())
    try:
        assert client.post(API_PREFIX, json=proposal("create"), headers=REQUESTER).status_code == 201
        assert client.post(API_PREFIX, json=reorder_proposal(), headers=REQUESTER).status_code == 403
    finally:
        store.close()


def test_mixed_version_executor_cannot_discover_or_consume_unsupported_operations(tmp_path):
    signer = LeaseSigner.generate()
    store, client = app_at(
        tmp_path / "mixed.sqlite",
        signer,
        allow_reorder=True,
        traffic_list_sites=[SITE],
    )
    try:
        p_id = client.post(API_PREFIX, json=proposal("create"), headers=REQUESTER).json()["request_id"]
        r_id = client.post(API_PREFIX, json=reorder_proposal(), headers=REQUESTER).json()["request_id"]
        t_id = client.post(API_PREFIX, json=traffic_list_proposal(), headers=REQUESTER).json()["request_id"]
        for req_id in (p_id, r_id, t_id):
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200

        # Legacy v0.1.0 executor (no capability header) discovers only policy work and cannot consume reorder/list.
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {"request_ids": [p_id], "recover_ids": []}
        assert client.post(f"{API_PREFIX}/{r_id}/claim", headers=WORKER).status_code == 409
        assert client.post(f"{API_PREFIX}/{t_id}/claim", headers=WORKER).status_code == 409

        # Malformed, empty, or repeated capability headers fail closed with 400 without consuming approvals.
        for bad_value in ("", "policy,unknown", "reorder,"):
            bad_headers = {**WORKER, "x-unifi-executor-capabilities": bad_value}
            assert client.get("/v1/unifi/work", headers=bad_headers).status_code == 400
            assert client.post(f"{API_PREFIX}/{r_id}/claim", headers=bad_headers).status_code == 400
            assert client.get(f"{API_PREFIX}/{r_id}/recovery", headers=bad_headers).status_code == 400
        for second_value in ("invalid", "traffic_list"):
            repeated_headers = [
                *WORKER.items(),
                ("x-unifi-executor-capabilities", "policy,reorder"),
                ("x-unifi-executor-capabilities", second_value),
            ]
            assert client.get("/v1/unifi/work", headers=repeated_headers).status_code == 400
            assert client.post(f"{API_PREFIX}/{r_id}/claim", headers=repeated_headers).status_code == 400
            assert client.get(f"{API_PREFIX}/{r_id}/recovery", headers=repeated_headers).status_code == 400

        # Capable executor discovers all three and claims reorder + traffic_list cleanly (still unclaimed).
        v2_work = client.get("/v1/unifi/work", headers=WORKER_V2).json()
        assert set(v2_work["request_ids"]) == {p_id, r_id, t_id}
        assert client.post(f"{API_PREFIX}/{r_id}/claim", headers=WORKER_V2).status_code == 200
        assert client.post(f"{API_PREFIX}/{t_id}/claim", headers=WORKER_V2).status_code == 200

        # After claim expiry, legacy executor cannot discover or fetch reorder/traffic-list recovery.
        with store.transaction():
            store.connection.execute(
                "UPDATE unifi_broker_requests SET expires_at = 0 WHERE request_id IN (?, ?)",
                (r_id, t_id),
            )
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {"request_ids": [p_id], "recover_ids": []}
        assert client.get(f"{API_PREFIX}/{r_id}/recovery", headers=WORKER).status_code == 409
        assert client.get(f"{API_PREFIX}/{t_id}/recovery", headers=WORKER).status_code == 409
        v2_after = client.get("/v1/unifi/work", headers=WORKER_V2).json()
        assert set(v2_after["recover_ids"]) == {r_id, t_id}
        assert client.get(f"{API_PREFIX}/{r_id}/recovery", headers=WORKER_V2).status_code == 200
        assert client.get(f"{API_PREFIX}/{t_id}/recovery", headers=WORKER_V2).status_code == 200
    finally:
        store.close()


def test_ineligible_pending_legacy_request_refused_before_passkey(tmp_path):
    db = tmp_path / "pending_legacy.sqlite"
    store = BrokerStore(db)
    legacy = proposal("update")
    legacy["order"] = {"beforeSystemDefined": [RULE], "afterSystemDefined": [RULE]}
    legacy["before"]["index"] = 2_147_483_647
    encoded = json.dumps(legacy, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    pending_id = "f0000000-0000-4000-8000-000000000001"
    future = int(time.time()) + 300
    try:
        with store.transaction():
            store.connection.execute(
                """
                CREATE TABLE unifi_broker_requests (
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
                    result TEXT
                )
                """
            )
            store.connection.execute(
                """
                INSERT INTO unifi_broker_requests
                    (request_id, proposal, digest, requester, source, status, expires_at)
                VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'pending', ?)
                """,
                (pending_id, encoded, digest, future),
            )
    finally:
        store.close()

    reopened, client = app_at(db, LeaseSigner.generate())
    try:
        url = f"{API_PREFIX}/{pending_id}"
        page = client.get(f"{url}/approval", headers=OPERATOR)
        assert page.status_code == 200
        details, _ = _extract_details_and_labels(page.text)
        assert "no longer eligible for approval" in details["effect"]
        options = client.get(f"{url}/approval/options", headers=OPERATOR)
        assert options.status_code == 409
        assert "request a fresh proposal" in options.json()["detail"]
        # A challenge from before the change does not help.
        with reopened.transaction():
            _, challenge = begin(
                reopened, Purpose.UNIFI_APPROVAL, pending_id, digest, now=int(time.time()), expires_at=future
            )
        refused = client.post(f"{url}/approval", json=assertion(b64encode(challenge)), headers=OPERATOR)
        assert refused.status_code == 409
        assert "request a fresh proposal" in refused.json()["detail"]
    finally:
        reopened.close()


def test_result_rejects_mismatched_observed_id_for_operation(tmp_path):
    store, client = app_at(
        tmp_path / "result_ids.sqlite",
        LeaseSigner.generate(),
        allow_reorder=True,
        traffic_list_sites=[SITE],
    )
    try:
        p_id = client.post(API_PREFIX, json=proposal("create"), headers=REQUESTER).json()["request_id"]
        r_id = client.post(API_PREFIX, json=reorder_proposal(), headers=REQUESTER).json()["request_id"]
        t_id = client.post(API_PREFIX, json=traffic_list_proposal(), headers=REQUESTER).json()["request_id"]
        for req_id in (p_id, r_id, t_id):
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
            assert client.post(f"{url}/claim", headers=WORKER_V2).status_code == 200

        assert (
            client.post(
                f"{API_PREFIX}/{p_id}/result",
                json={"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_list_id": TRAFFIC_LIST},
                headers=WORKER_V2,
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{API_PREFIX}/{r_id}/result",
                json={"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_policy_id": RULE},
                headers=WORKER_V2,
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{API_PREFIX}/{r_id}/result",
                json={"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_list_id": TRAFFIC_LIST},
                headers=WORKER_V2,
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{API_PREFIX}/{t_id}/result",
                json={"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_policy_id": RULE},
                headers=WORKER_V2,
            ).status_code
            == 422
        )
    finally:
        store.close()


def test_upgrade_rollback_reupgrade_preserves_policy_discovery_and_filters_legacy(tmp_path):
    signer = LeaseSigner.generate()
    db = tmp_path / "rollback.sqlite"
    zone_scope = f"zone:{SITE}:{SOURCE}:{DESTINATION}"
    future = int(time.time()) + 300

    # 1. Start upgraded broker, create an in-flight policy claim + approved reorder + traffic list.
    store, client = app_at(db, signer, allow_reorder=True, traffic_list_sites=[SITE])
    try:
        in_flight_id = client.post(API_PREFIX, json=proposal("update"), headers=REQUESTER).json()["request_id"]
        reorder_id = client.post(API_PREFIX, json=reorder_proposal(), headers=REQUESTER).json()["request_id"]
        tlist_id = client.post(API_PREFIX, json=traffic_list_proposal(), headers=REQUESTER).json()["request_id"]
        for req_id in (in_flight_id, reorder_id, tlist_id):
            url = f"{API_PREFIX}/{req_id}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
        assert client.post(f"{API_PREFIX}/{in_flight_id}/claim", headers=WORKER).status_code == 200
        with store.transaction():
            store.connection.execute(
                "UPDATE unifi_broker_requests SET claimed_at = 100, expires_at = 100 WHERE request_id = ?",
                (in_flight_id,),
            )
    finally:
        store.close()

    # 2. Simulate rollback to the indexed base (queries only `zone:...` and inserts `zone:...` rows).
    rolled_back = BrokerStore(db)
    rollback_valid_id = "f1000000-0000-4000-8000-000000000001"
    rollback_invalid_id = "f1000000-0000-4000-8000-000000000002"
    try:
        now = int(time.time())
        base_approved = [
            row["request_id"]
            for row in rolled_back.connection.execute(_work_approved_sql(1), (zone_scope, now)).fetchall()
        ]
        base_recover = [
            row["request_id"]
            for row in rolled_back.connection.execute(
                _work_recover_sql(1), ("executor-example", zone_scope, 90, now)
            ).fetchall()
        ]
        assert base_approved == []
        assert base_recover == [in_flight_id]

        valid_prop = proposal("create")
        valid_json = json.dumps(valid_prop, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        valid_digest = hashlib.sha256(valid_json.encode()).hexdigest()

        legacy_prop = proposal("update")
        legacy_prop["order"] = {"beforeSystemDefined": [RULE], "afterSystemDefined": [RULE]}
        legacy_json = json.dumps(legacy_prop, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        legacy_digest = hashlib.sha256(legacy_json.encode()).hexdigest()

        with rolled_back.transaction():
            for req_id, raw, digest in (
                (rollback_valid_id, valid_json, valid_digest),
                (rollback_invalid_id, legacy_json, legacy_digest),
            ):
                rolled_back.connection.execute(
                    """
                    INSERT INTO unifi_broker_requests
                        (request_id, proposal, digest, requester, source, status, expires_at,
                         approved_by, scope_key)
                    VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'approved', ?,
                            'operator-example', ?)
                    """,
                    (req_id, raw, digest, future, zone_scope),
                )
    finally:
        rolled_back.close()

    # 3. Re-upgrade: in-flight recovery and valid rollback request are discovered; invalid rollback row is cleared.
    reupgraded, client = app_at(db, signer, allow_reorder=True, traffic_list_sites=[SITE])
    try:
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {
            "request_ids": [rollback_valid_id],
            "recover_ids": [in_flight_id],
        }
        v2_work = client.get("/v1/unifi/work", headers=WORKER_V2).json()
        assert set(v2_work["request_ids"]) == {rollback_valid_id, reorder_id, tlist_id}
        assert v2_work["recover_ids"] == [in_flight_id]
        cleared = reupgraded.connection.execute(
            "SELECT scope_key FROM unifi_broker_requests WHERE request_id = ?",
            (rollback_invalid_id,),
        ).fetchone()
        assert cleared is not None and cleared["scope_key"] is None
        assert client.post(f"{API_PREFIX}/{rollback_invalid_id}/claim", headers=WORKER_V2).status_code == 409
    finally:
        reupgraded.close()


def test_retention_policy_rejects_invalid_values():
    base = {
        "requesters": {"agent-example": "192.0.2.10"},
        "executor": "executor-example",
        "executor_sources": ["192.0.2.12"],
        "targets": [proposal()["target"]],
    }
    assert UniFiPolicy(**base).request_retention_seconds == 30 * 86400
    for bad in (True, False, 3599, 3650 * 86400 + 1, 3600.0, "3600"):
        with pytest.raises(ValidationError):
            UniFiPolicy(**base, request_retention_seconds=bad)


def test_retention_prunes_only_expired_and_completed_rows_and_preserves_audit(tmp_path):
    store, client = app_at(tmp_path / "retention.sqlite", LeaseSigner.generate())
    retention = 3600
    now = int(time.time())
    cutoff = now - retention
    try:
        ids = {
            name: client.post(API_PREFIX, json=proposal("update"), headers=REQUESTER).json()["request_id"]
            for name in (
                "old_pending",
                "old_approved",
                "old_denied",
                "old_done",
                "old_unreconciled",
                "old_unknown_status",
                "recent_denied",
                "active_pending",
                "grant_not_past_cutoff",
            )
        }
        # Approve and claim rows that exercise claimed retention rules.
        for name in ("old_approved", "old_done", "old_unreconciled", "grant_not_past_cutoff"):
            url = f"{API_PREFIX}/{ids[name]}"
            cred = approve(client, url)
            assert client.post(f"{url}/approval", json=cred, headers=OPERATOR).status_code == 200
        for name in ("old_done", "old_unreconciled", "grant_not_past_cutoff"):
            url = f"{API_PREFIX}/{ids[name]}"
            assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
        for name in ("old_done", "grant_not_past_cutoff"):
            url = f"{API_PREFIX}/{ids[name]}"
            assert (
                client.post(
                    f"{url}/result",
                    json={"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_policy_id": RULE},
                    headers=WORKER,
                ).status_code
                == 200
            )
        for name in ("old_denied", "recent_denied"):
            assert client.post(f"{API_PREFIX}/{ids[name]}/denial", headers=OPERATOR).status_code == 200

        with store.transaction():
            store.connection.execute(
                "UPDATE unifi_broker_requests SET expires_at = ? WHERE request_id IN (?, ?, ?)",
                (cutoff, ids["old_pending"], ids["old_approved"], ids["old_denied"]),
            )
            store.connection.execute(
                "UPDATE unifi_broker_requests SET claimed_at = ?, expires_at = ? WHERE request_id = ?",
                (cutoff - GRANT_TTL, cutoff, ids["old_done"]),
            )
            store.connection.execute(
                "UPDATE unifi_broker_requests SET claimed_at = ?, expires_at = ? WHERE request_id = ?",
                (cutoff - GRANT_TTL - 10, cutoff - 10, ids["old_unreconciled"]),
            )
            store.connection.execute(
                "UPDATE unifi_broker_requests SET status = 'unexpected', expires_at = ? WHERE request_id = ?",
                (cutoff - 10, ids["old_unknown_status"]),
            )
            store.connection.execute(
                "UPDATE unifi_broker_requests SET expires_at = ? WHERE request_id = ?",
                (cutoff + 1, ids["recent_denied"]),
            )
            store.connection.execute(
                "UPDATE unifi_broker_requests SET claimed_at = ?, expires_at = ? WHERE request_id = ?",
                (cutoff - GRANT_TTL + 1, cutoff - 10, ids["grant_not_past_cutoff"]),
            )

        with store.transaction():
            deleted = _prune_terminal_requests(store, now, retention)
        assert deleted == 4

        remaining = {
            row["request_id"]
            for row in store.connection.execute("SELECT request_id FROM unifi_broker_requests").fetchall()
        }
        assert remaining == {
            ids["old_unreconciled"],
            ids["old_unknown_status"],
            ids["recent_denied"],
            ids["active_pending"],
            ids["grant_not_past_cutoff"],
        }

        # Prior audit events for pruned rows stay intact and prune records a summary entry.
        for name in ("old_pending", "old_approved", "old_denied", "old_done"):
            events = store.audit_events(ids[name])
            assert any(event["event"] == "unifi_request_created" for event in events)
        prune_events = store.audit_events("unifi-retention")
        assert len(prune_events) == 1
        assert prune_events[0]["event"] == "unifi_requests_pruned"
        assert "pruned 4 " in prune_events[0]["summary"]
    finally:
        store.close()


def test_retention_respects_batch_cap_and_runs_with_indexes(tmp_path):
    store, client = app_at(tmp_path / "batch.sqlite", LeaseSigner.generate())
    now = int(time.time())
    cutoff = now - 3600
    try:
        created = [
            client.post(API_PREFIX, json=proposal("create"), headers=REQUESTER).json()["request_id"]
            for _ in range(3)
        ]
        with store.transaction():
            for idx, req_id in enumerate(created):
                store.connection.execute(
                    "UPDATE unifi_broker_requests SET expires_at = ? WHERE request_id = ?",
                    (cutoff - idx, req_id),
                )

        with store.transaction():
            assert _prune_terminal_requests(store, now, 3600, batch_size=2) == 2
        left = store.connection.execute("SELECT COUNT(*) FROM unifi_broker_requests").fetchone()[0]
        assert left == 1

        with store.transaction():
            assert _prune_terminal_requests(store, now, 3600, batch_size=2) == 1
        assert store.connection.execute("SELECT COUNT(*) FROM unifi_broker_requests").fetchone()[0] == 0

        unclaimed_plan = "\n".join(
            row["detail"]
            for row in store.connection.execute(
                f"EXPLAIN QUERY PLAN {_PRUNE_UNCLAIMED_SQL}", (cutoff, 100)
            ).fetchall()
        )
        terminal_plan = "\n".join(
            row["detail"]
            for row in store.connection.execute(
                f"EXPLAIN QUERY PLAN {_PRUNE_TERMINAL_SQL}", (cutoff - GRANT_TTL, cutoff, 100)
            ).fetchall()
        )
        assert "SEARCH unifi_broker_requests USING" in unclaimed_plan, unclaimed_plan
        assert "INDEX idx_unifi_prune_unclaimed" in unclaimed_plan, unclaimed_plan
        assert "SEARCH unifi_broker_requests USING" in terminal_plan, terminal_plan
        assert "INDEX idx_unifi_prune_terminal" in terminal_plan, terminal_plan
    finally:
        store.close()


def test_retention_runs_on_startup_and_throttles_work_and_create(tmp_path, monkeypatch):
    clock = [1_700_000_000]
    monkeypatch.setattr("privilege_broker.unifi.time.time", lambda: clock[0])
    db = tmp_path / "startup_prune.sqlite"
    store, client = app_at(db, LeaseSigner.generate())
    try:
        old_id = client.post(API_PREFIX, json=proposal("create"), headers=REQUESTER).json()["request_id"]
        with store.transaction():
            store.connection.execute(
                "UPDATE unifi_broker_requests SET expires_at = ? WHERE request_id = ?",
                (clock[0] - 31 * 86400, old_id),
            )
    finally:
        store.close()

    reopened, client = app_at(db, LeaseSigner.generate())
    try:
        assert (
            reopened.connection.execute(
                "SELECT COUNT(*) FROM unifi_broker_requests WHERE request_id = ?", (old_id,)
            ).fetchone()[0]
            == 0
        )

        def _insert_expired() -> str:
            req_id = client.post(API_PREFIX, json=proposal("create"), headers=REQUESTER).json()["request_id"]
            with reopened.transaction():
                reopened.connection.execute(
                    "UPDATE unifi_broker_requests SET expires_at = ? WHERE request_id = ?",
                    (clock[0] - 31 * 86400, req_id),
                )
            return req_id

        throttled_id = _insert_expired()
        clock[0] += 59
        assert client.get("/v1/unifi/work", headers=WORKER).status_code == 200
        assert client.post(API_PREFIX, json=proposal("create"), headers=REQUESTER).status_code == 201
        assert (
            reopened.connection.execute(
                "SELECT COUNT(*) FROM unifi_broker_requests WHERE request_id = ?", (throttled_id,)
            ).fetchone()[0]
            == 1
        )

        clock[0] += 1
        assert client.get("/v1/unifi/work", headers=WORKER).status_code == 200
        assert (
            reopened.connection.execute(
                "SELECT COUNT(*) FROM unifi_broker_requests WHERE request_id = ?", (throttled_id,)
            ).fetchone()[0]
            == 0
        )

        create_pruned_id = _insert_expired()
        clock[0] += 60
        fresh = client.post(API_PREFIX, json=proposal("create"), headers=REQUESTER)
        assert fresh.status_code == 201, fresh.text
        assert (
            reopened.connection.execute(
                "SELECT COUNT(*) FROM unifi_broker_requests WHERE request_id = ?", (create_pruned_id,)
            ).fetchone()[0]
            == 0
        )
    finally:
        reopened.close()


def test_unifi_policy_labels_validation_and_approval_page_view(tmp_path):
    with pytest.raises(ValidationError):
        UniFiPolicy(
            requesters={"agent-example": "192.0.2.10"},
            executor="executor-example",
            executor_sources=["192.0.2.12"],
            targets=[proposal()["target"]],
            labels={"sites": {"not-a-uuid": "Bad"}},
        )
    policy = UniFiPolicy(
        requesters={"agent-example": "192.0.2.10"},
        executor="executor-example",
        executor_sources=["192.0.2.12"],
        targets=[proposal()["target"]],
        labels={"sites": {SITE: "Lab Site"}, "zones": {SOURCE: "Zone A", DESTINATION: "Zone B"}},
    )
    assert policy.labels.site_label(SITE) == "Lab Site"
    assert policy.labels.zone_label(SOURCE) == "Zone A"

    sent: list[tuple[str, str]] = []
    store = BrokerStore(tmp_path / "labels.sqlite")
    migrate(store)
    store.add_passkey(BrokerPasskey(PASSKEY_ID, "operator-example", b"example", 0))
    from privilege_broker.notifications import DiscordNotifier

    class _CaptureNotifier(DiscordNotifier):
        def __init__(self) -> None:
            super().__init__(
                "https://notify.example.test/synthetic",
                lambda _url, payload: sent.append((_url, payload["content"])),
            )

    app = create_broker_app(
        store,
        LeaseSigner.generate(),
        policy=Policy({}, 7),
        verifier=TestVerifier(),
        notifier=_CaptureNotifier(),
        unifi_policy=policy,
        unifi_operator_token=PROXY_TOKEN,
    )
    client = TestClient(app, client=("127.0.0.1", 40000))
    try:
        payload = proposal("update")
        payload["after"]["enabled"] = True
        created = client.post(API_PREFIX, json=payload, headers=REQUESTER)
        assert created.status_code == 201
        req_id = created.json()["request_id"]
        url = f"{API_PREFIX}/{req_id}"
        assert len(sent) == 1
        assert r"Zone A \-\> Zone B" in sent[0][1]
        assert r"enabled is now true \(was false\)" in sent[0][1]
        assert "UTC" in sent[0][1]

        page = client.get(f"{url}/approval", headers=OPERATOR)
        assert page.status_code == 200
        for token in ("__TITLE__", "__HEADING__", "__REQUEST_ID__", "__DETAILS__", "__VIEW__", "__EXPIRES_AT__"):
            assert token not in page.text
        details, label_keys = _extract_details_and_labels(page.text)
        assert set(details) <= label_keys
        keys = list(details.keys())
        assert keys.index("action") < keys.index("reason") < keys.index("before") < keys.index("after")
        view_match = re.search(r'data-view="([^"]+)"', page.text)
        assert view_match is not None
        view = json.loads(html.unescape(view_match.group(1)))
        assert view["status"] == "pending"
        assert view["severity"] == "warning"
        assert view["verification"]["source_zone"]["label"] == "Zone A"
        assert view["verification"]["destination_zone"]["label"] == "Zone B"

        assert client.post(f"{url}/denial", headers=OPERATOR).status_code == 200
        terminal_page = client.get(f"{url}/approval", headers=OPERATOR)
        t_view = json.loads(html.unescape(re.search(r'data-view="([^"]+)"', terminal_page.text).group(1)))
        assert t_view["status"] == "denied"
    finally:
        store.close()


def test_proposal_that_changed_after_the_challenge_is_refused(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    try:
        url, other = (
            f"{API_PREFIX}/{client.post(API_PREFIX, json=proposal(operation), headers=REQUESTER).json()['request_id']}"
            for operation in ("create", "delete")
        )
        credential = approve(client, url)
        with store.transaction():
            store.connection.execute(
                """
                UPDATE unifi_broker_requests SET (proposal, digest) =
                    (SELECT proposal, digest FROM unifi_broker_requests WHERE request_id = ?)
                WHERE request_id = ?
                """,
                (other.rsplit("/", 1)[1], url.rsplit("/", 1)[1]),
            )
        refused = client.post(f"{url}/approval", json=credential, headers=OPERATOR)
        assert (refused.status_code, refused.json()["detail"]) == (409, "passkey assertion verification failed")
        assert client.get(f"{url}/status", headers=OPERATOR).json()["status"] == "pending"
    finally:
        store.close()


def test_request_that_expires_during_verification_is_refused(tmp_path, monkeypatch):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    try:
        url = f"{API_PREFIX}/{client.post(API_PREFIX, json=proposal(), headers=REQUESTER).json()['request_id']}"
        credential = approve(client, url)
        deadline = store.connection.execute("SELECT expires_at FROM unifi_broker_requests").fetchone()[0]
        verify = TestVerifier.verify

        def slow(*arguments):
            monkeypatch.setattr(time, "time", lambda: deadline)
            return verify(*arguments)

        monkeypatch.setattr(TestVerifier, "verify", slow)
        refused = client.post(f"{url}/approval", json=credential, headers=OPERATOR)
        assert (refused.status_code, refused.json()["detail"]) == (409, "request is not awaiting approval")
        assert store.list_passkeys()[0].sign_count == 0
        assert client.post(f"{API_PREFIX}/{uuid4()}/approval", json=credential, headers=OPERATOR).status_code == 404
    finally:
        store.close()

from __future__ import annotations

import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from privilege_broker import unifi as unifi_mod
from privilege_broker.pve.authorization import LeaseSigner, b64decode, b64encode
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerPasskey, BrokerStore, create_broker_app
from privilege_broker.unifi import (
    API_PREFIX,
    UniFiPolicy,
    _missing_scope_sql,
    _work_approved_sql,
    _work_recover_sql,
)

SITE = "a0000000-0000-4000-8000-000000000001"
OTHER_SITE = "a0000000-0000-4000-8000-000000000099"
SOURCE = "a0000000-0000-4000-8000-000000000002"
DESTINATION = "a0000000-0000-4000-8000-000000000003"
RULE = "a0000000-0000-4000-8000-000000000004"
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


def app_at(db: Path, signer: LeaseSigner, *, enabled: bool = True, targets: list[dict] | None = None):
    store = BrokerStore(db)
    if not store.has_passkey():
        store.add_passkey(BrokerPasskey(PASSKEY_ID, "operator-example", b"example", 0))
    policy = UniFiPolicy(
        requesters={"agent-example": "192.0.2.10", "agent-other": "192.0.2.11"},
        executor="executor-example",
        executor_sources=["192.0.2.12"],
        targets=targets if targets is not None else [proposal()["target"]],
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
        with store._lock, store._transaction():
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
        with store._lock, store._transaction():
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
    try:
        with store._lock, store._transaction():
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
            for req_id, raw in (
                (revoked_id, revoked_json),
                (allowed_id, allowed_json),
                (corrupt_id, "not-valid-json"),
            ):
                store.connection.execute(
                    """
                    INSERT INTO unifi_broker_requests
                        (request_id, proposal, digest, requester, source, status, expires_at,
                         approved_by, claimed_at, claimed_by)
                    VALUES (?, ?, ?, 'agent-example', '192.0.2.10', 'approved', 100,
                            'operator-example', 100, 'executor-example')
                    """,
                    (req_id, raw, hashlib.sha256(raw.encode()).hexdigest()),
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
            (f"zone:{SITE}:{SOURCE}:{DESTINATION}", f"zone:{OTHER_SITE}:{SOURCE}:{DESTINATION}"),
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
        with store._lock, store._transaction():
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
        with store._lock, store._transaction():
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
            with store._lock, store._transaction():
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
            with store._lock, store._transaction():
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

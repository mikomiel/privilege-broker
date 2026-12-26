"""Tests for GET /v1/unifi/requests requester-scoped listing."""

from __future__ import annotations

import hashlib
import json
import time
from contextlib import closing

import pytest
from test_unifi import (
    OPERATOR,
    OTHER,
    REQUESTER,
    RULE,
    WORKER,
    WORKER_V2,
    app_at,
    approve,
    proposal,
    reorder_proposal,
)

from privilege_broker.core.codes import Code
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.unifi import (
    _LIST_REQUESTS_BY_STATUS_SQL,
    _LIST_REQUESTS_SQL,
    API_PREFIX,
    GRANT_TTL,
    REQUEST_TTL,
)

NOW = 1_000_000
SUMMARY_KEYS = {
    "request_id",
    "operation",
    "status",
    "execution_state",
    "created_at",
    "expires_at",
    "pickup_deadline",
    "result",
}
FORBIDDEN_KEYS = {
    "proposal",
    "challenge",
    "approval_url",
    "approved_by",
    "digest",
    "signature",
}


@pytest.fixture
def clock(monkeypatch):
    value = [NOW]
    monkeypatch.setattr(time, "time", lambda: value[0])
    return value


@pytest.fixture
def broker(tmp_path, clock):
    store, client = app_at(
        tmp_path / "broker.sqlite",
        LeaseSigner.generate(),
        allow_reorder=True,
    )
    with closing(store):
        yield store, client


def _insert_row(
    store,
    request_id: str,
    *,
    requester: str = "agent-example",
    source: str = "192.0.2.10",
    status: str = "pending",
    created_at: int | None = NOW,
    expires_at: int = NOW + REQUEST_TTL,
    pickup_deadline: int | None = None,
    claimed_at: int | None = None,
    claimed_by: str | None = None,
    result: dict | None = None,
    body: dict | str | None = None,
) -> None:
    raw = (
        body
        if isinstance(body, str)
        else json.dumps(body if body is not None else proposal(), sort_keys=True, separators=(",", ":"))
    )
    digest = hashlib.sha256(raw.encode()).hexdigest()
    result_text = json.dumps(result, sort_keys=True, separators=(",", ":")) if result is not None else None
    with store.transaction():
        store.connection.execute(
            """
            INSERT INTO unifi_broker_requests (
                request_id, proposal, digest, requester, source, status,
                expires_at, challenge, approved_by, claimed_at, claimed_by,
                result, created_at, pickup_deadline
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                request_id,
                raw,
                digest,
                requester,
                source,
                status,
                expires_at,
                b"secret-challenge-bytes",
                "operator-example",
                claimed_at,
                claimed_by,
                result_text,
                created_at,
                pickup_deadline,
            ),
        )


def _uuid(number: int) -> str:
    return f"a0000000-0000-4000-8000-{number:012x}"


def test_list_route_absent_when_unifi_disabled(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate(), enabled=False)
    with closing(store):
        assert client.get(API_PREFIX, headers=REQUESTER).status_code == 404


def test_empty_list(broker):
    _, client = broker
    response = client.get(API_PREFIX, headers=REQUESTER)
    assert response.status_code == 200
    assert response.json() == {"requests": []}


@pytest.mark.parametrize("caller", [{}, OPERATOR, WORKER, WORKER_V2])
def test_auth_rejects_non_requester_callers(broker, caller):
    _, client = broker
    response = client.get(API_PREFIX, headers=caller)
    assert response.status_code == 403
    assert response.json() == {"detail": "UniFi broker client is not authorized", "code": Code.ACCESS_DENIED}


@pytest.mark.parametrize("query", ["limit=0", "limit=-1", "limit=101", "limit=abc", "limit=1.5", "limit=true"])
def test_invalid_limit_rejected_with_422(broker, query):
    _, client = broker
    response = client.get(f"{API_PREFIX}?{query}", headers=REQUESTER)
    assert response.status_code == 422
    assert response.json()["code"] == Code.INVALID_REQUEST


@pytest.mark.parametrize("query", ["status=unknown", "status=cancelled", "status="])
def test_invalid_status_rejected_with_422(broker, query):
    _, client = broker
    response = client.get(f"{API_PREFIX}?{query}", headers=REQUESTER)
    assert response.status_code == 422
    assert response.json()["code"] == Code.INVALID_REQUEST


def test_default_and_custom_limits_and_ordering(broker):
    store, client = broker
    for i in range(1, 26):
        _insert_row(store, _uuid(i), created_at=NOW + i, expires_at=NOW + i + REQUEST_TTL)
    # Two additional rows sharing the newest timestamp verify request_id DESC tie-break.
    _insert_row(store, _uuid(100), created_at=NOW + 50, expires_at=NOW + 50 + REQUEST_TTL)
    _insert_row(store, _uuid(101), created_at=NOW + 50, expires_at=NOW + 50 + REQUEST_TTL)

    default_resp = client.get(API_PREFIX, headers=REQUESTER)
    assert default_resp.status_code == 200
    default_ids = [item["request_id"] for item in default_resp.json()["requests"]]
    assert len(default_ids) == 20
    assert default_ids[:4] == [_uuid(101), _uuid(100), _uuid(25), _uuid(24)]

    one = client.get(f"{API_PREFIX}?limit=1", headers=REQUESTER)
    assert one.status_code == 200
    assert [item["request_id"] for item in one.json()["requests"]] == [_uuid(101)]

    full = client.get(f"{API_PREFIX}?limit=100", headers=REQUESTER)
    assert full.status_code == 200
    assert len(full.json()["requests"]) == 27


def test_status_filtering_uses_effective_status_and_applies_limit_after_filter(broker):
    store, client = broker
    live_pending = _uuid(1)
    expired_pending = _uuid(2)
    live_approved = _uuid(3)
    expired_approved = _uuid(4)
    denied = _uuid(5)
    stored_expired = _uuid(6)
    claimed_past_deadline = _uuid(7)

    # Older matching pending request sits behind newer denied requests to verify limit runs after filtering.
    _insert_row(store, live_pending, status="pending", created_at=NOW + 1, expires_at=NOW + 10)
    _insert_row(store, expired_pending, status="pending", created_at=NOW + 2, expires_at=NOW)
    _insert_row(
        store,
        live_approved,
        status="approved",
        created_at=NOW + 3,
        expires_at=NOW + 90,
        pickup_deadline=NOW + 90,
    )
    _insert_row(
        store,
        expired_approved,
        status="approved",
        created_at=NOW + 4,
        expires_at=NOW - 1,
        pickup_deadline=NOW - 1,
    )
    _insert_row(store, stored_expired, status="expired", created_at=NOW + 5, expires_at=NOW - 50)
    _insert_row(
        store,
        claimed_past_deadline,
        status="approved",
        created_at=NOW + 6,
        expires_at=NOW - 5,
        pickup_deadline=NOW - 10,
        claimed_at=NOW - 95,
        claimed_by="executor-example",
    )
    _insert_row(store, denied, status="denied", created_at=NOW + 10, expires_at=NOW + 300)
    for idx in (8, 9):
        _insert_row(store, _uuid(idx), status="denied", created_at=NOW + 20 + idx, expires_at=NOW + 300)

    def ids(status: str, limit: int = 20) -> list[str]:
        resp = client.get(f"{API_PREFIX}?status={status}&limit={limit}", headers=REQUESTER)
        assert resp.status_code == 200
        return [item["request_id"] for item in resp.json()["requests"]]

    assert ids("pending") == [live_pending]
    assert ids("pending", limit=1) == [live_pending]
    assert ids("approved") == [claimed_past_deadline, live_approved]
    assert ids("denied") == [_uuid(9), _uuid(8), denied]
    assert ids("expired") == [stored_expired, expired_approved, expired_pending]


def test_strict_requester_and_source_ip_isolation(broker):
    store, client = broker
    own_id = _uuid(1)
    other_requester_id = _uuid(2)
    other_source_id = _uuid(3)

    _insert_row(store, own_id, requester="agent-example", source="192.0.2.10")
    _insert_row(store, other_requester_id, requester="agent-other", source="192.0.2.11")
    _insert_row(store, other_source_id, requester="agent-example", source="192.0.2.99")

    own_list = client.get(API_PREFIX, headers=REQUESTER)
    assert own_list.status_code == 200
    assert [item["request_id"] for item in own_list.json()["requests"]] == [own_id]

    other_list = client.get(API_PREFIX, headers=OTHER)
    assert other_list.status_code == 200
    assert [item["request_id"] for item in other_list.json()["requests"]] == [other_requester_id]


def test_summary_fields_match_status_and_omit_forbidden_keys(broker, clock):
    store, client = broker
    pending_id = client.post(API_PREFIX, json=proposal(), headers=REQUESTER).json()["request_id"]
    exec_id = client.post(API_PREFIX, json=reorder_proposal(), headers=REQUESTER).json()["request_id"]
    uncertain_id = client.post(API_PREFIX, json=proposal(), headers=REQUESTER).json()["request_id"]
    done_id = client.post(API_PREFIX, json=proposal(), headers=REQUESTER).json()["request_id"]

    # Approve, claim, and advance clock so each execution_state is represented.
    for req_id in (exec_id, uncertain_id, done_id):
        url = f"{API_PREFIX}/{req_id}"
        assert client.post(f"{url}/approval", json=approve(client, url), headers=OPERATOR).status_code == 200

    assert client.post(f"{API_PREFIX}/{uncertain_id}/claim", headers=WORKER).status_code == 200
    assert client.post(f"{API_PREFIX}/{done_id}/claim", headers=WORKER).status_code == 200
    outcome = {"state": "succeeded", "code": "UNIFI_VERIFIED", "observed_policy_id": RULE}
    assert client.post(f"{API_PREFIX}/{done_id}/result", json=outcome, headers=WORKER).status_code == 200

    clock[0] = NOW + 50
    # Approve & claim exec_id later so it is still executing when uncertain_id has expired its grant.
    exec_url = f"{API_PREFIX}/{exec_id}"
    assert client.post(f"{exec_url}/claim", headers=WORKER_V2).status_code == 200
    clock[0] = NOW + GRANT_TTL + 1

    # Also test a legacy row with NULL created_at and a malformed proposal row.
    legacy_id = _uuid(50)
    corrupt_id = _uuid(51)
    _insert_row(store, legacy_id, created_at=None, expires_at=NOW + 300)
    _insert_row(store, corrupt_id, created_at=NOW - 1, expires_at=NOW + 299, body="not-json")

    listed = client.get(f"{API_PREFIX}?limit=20", headers=REQUESTER)
    assert listed.status_code == 200
    body_text = listed.text
    for forbidden in ("secret-challenge", "operator-example", "approval_url"):
        assert forbidden not in body_text

    by_id = {}
    for item in listed.json()["requests"]:
        assert set(item) == SUMMARY_KEYS
        assert not (FORBIDDEN_KEYS & set(item))
        by_id[item["request_id"]] = item

    # Cross-check live status fields match GET /v1/unifi/requests/{request_id}.
    for req_id in (pending_id, exec_id, uncertain_id, done_id):
        detail = client.get(f"{API_PREFIX}/{req_id}", headers=REQUESTER).json()
        summary = by_id[req_id]
        for field in ("request_id", "status", "execution_state", "expires_at", "pickup_deadline", "result"):
            assert summary[field] == detail[field]

    assert by_id[pending_id]["operation"] == "create"
    assert by_id[pending_id]["execution_state"] == "not_executed"
    assert by_id[pending_id]["pickup_deadline"] is None
    assert by_id[pending_id]["result"] is None

    assert by_id[exec_id]["operation"] == "reorder"
    assert by_id[exec_id]["execution_state"] == "executing"
    assert by_id[exec_id]["pickup_deadline"] == NOW + 90
    assert by_id[exec_id]["expires_at"] == NOW + 50 + GRANT_TTL

    assert by_id[uncertain_id]["execution_state"] == "uncertain"
    assert by_id[uncertain_id]["pickup_deadline"] == NOW + 90
    assert by_id[uncertain_id]["result"] is None

    assert by_id[done_id]["execution_state"] == "succeeded"
    assert by_id[done_id]["result"] == outcome

    assert by_id[legacy_id]["created_at"] == NOW + 300 - REQUEST_TTL
    assert by_id[legacy_id]["pickup_deadline"] is None
    assert by_id[corrupt_id]["operation"] is None


def test_list_rate_limit_is_per_requester(broker):
    _, client = broker
    statuses = [client.get(API_PREFIX, headers=REQUESTER).status_code for _ in range(61)]
    assert statuses == [200] * 60 + [429]
    assert client.get(API_PREFIX, headers=OTHER).status_code == 200


def test_list_queries_use_requester_source_index_without_temp_btree(broker):
    store, _ = broker
    for query, params in (
        (_LIST_REQUESTS_SQL, ("agent-example", "192.0.2.10", 20)),
        (_LIST_REQUESTS_BY_STATUS_SQL, ("agent-example", "192.0.2.10", NOW, "pending", 20)),
    ):
        plan = " ".join(
            row[3] for row in store.connection.execute(f"EXPLAIN QUERY PLAN {query}", params).fetchall()
        )
        assert "SEARCH" in plan
        assert "idx_unifi_requests_requester_created" in plan
        assert "requester=? AND source=?" in plan
        assert "TEMP B-TREE" not in plan.upper()

"""One caller cannot use up the request limits of another caller."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from test_operator_ui import ORIGIN, PVE_REQ, _make_app, _ssh_pubkey
from test_unifi import API_PREFIX, OPERATOR, OTHER, REQUESTER, WORKER, app_at, approve, proposal

from privilege_broker.core import limits
from privilege_broker.pve.authorization import LeaseSigner

HEADER = limits.CLIENT_ADDRESS_HEADER
LOGIN = "/v1/operator/session"


@pytest.fixture
def unifi(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    yield store, client
    store.close()


@pytest.fixture
def console(tmp_path):
    store, client = _make_app(tmp_path)
    yield store, client
    store.close()


def _login_status(client: TestClient, *addresses: str) -> int:
    headers = [("origin", ORIGIN), *((HEADER, address) for address in addresses)]
    body = {"challenge_id": "unknown", "credential": {"id": "unknown"}}
    return client.post(LOGIN, headers=headers, json=body).status_code


def test_refused_callers_do_not_use_the_executor_limit(unifi):
    _, client = unifi
    for _ in range(130):
        assert client.get("/v1/unifi/work", headers=REQUESTER).status_code == 403
    assert client.get("/v1/unifi/work", headers=WORKER).status_code == 200


def test_each_unifi_requester_has_its_own_limit(unifi):
    _, client = unifi
    body = proposal("create", site_id="a0000000-0000-4000-8000-0000000000ff")
    statuses = [client.post(API_PREFIX, json=body, headers=REQUESTER).status_code for _ in range(61)]
    assert statuses == [403] * 60 + [429]
    assert client.post(API_PREFIX, json=proposal(), headers=OTHER).status_code == 201


def test_executor_limit_still_applies(unifi):
    _, client = unifi
    statuses = [client.get("/v1/unifi/work", headers=WORKER).status_code for _ in range(121)]
    assert statuses == [200] * 120 + [429]


def test_unverified_pve_callers_are_refused_without_a_count(console):
    _, client = console
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": _ssh_pubkey()}
    for _ in range(12):
        assert client.post("/v1/broker/requests", json=body).status_code == 403
    response = client.post("/v1/broker/requests", headers=PVE_REQ, json=body)
    assert (response.status_code, response.headers["x-ratelimit-remaining"]) == (201, "9")


def test_unifi_pending_requests_are_capped_per_identity(unifi):
    store, client = unifi
    created = [client.post(API_PREFIX, json=proposal(), headers=REQUESTER) for _ in range(10)]
    assert {response.status_code for response in created} == {201}
    refused = client.post(API_PREFIX, json=proposal(), headers=REQUESTER)
    assert refused.status_code == 429
    assert "too many pending requests" in refused.json()["detail"]
    assert store.connection.execute("SELECT COUNT(*) FROM unifi_broker_requests").fetchone()[0] == 10
    assert client.post(API_PREFIX, json=proposal(), headers=OTHER).status_code == 201

    # A decision and expiry both release a place.
    url = f"{API_PREFIX}/{created[0].json()['request_id']}"
    assert client.post(f"{url}/approval", json=approve(client, url), headers=OPERATOR).status_code == 200
    assert client.post(API_PREFIX, json=proposal(), headers=REQUESTER).status_code == 201
    assert client.post(API_PREFIX, json=proposal(), headers=REQUESTER).status_code == 429
    store.connection.execute("UPDATE unifi_broker_requests SET expires_at = 1 WHERE status = 'pending'")
    assert client.post(API_PREFIX, json=proposal(), headers=REQUESTER).status_code == 201


def test_pve_pending_requests_are_capped_per_identity(console, monkeypatch):
    store, client = console
    monkeypatch.setattr("privilege_broker.pve.service.MAX_PENDING_REQUESTS_PER_IDENTITY", 2)
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": _ssh_pubkey()}

    def create() -> int:
        return client.post("/v1/broker/requests", headers=PVE_REQ, json=body).status_code

    assert [create() for _ in range(3)] == [201, 201, 429]
    assert store.connection.execute("SELECT COUNT(*) FROM broker_requests").fetchone()[0] == 2
    store.connection.execute("UPDATE broker_requests SET mtls_identity = 'another-identity'")
    assert create() == 201
    store.connection.execute("UPDATE broker_requests SET expires_at = 1")
    assert [create() for _ in range(3)] == [201, 201, 429]


def test_client_address_header_is_ignored_by_default(console):
    _, client = console
    statuses = [_login_status(client, f"198.51.100.{index}") for index in range(1, 12)]
    assert 429 not in statuses[:10]
    assert statuses[10] == 429


def test_enabled_client_address_header_separates_browsers(console):
    _, client = console
    client.app.state.trust_client_address = True
    flood = [_login_status(client, "198.51.100.1") for _ in range(11)]
    assert flood[-1] == 429
    assert _login_status(client, "198.51.100.2") != 429

    # Two addresses in one /64, then a mapped form of the blocked address.
    assert 429 not in [_login_status(client, f"2001:db8::{index}") for index in range(1, 11)]
    assert _login_status(client, "2001:db8::ffff") == 429
    assert _login_status(client, "2001:db8:0:1::1") != 429
    assert _login_status(client, "::ffff:198.51.100.1") == 429


def test_incorrect_client_address_headers_share_the_peer_limit(console):
    _, client = console
    client.app.state.trust_client_address = True
    incorrect = [(), ("not-an-address",), ("",), ("198.51.100.1", "198.51.100.2"), ("198.51.100.1, 198.51.100.2",)]
    statuses = [_login_status(client, *addresses) for addresses in incorrect * 2]
    assert 429 not in statuses
    assert _login_status(client, "still-not-an-address") == 429


def test_client_address_header_needs_a_loopback_peer(console):
    _, local = console
    local.app.state.trust_client_address = True
    remote = TestClient(local.app, base_url=ORIGIN, client=("192.0.2.200", 40000))
    statuses = [_login_status(remote, f"198.51.100.{index}") for index in range(1, 12)]
    assert statuses[10] == 429

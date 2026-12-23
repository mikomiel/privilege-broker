"""One caller cannot use up the request limits of another caller."""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi.routing import APIRoute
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


def _counts(client: TestClient) -> list[int]:
    return sorted(client.app.state.limiter._storage.storage.values())


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/v1/broker/requests/{}"),
        ("GET", "/v1/broker/requests/{}/lease"),
        ("POST", "/v1/broker/requests/{}/certificate"),
        ("POST", "/v1/broker/requests/{}/cancel"),
    ],
)
def test_pve_agent_routes_count_all_request_ids_together(console, method, path):
    _, client = console
    body = {"ssh_public_key": "ssh-ed25519 demo"} if path.endswith("certificate") else None
    for _ in range(3):
        assert client.request(method, path.format(uuid4()), headers=PVE_REQ, json=body).status_code == 409
    assert _counts(client) == [3]


@pytest.mark.parametrize(
    ("method", "path", "caller"),
    [
        ("GET", "/{}", REQUESTER),
        ("GET", "/{}/recovery", WORKER),
        ("POST", "/{}/claim", WORKER),
        ("POST", "/{}/result", WORKER),
    ],
)
def test_unifi_agent_routes_count_all_request_ids_together(unifi, method, path, caller):
    _, client = unifi
    body = {"state": "failed", "code": "DEMO"} if path.endswith("result") else None
    for _ in range(3):
        url = API_PREFIX + path.format(uuid4())
        assert client.request(method, url, headers=caller, json=body).status_code == 404
    assert _counts(client) == [3]
    if caller is REQUESTER:
        assert client.get(url, headers=OTHER).status_code == 404
        assert _counts(client) == [1, 3]


def test_new_request_ids_do_not_extend_an_agent_limit(console):
    _, client = console
    statuses = [client.post(f"/v1/broker/requests/{uuid4()}/cancel", headers=PVE_REQ).status_code for _ in range(61)]
    assert statuses == [409] * 60 + [429]


def test_every_agent_route_has_one_count_per_identity(console):
    _, client = console
    limiter = client.app.state.limiter
    agent_routes = {
        f"{route.endpoint.__module__}.{route.endpoint.__name__}"
        for route in client.app.routes
        if isinstance(route, APIRoute)
        # The public key route has no mTLS dependency, but agents read it.
        and (route.dependant.dependencies or route.path == "/v1/broker/lease-public-key")
    }
    assert len(agent_routes) == 12
    for name in agent_routes:
        scopes = {(limit.key_func, limit.scope) for limit in limiter._route_limits[name]}
        assert scopes == {(limits.identity_key, name)}


def test_browser_limits_ignore_an_mtls_identity_and_count_each_request(console):
    _, client = console
    client.app.state.trust_client_address = True

    def deny(request_id: str, address: str) -> int:
        headers = {**PVE_REQ, "origin": ORIGIN, HEADER: address}
        return client.post(f"/v1/broker/requests/{request_id}/denial", headers=headers).status_code

    assert [deny("first", "198.51.100.1") for _ in range(4)] == [409, 409, 409, 429]
    # Another browser, and the same browser with another request, still get through.
    assert deny("first", "198.51.100.2") == 409
    assert deny("second", "198.51.100.1") == 409

"""One caller cannot use up the request limits of another caller."""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from test_operator_ui import ORIGIN, PVE_REQ, UNIFI_REQ, _make_app, _ssh_pubkey
from test_unifi import API_PREFIX, OPERATOR, OTHER, REQUESTER, WORKER, app_at, approve, proposal

from privilege_broker.core import limits
from privilege_broker.core.request_body import MAX_REQUEST_BODY_BYTES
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
    statuses = [client.get("/v1/unifi/work", headers=REQUESTER).status_code for _ in range(130)]
    assert statuses == [403] * 60 + [429] * 70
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


def test_unverified_pve_callers_do_not_use_the_limit_of_an_agent(console):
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
        ("POST", "/v1/broker/requests/{}/result"),
    ],
)
def test_pve_agent_routes_count_all_request_ids_together(console, method, path):
    _, client = console
    bodies = {"certificate": {"ssh_public_key": "ssh-ed25519 demo"}, "result": {"state": "failed", "code": "DEMO"}}
    body = bodies.get(path.rsplit("/", 1)[1])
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


OPERATOR_CHECKS = {"operator_browser", "operator_page", "operator_decision"}


def _checks(route: APIRoute) -> set[str]:
    return {dependency.call.__name__ for dependency in route.dependant.dependencies}


def test_every_agent_route_has_one_count_per_identity(console):
    _, client = console
    limiter = client.app.state.limiter
    agent_routes = {
        f"{route.endpoint.__module__}.{route.endpoint.__name__}"
        for route in client.app.routes
        if isinstance(route, APIRoute)
        # The public key route has no mTLS dependency, but agents read it.
        and (_checks(route) - OPERATOR_CHECKS or route.path == "/v1/broker/lease-public-key")
    }
    assert len(agent_routes) == 13
    for name in agent_routes:
        scopes = {(limit.key_func, limit.scope) for limit in limiter._route_limits[name]}
        assert scopes == {(limits.identity_key, name)}


def _deny(client: TestClient, request_id: str, headers: dict[str, str]) -> int:
    url = f"/v1/broker/requests/{request_id}/denial"
    return client.post(url, headers={"origin": ORIGIN, **headers}).status_code


def test_browser_limits_count_each_address_and_each_request(console):
    _, client = console
    client.app.state.trust_client_address = True
    first, second = {HEADER: "198.51.100.1"}, {HEADER: "198.51.100.2"}
    assert [_deny(client, "first", first) for _ in range(4)] == [409, 409, 409, 429]
    # Another browser, and the same browser with another request, still get through.
    assert _deny(client, "first", second) == 409
    assert _deny(client, "second", first) == 409


BROWSER_ROUTES = [
    ("GET", "/approval", 30),
    ("GET", "/approval/options", 30),
    ("GET", "/status", 30),
    ("POST", "/approval", 5),
    ("POST", "/denial", 3),
]
UNIFI_EXECUTOR = {"x-pve-broker-mtls-identity": "unifi-exec", "x-pve-broker-mtls-source-ip": "192.0.2.11"}


def test_every_pve_browser_route_has_the_operator_check(console):
    _, client = console
    checked = {
        (method, route.path.removeprefix("/v1/broker/requests/{request_id}"))
        for route in client.app.routes
        if isinstance(route, APIRoute)
        for method in route.methods
        if "operator_browser" in _checks(route)
    }
    registration = {
        ("GET", "/v1/broker/register"),
        ("POST", "/v1/broker/registrations/options"),
        ("POST", "/v1/broker/registrations/complete"),
    }
    assert checked == {(method, path) for method, path, _ in BROWSER_ROUTES} | registration


@pytest.mark.parametrize("agent", [PVE_REQ, UNIFI_REQ, UNIFI_EXECUTOR], ids=["pve", "requester", "executor"])
@pytest.mark.parametrize(("method", "path", "limit"), BROWSER_ROUTES)
def test_an_agent_is_refused_on_a_browser_route_and_a_browser_keeps_its_limit(console, method, path, limit, agent):
    store, client = console
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": _ssh_pubkey()}
    known = client.post("/v1/broker/requests", headers=PVE_REQ, json=body).json()["request_id"]
    json = {"credential": {"id": "unknown"}} if (method, path) == ("POST", "/approval") else None

    def call(request_id: str, headers: dict[str, str]):
        url = f"/v1/broker/requests/{request_id}{path}"
        return client.request(method, url, headers={"origin": ORIGIN, **headers}, json=json)

    # All calls come from one address. The reply is the same for a request that does not exist.
    statements: list[str] = []
    store.connection.set_trace_callback(statements.append)
    refused = [call(request_id, agent) for request_id in (known, "unknown") * 30]
    assert {(r.status_code, r.text) for r in refused} == {
        (403, '{"detail":"an agent identity cannot use the operator routes","code":"access_denied"}')
    }
    limited = call(known, agent)
    assert limited.status_code == 429
    assert "retry-after" in limited.headers
    assert statements == []

    # The browser still has its complete limit, and the agent the limits of its own routes.
    statuses = [call("unknown", {}).status_code for _ in range(limit + 1)]
    assert 403 not in statuses
    assert (429 in statuses[:-1], statuses[-1]) == (False, 429)
    own = client.get(f"/v1/broker/requests/{known}", headers=PVE_REQ)
    assert (own.status_code, own.headers["x-ratelimit-remaining"]) == (200, "299")
    assert own.json()["status"] == "pending"
    assert client.post(f"/v1/broker/requests/{known}/cancel", headers=PVE_REQ).json() == {"status": "cancelled"}


def test_refused_calls_have_one_count_per_identity_for_all_routes_and_providers(console):
    _, client = console
    agent_routes = ["/v1/broker/requests/unknown", "/v1/broker/requests/unknown/lease", "/v1/unifi/work"]
    for headers in ({}, UNIFI_REQ):
        statuses = [client.get(path, headers=headers).status_code for path in agent_routes * 20]
        assert statuses == [403] * 60
        assert [client.get(path, headers=headers).status_code for path in agent_routes] == [429] * 3
    # An identity that is not configured, or comes from the wrong source, counts as its address.
    for changes in ({"x-pve-broker-mtls-identity": "unknown"}, {"x-pve-broker-mtls-source-ip": "192.0.2.99"}):
        assert client.get(agent_routes[0], headers={**PVE_REQ, **changes}).status_code == 429
    # Callers from the same address with the correct role are not affected.
    assert client.get(agent_routes[0], headers=PVE_REQ).status_code == 409
    assert client.get("/v1/unifi/work", headers=UNIFI_EXECUTOR).status_code == 200
    assert _deny(client, "unknown", {}) == 409
    # One more identity still gets 403 for its first refused call.
    assert _deny(client, "unknown", PVE_REQ) == 403


def test_a_large_body_of_an_agent_does_not_use_the_limit_of_a_browser(console):
    _, client = console
    large = b" " * (MAX_REQUEST_BODY_BYTES + 1)
    url = "/v1/broker/requests/unknown/denial"
    # The size check comes first. The call counts for this identity on this route.
    assert [client.post(url, content=large, headers=PVE_REQ).status_code for _ in range(4)] == [413, 413, 413, 429]
    assert _deny(client, "unknown", PVE_REQ) == 403
    assert [_deny(client, "unknown", {}) for _ in range(4)] == [409, 409, 409, 429]

    # Without an identity, the call does not use the limit of an agent.
    url = "/v1/broker/requests/unknown/cancel"
    assert [client.post(url, content=large).status_code for _ in range(61)] == [413] * 60 + [429]
    assert client.post(url, headers=PVE_REQ).status_code == 409


def _unifi_call(client: TestClient, method: str, path: str, request_id: object, headers: dict[str, str]):
    json = {"credential": {"id": "unknown"}} if (method, path) == ("POST", "/approval") else None
    return client.request(method, f"{API_PREFIX}/{request_id}{path}", headers=headers, json=json)


@pytest.mark.parametrize(("method", "path", "limit"), BROWSER_ROUTES)
def test_each_unifi_browser_route_has_its_own_limit(unifi, method, path, limit):
    store, client = unifi
    first, second = uuid4(), uuid4()

    # Refused calls come from the same address and stop before the store.
    statements: list[str] = []
    store.connection.set_trace_callback(statements.append)
    refused = [_unifi_call(client, method, path, first, {"origin": ORIGIN}) for _ in range(61)]
    assert [response.status_code for response in refused] == [403] * 60 + [429]
    assert refused[0].json() == {"detail": "operator proxy authorization is required", "code": "access_denied"}
    assert statements == []

    statuses = [_unifi_call(client, method, path, first, OPERATOR).status_code for _ in range(limit + 1)]
    assert statuses == [404] * limit + [429]
    # Another request, and each other route of the same request, are not affected.
    assert _unifi_call(client, method, path, second, OPERATOR).status_code == 404
    others = [route[:2] for route in BROWSER_ROUTES if route[:2] != (method, path)]
    assert {_unifi_call(client, *other, first, OPERATOR).status_code for other in others} == {404}


def test_a_unifi_decision_from_another_site_does_not_use_the_limit_of_the_operator(unifi):
    _, client = unifi
    request_id = uuid4()
    foreign = {**OPERATOR, "origin": "https://other.example.test"}
    for method, path, limit in BROWSER_ROUTES[3:]:
        assert {_unifi_call(client, method, path, request_id, foreign).status_code for _ in range(10)} == {403}
        statuses = [_unifi_call(client, method, path, request_id, OPERATOR).status_code for _ in range(limit)]
        assert statuses == [404] * limit


def test_an_open_unifi_page_reads_the_status_and_can_still_decide(unifi):
    _, client = unifi
    url = client.post(API_PREFIX, json=proposal(), headers=REQUESTER).json()["approval_url"].removesuffix("/approval")
    # One minute of an open page: the page and one status call every three seconds.
    assert [client.get(f"{url}/approval", headers=OPERATOR).status_code for _ in range(30)] == [200] * 30
    assert [client.get(f"{url}/status", headers=OPERATOR).status_code for _ in range(20)] == [200] * 20
    assert client.post(f"{url}/approval", json=approve(client, url), headers=OPERATOR).status_code == 200

"""The reply counter: every reply once, under names that no caller chooses."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from privilege_broker.core.identity import VerifiedClient
from privilege_broker.core.migrations import migrate
from privilege_broker.core.replies import METHODS, HttpReplies, ReplyCounterLayer
from privilege_broker.core.request_body import MAX_REQUEST_BODY_BYTES
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore, create_broker_app

TOKEN = "synthetic-monitoring-token-000000"
AUTHORIZED = {"Authorization": f"Bearer {TOKEN}"}
REPLY = re.compile(r'privilege_broker_http_replies_total\{route="([^"]+)",method="(\w+)",status="(\d{3})"\} (\d+)')
REQUESTS = "/v1/broker/requests"
ONE_REQUEST = "/v1/broker/requests/{request_id}"


class _Agent:
    def extract(self, request: object) -> VerifiedClient:
        return VerifiedClient(identity="marker-identity", source_ip="203.0.113.77")


@pytest.fixture()
def store(tmp_path: Path):
    store = BrokerStore(tmp_path / "broker.sqlite")
    migrate(store)
    yield store
    store.close()


@pytest.fixture()
def app(store):
    policy = Policy({"ct.start": frozenset({4242})}, 7)
    return create_broker_app(store, LeaseSigner.generate(), policy=policy, extractor=_Agent(), monitoring_token=TOKEN)


@pytest.fixture()
def client(app) -> TestClient:
    return TestClient(
        app, base_url="https://broker.example.test", follow_redirects=False, raise_server_exceptions=False
    )


def _page(client: TestClient) -> str:
    return client.get("/metrics", headers=AUTHORIZED).text


def _replies(client: TestClient) -> dict[tuple[str, str, int], int]:
    """Return each counter above zero. The page does not contain its own reply yet."""
    found = {(m[1], m[2], int(m[3])): int(m[4]) for m in REPLY.finditer(_page(client))}
    return {key: total for key, total in found.items() if total}


def test_usual_replies_count_under_the_template(client) -> None:
    for name in ("one", "two"):
        assert client.get(f"{REQUESTS}/{name}").status_code == 409
    client.get("/health")
    client.post("/health")
    client.get("/openapi.json")
    assert _replies(client) == {
        (ONE_REQUEST, "GET", 409): 2,
        ("/health", "GET", 200): 1,
        ("/health", "POST", 405): 1,
        ("/openapi.json", "GET", 200): 1,
    }


def test_unknown_paths_and_methods_share_one_name(client) -> None:
    client.get("/marker-one")
    client.request("BREW", "/marker-one")
    lines = _page(client).count("\n")
    for number in range(20):
        client.get(f"/marker-{number}/deep")
        client.request(f"BREW{number}", f"/marker-{number}")
        client.get("/health/")
    replies = _replies(client)
    assert replies["unmatched", "GET", 404] == 21
    assert replies["unmatched", "other", 404] == 21
    assert replies["unmatched", "GET", 307] == 20
    # New are the redirect and the earlier calls of /metrics itself.
    assert _page(client).count("\n") == lines + 2


def test_monitoring_pages_have_a_name_only_for_the_correct_token(client) -> None:
    for path in ("/ready", "/metrics"):
        for headers in ({}, {"Authorization": "Bearer wrong"}):
            assert client.get(path, headers=headers).status_code == 404
    client.get("/ready", headers=AUTHORIZED)
    client.get("/metrics", headers=AUTHORIZED)
    assert _replies(client) == {
        ("unmatched", "GET", 404): 4,
        ("/ready", "GET", 503): 1,
        ("/metrics", "GET", 200): 1,
    }


def test_both_kinds_of_limit_count_under_the_template(client) -> None:
    # The first route has only the default limit, which refuses before the router runs.
    for path, template, limit in (
        ("/v1/broker/enroll/demo", "/v1/broker/enroll/{enrollment_id}", 60),
        (f"{REQUESTS}/demo/denial", ONE_REQUEST + "/denial", None),
    ):
        method = "GET" if limit else "POST"
        statuses = [client.request(method, path).status_code for _ in range(70)]
        assert statuses[-1] == 429
        replies = {key: total for key, total in _replies(client).items() if key[0] == template}
        assert replies == {(template, method, status): statuses.count(status) for status in set(statuses)}


def test_body_that_is_too_large_counts(client) -> None:
    assert client.post(REQUESTS, content=b" " * (MAX_REQUEST_BODY_BYTES + 1)).status_code == 413
    assert _replies(client) == {(REQUESTS, "POST", 413): 1}


def test_unhandled_error_counts_once(client, store, monkeypatch) -> None:
    def fail(*_, **__):
        raise RuntimeError("synthetic")

    monkeypatch.setattr(store, "get_broker_request", fail)
    assert client.get(f"{REQUESTS}/demo").status_code == 500
    assert _replies(client) == {(ONE_REQUEST, "GET", 500): 1}


def test_first_unhandled_error_is_an_increase(app, client) -> None:
    text = _page(client)
    for route in app.routes:
        for method in route.methods:
            assert f'{{route="{route.path}",method="{method}",status="500"}} 0\n' in text


def test_no_text_of_a_request_is_in_the_metrics(client) -> None:
    key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
    created = client.post(
        REQUESTS,
        json={
            "action": "ct.start",
            "ct_id": 4242,
            "reason": "marker reason",
            "requester": "marker-requester",
            "ssh_public_key": key,
            "self_reported_hostname": "marker-host",
        },
        headers={"User-Agent": "marker-agent", "X-Forwarded-For": "203.0.113.77"},
    )
    assert created.status_code == 201, created.text
    request_id = created.json()["request_id"]
    client.get(f"{REQUESTS}/{request_id}?marker=1")
    client.get('/marker"} 1')
    # The number of free bytes can contain any digits, so it is not a part of the search.
    text = re.sub(r"(?m)^privilege_broker_database_free_bytes \d+$", "", _page(client))
    assert _replies(client)[REQUESTS, "POST", 201] == 1
    for secret in ("marker", request_id, "4242", "203.0.113", key.split()[1], TOKEN):
        assert secret not in text


def test_without_a_token_nothing_is_counted(store) -> None:
    app = create_broker_app(store, LeaseSigner.generate(), policy=Policy({}, 7))
    assert ReplyCounterLayer not in [layer.cls for layer in app.user_middleware]


def test_counter_is_the_outermost_layer(app) -> None:
    assert app.user_middleware[0].cls is ReplyCounterLayer


# -- The layer alone ---------------------------------------------------------------


def _call(application, scope=None) -> tuple[HttpReplies, list[dict]]:
    replies, sent = HttpReplies(()), []

    async def send(message):
        sent.append(message)

    layer = ReplyCounterLayer(application, replies=replies)
    try:
        asyncio.run(layer(scope or {"type": "http", "method": "GET", "path": "/"}, None, send))
    except (RuntimeError, asyncio.CancelledError):
        sent.append({"type": "raised"})
    return replies, sent


def test_error_after_the_start_keeps_the_sent_status() -> None:
    async def application(scope, receive, send):
        await send({"type": "http.response.start", "status": 200})
        raise RuntimeError

    replies, sent = _call(application)
    assert replies.samples() == [({"route": "unmatched", "method": "GET", "status": "200"}, 1)]
    assert sent[-1] == {"type": "raised"}


def test_cancelled_call_has_no_reply() -> None:
    async def application(scope, receive, send):
        raise asyncio.CancelledError

    replies, sent = _call(application)
    assert (replies.samples(), sent) == ([], [{"type": "raised"}])


@pytest.mark.parametrize("kind", ["lifespan", "websocket"])
def test_other_protocols_pass(kind) -> None:
    async def application(scope, receive, send):
        await send({"type": "http.response.start", "status": 200})

    replies, sent = _call(application, {"type": kind})
    assert (replies.samples(), len(sent)) == ([], 1)


def test_each_usual_method_has_its_own_name() -> None:
    replies = HttpReplies(())
    for method in [*METHODS, "TRACE", "get"]:
        replies.add("/demo", method, 200)
    assert {(sample["method"], total) for sample, total in replies.samples()} == {
        *((method, 1) for method in METHODS),
        ("other", 2),
    }

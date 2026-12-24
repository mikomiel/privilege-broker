"""Refusals: one format, one stable code for each reason, and unchanged statuses and texts."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_operator_ui import ORIGIN, PVE_REQ, _make_app
from test_unifi import REQUESTER, app_at

from privilege_broker.core.refusals import Code
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.unifi import API_PREFIX

PVE_PREFIX = "/v1/broker/requests"
UNKNOWN_ID = "a0000000-0000-4000-8000-0000000000ff"
DOCUMENT = Path(__file__).parents[1] / "docs" / "configuration.md"


@pytest.fixture
def client(tmp_path):
    store, made = _make_app(tmp_path)
    yield TestClient(made.app, base_url=ORIGIN, client=("127.0.0.1", 1), raise_server_exceptions=False)
    store.close()


def test_the_document_lists_each_code() -> None:
    section = DOCUMENT.read_text(encoding="utf-8").split("### Refusal codes\n")[1].split("\n### ")[0]
    assert re.findall(r"^\| `(\w+)` \|", section, re.M) == sorted(Code)
    assert all(re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) for code in Code)


@pytest.mark.parametrize(
    ("method", "path", "headers", "status", "expected"),
    [
        ("GET", "/unknown", {}, 404, {"detail": "Not Found", "code": "route_not_found"}),
        ("PUT", PVE_PREFIX, {}, 405, {"detail": "Method Not Allowed", "code": "method_not_allowed"}),
        ("GET", f"{PVE_PREFIX}/{UNKNOWN_ID}", {}, 403,
         {"detail": "not authorized", "code": "access_denied"}),
        ("GET", f"{PVE_PREFIX}/{UNKNOWN_ID}/status", PVE_REQ, 403,
         {"detail": "an agent identity cannot use the operator routes", "code": "access_denied"}),
        ("GET", f"{API_PREFIX}/{UNKNOWN_ID}", {}, 403,
         {"detail": "UniFi broker client is not authorized", "code": "access_denied"}),
    ],
)
def test_a_refusal_keeps_its_status_and_text_and_has_a_code(client, method, path, headers, status, expected):
    response = client.request(method, path, headers=headers)
    assert (response.status_code, response.json()) == (status, expected)


def test_a_wrong_method_still_names_the_permitted_one(client):
    assert client.put(PVE_PREFIX).headers["allow"] == "POST"


@pytest.mark.parametrize(
    ("path", "limit"),
    [
        (f"{PVE_PREFIX}/{UNKNOWN_ID}/denial", 3),  # The decorator of the route counts.
        (f"/v1/broker/enrollments/{UNKNOWN_ID}/complete", 60),  # The middleware counts.
    ],
)
def test_the_limiter_keeps_its_former_member_and_headers(client, path, limit):
    replies = [client.post(path) for _ in range(limit + 1)]
    assert 429 not in {reply.status_code for reply in replies[:-1]}
    body = replies[-1].json()
    text = f"Rate limit exceeded: {limit} per 1 minute"
    assert (replies[-1].status_code, body) == (429, {"error": text, "detail": text, "code": "rate_limited"})
    assert replies[-1].headers["x-ratelimit-remaining"] == "0"
    assert "retry-after" in replies[-1].headers


def test_an_unknown_request_is_not_an_unknown_path(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    response = client.get(f"{API_PREFIX}/{UNKNOWN_ID}", headers=REQUESTER)
    assert response.status_code == 404
    assert response.json()["detail"] == "request not found"
    assert response.json().get("code") != "route_not_found"
    store.close()

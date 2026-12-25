"""Every HTML page is sent with a strict policy that its own markup satisfies."""

from __future__ import annotations

import re

import pytest
from fastapi.responses import HTMLResponse
from test_operator_ui import ORIGIN, PVE_REQ, UNIFI_OP, _create_unifi_create, _make_app, _sign_in, _ssh_pubkey

_TOKEN = "__CSP_NONCE__"
_PAGES = {
    "/": "console",
    "/security": "security",
    "/v1/broker/enroll/{enrollment_id}": "enrollment",
    "/v1/broker/register": "registration",
    "/v1/broker/requests/{request_id}/approval": "PVE approval",
    "/v1/unifi/requests/{request_id}/approval": "UniFi approval",
}


@pytest.fixture
def pages(tmp_path):
    store, client = _make_app(tmp_path, admin_management_enabled=True)
    body = {
        "action": "ct.reboot",
        "ct_id": 9001,
        "reason": _TOKEN,
        "requester": "demo",
        "ssh_public_key": _ssh_pubkey(),
    }
    pve_id = client.post("/v1/broker/requests", headers=PVE_REQ, json=body).json()["request_id"]
    unifi_id = _create_unifi_create(client, reason=_TOKEN)
    urls = {
        "console": "/",
        "security": "/security",
        "enrollment": f"/v1/broker/enroll/{_TOKEN}",
        "registration": "/v1/broker/register",
        "PVE approval": f"/v1/broker/requests/{pve_id}/approval",
        "UniFi approval": f"/v1/unifi/requests/{unifi_id}/approval",
    }
    yield client, urls, pve_id
    store.close()


def test_every_html_route_is_listed(pages):
    client, _, _ = pages
    routes = {route.path for route in client.app.routes if getattr(route, "response_class", None) is HTMLResponse}
    assert routes == set(_PAGES)


@pytest.mark.parametrize("name", _PAGES.values())
def test_html_page_sends_browser_security_headers(pages, name):
    client, urls, _ = pages
    first, second = (client.get(urls[name], headers=UNIFI_OP) for _ in range(2))
    assert (first.status_code, first.headers["content-type"]) == (200, "text/html; charset=utf-8")
    nonces = []
    for page in (first, second):
        policy = page.headers["content-security-policy"]
        nonce = re.search(r"script-src 'nonce-([A-Za-z0-9_-]{22})'", policy).group(1)
        assert policy.split("; ") == [
            "default-src 'none'",
            f"script-src 'nonce-{nonce}'",
            f"style-src 'nonce-{nonce}'",
            "connect-src 'self'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        ]
        tags = re.findall(r"<(?:script|style)\b[^>]*>", page.text, re.IGNORECASE)
        assert tags and all(tag.endswith(f' nonce="{nonce}">') for tag in tags)
        # Caller text that looks like the token never becomes the nonce.
        assert page.text.count(nonce) == len(tags)
        assert (_TOKEN in page.text) == (name not in ("console", "registration", "security"))
        nonces.append(nonce)
    assert nonces[0] != nonces[1]
    assert first.headers["x-content-type-options"] == "nosniff"
    assert first.headers["x-frame-options"] == "DENY"
    assert first.headers["cross-origin-opener-policy"] == "same-origin"
    assert first.headers["permissions-policy"] == (
        "publickey-credentials-create=(self), publickey-credentials-get=(self)"
    )
    assert first.headers["cache-control"] == "no-store"
    assert first.headers["referrer-policy"] == "no-referrer"


def test_passkey_pages_have_the_style_of_the_security_page(pages):
    client, urls, _ = pages
    styles = [
        re.findall(r"<style\b[^>]*>(.*?)</style>", client.get(urls[name]).text, re.DOTALL)
        for name in ("security", "enrollment", "registration")
    ]
    assert styles[0] == styles[1] == styles[2]
    [style] = styles[0]
    assert "{" in style and not re.search(r"__[A-Z_]+__", style)


def test_enrollment_page_has_no_template_leftovers(pages):
    client, _, _ = pages
    page = client.get("/v1/broker/enroll/demo-id").text
    assert 'data-enrollment-id="&quot;demo-id&quot;"' in page
    assert not re.search(r"__[A-Z_]+__|\{\{|\}\}\}", page)


def test_signed_in_console_sends_the_policy(pages):
    client, _, _ = pages
    _sign_in(client)
    page = client.get("/")
    assert "operator-alice" in page.text
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]


@pytest.mark.parametrize("origin", [None, "null", "https://other.example.test", f"{ORIGIN}.example.test"])
def test_pve_denial_requires_the_configured_origin(pages, origin):
    client, _, pve_id = pages
    url = f"/v1/broker/requests/{pve_id}"
    headers = {} if origin is None else {"origin": origin}
    assert client.post(f"{url}/denial", headers=headers).status_code == 403
    assert client.get(url, headers=PVE_REQ).json()["status"] == "pending"
    assert client.post(f"{url}/denial", headers={"origin": ORIGIN}).json() == {"status": "denied"}

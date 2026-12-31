"""Every HTML page is sent with a strict policy that its own markup satisfies."""

from __future__ import annotations

import json
import re
import subprocess

import pytest
from fastapi.responses import HTMLResponse
from test_operator_ui import ORIGIN, PVE_REQ, UNIFI_OP, _create_unifi_create, _make_app, _sign_in, _ssh_pubkey
from test_security_page import _Ids, needs_node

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


# -- The refresh of the console list, in Node.js ---------------------------

# Each fetch stays open until a step answers it. The test runs the timers itself.
_CONSOLE_HARNESS = """
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
class Node {
  constructor() {
    Object.assign(this, {children: [], own: '', dataset: {}, style: {}, value: ''});
    this.classList = {add: () => {}, remove: () => {}, toggle: () => {}};
  }
  set textContent(text) { this.own = String(text); this.children = []; }
  get textContent() { return this.own; }
  append(...nodes) { this.children.push(...nodes); }
  all() { return [this, ...this.children.flatMap(child => child.all())]; }
}
const elements = Object.fromEntries(input.ids.map(id => [id, new Node()]));
const document = {
  getElementById: id => { if (!elements[id]) throw new Error(`no element ${id}`); return elements[id]; },
  createElement: () => new Node(),
  querySelectorAll: () => [],
  body: {dataset: {session: input.session}}
};
let reloads = 0;
const window = {location: {reload: () => { reloads += 1; }}};
const open = [];
const urls = [];
let most = 0;
const fetch = url => new Promise((resolve, reject) => {
  urls.push(url);
  open.push({resolve, reject});
  most = Math.max(most, open.length);
});
let typed = null;
const setTimeout_ = callback => { typed = callback; };
let timer = null;
const setInterval_ = (callback, delay) => { if (delay === 10000) timer = callback; };
const names = ['document', 'window', 'fetch', 'setTimeout', 'setInterval'];
new Function(...names, input.script)(document, window, fetch, setTimeout_, setInterval_);
const settle = () => new Promise(resolve => setTimeout(resolve, 5));
const list = title => ({
  items: [{provider: 'pve', operation: 'ct.reboot', title, subtitle: '', status: 'approved',
    pickup_state: 'picked_up'}],
  total: 100, offset: 0, limit: 25
});
const actions = {
  status: value => elements['status-filter'].onchange({target: {value}}),
  search: value => { elements['search-input'].oninput({target: {value}}); typed(); },
  tab: value => elements['provider-tabs'].children.find(tab => tab.own.startsWith(value)).onclick(),
  next: () => elements['next-btn'].onclick(),
  timer: () => timer(),
  reply: value => open.shift().resolve(new Response(JSON.stringify(list(value)), {status: 200})),
  error: status => open.shift().resolve(new Response('', {status})),
  fail: () => open.shift().reject(new TypeError('Failed to fetch'))
};
(async () => {
  const shown = [];
  for (const [action, value] of input.steps) {
    actions[action](value);
    await settle();
    shown.push({
      sent: urls.length,
      query: urls.length ? Object.fromEntries(new URL(urls.at(-1), 'https://x.example.test').searchParams) : null,
      message: elements['refresh-msg'] ? elements['refresh-msg'].own : '',
      titles: elements['history-body'].all().map(node => node.own).filter(text => text.startsWith('ct.reboot'))
    });
  }
  console.log(JSON.stringify({shown, most, reloads}));
})();
"""

_STALE = "The list could not be refreshed and can be old."


@pytest.fixture
def console(tmp_path):
    """Run the script of the signed-in console through the steps."""
    store, client = _make_app(tmp_path)
    _sign_in(client)
    page = client.get("/").text
    store.close()
    script = page.partition("<script")[2].partition(">")[2].partition("</script>")[0]
    parsed = _Ids(page)

    def run(*steps) -> dict:
        data = {"script": script, "ids": list(parsed.ids), "session": parsed.session, "steps": steps}
        result = subprocess.run(
            ["node", "-e", _CONSOLE_HARNESS],
            input=json.dumps(data),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        return json.loads(result.stdout)

    return run


@needs_node
def test_console_sends_a_filter_change_after_the_load_in_flight(console) -> None:
    result = console(("timer",), ("status", "denied"), ("reply", "earlier"), ("reply", "denied"))
    _, changed, after, end = result["shown"]
    assert changed["sent"] == 1
    assert (after["sent"], after["query"]["status"]) == (2, "denied")
    # The reply to the earlier filter is not the result of the new one.
    assert after["titles"] == []
    assert (end["sent"], end["titles"], result["most"]) == (2, ["ct.reboot · denied"], 1)


@needs_node
def test_console_sends_one_request_for_several_changes_in_flight(console) -> None:
    result = console(
        ("timer",), ("status", "denied"), ("tab", "PVE"), ("next",), ("search", "a"), ("search", "demo"),
        ("status", "approved"), ("reply", "earlier"), ("reply", "last"),
    )
    end = result["shown"][-1]
    assert (end["sent"], result["most"]) == (2, 1)
    assert end["query"] == {"provider": "pve", "status": "approved", "limit": "25", "offset": "0", "q": "demo"}
    assert end["titles"] == ["ct.reboot · last"]


@needs_node
def test_console_shows_a_slow_reply_to_the_present_filter(console) -> None:
    # The timer runs again while the broker is slow. The reply still belongs to the filter on the page.
    result = console(("timer",), ("timer",), ("reply", "slow"), ("reply", "next"))
    assert [step["titles"] for step in result["shown"][2:]] == [["ct.reboot · slow"], ["ct.reboot · next"]]


@needs_node
@pytest.mark.parametrize("failure", [("error", 429), ("error", 500), ("fail",)])
def test_console_says_that_the_list_can_be_old(console, failure) -> None:
    result = console(("timer",), failure, ("timer",), failure, ("timer",), ("reply", "new"))
    first, failed, _, again, _, end = result["shown"]
    assert first["message"] == ""
    # A failure starts no request on its own. Only the timer sends the next one.
    assert [(step["sent"], step["message"]) for step in (failed, again)] == [(1, _STALE), (2, _STALE)]
    assert (end["sent"], end["message"], end["titles"]) == (3, "", ["ct.reboot · new"])


@needs_node
@pytest.mark.parametrize("failure", [("error", 429), ("fail",)])
def test_console_runs_the_remembered_load_once_after_a_failure(console, failure) -> None:
    result = console(("timer",), ("status", "denied"), failure, failure)
    _, _, retried, end = result["shown"]
    assert (retried["sent"], retried["query"]["status"]) == (2, "denied")
    assert (end["sent"], end["message"]) == (2, _STALE)


@needs_node
def test_console_reloads_the_page_after_401(console) -> None:
    result = console(("timer",), ("error", 401))
    assert (result["reloads"], result["shown"][-1]["message"]) == (1, "")

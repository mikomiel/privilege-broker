"""The page for a registration link: it gives a comparison code, and no authority and no session."""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from test_core_admins import _enroll, _events, _sign_in, broker, enrolled  # noqa: F401 - fixtures
from test_operator_ui import PVE_REQ
from test_pve_webauthn import ORIGIN, RP_ID, SoftwareAuthenticator, begin_enrollment

from privilege_broker.core.algorithms import PASSKEY_ALGORITHMS
from privilege_broker.core.canonical import b64encode
from privilege_broker.core.registrations import open_recovery, require_candidate
from privilege_broker.core.request_body import MAX_REQUEST_BODY_BYTES
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import create_broker_app

PAGE = "/v1/broker/register"
OPTIONS = "/v1/broker/registrations/options"
COMPLETE = "/v1/broker/registrations/complete"
REFUSED = (409, {"detail": "registration link cannot be used", "code": "request_state_conflict"})


def _link(store):
    """Open a registration as the host will do it, and return its key."""
    with store.transaction():
        return open_recovery(store, int(time.time()), name="New demo")


def _begin(client, token: str, authenticator=None) -> dict:
    """Return the body that completes the registration."""
    opened = client.post(OPTIONS, json={"token": token})
    assert opened.status_code == 200, opened.text
    credential = (authenticator or SoftwareAuthenticator()).credential(
        opened.json()["challenge"], registration=True, count=0
    )
    return {"token": token, "credential": credential}


def _grouped(code: str) -> str:
    """Return a comparison code as the registration page shows it."""
    return "-".join(code[start : start + 4] for start in (0, 4, 8))


def _count(store, table: str) -> int:
    return store.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def _result(reply) -> tuple[int, dict]:
    return reply.status_code, reply.json()


# -- No authority ----------------------------------------------------------


def test_person_who_uses_a_leaked_link_first_gets_a_code_but_no_authority(enrolled) -> None:  # noqa: F811
    store, client, _ = enrolled
    key, stranger = _link(store), SoftwareAuthenticator()
    waiting = _begin(client, key.token)
    first = client.post(COMPLETE, json=_begin(client, key.token, stranger))
    assert first.status_code == 200
    assert list(first.json()) == ["comparison_code"]
    with store.transaction():
        candidate = require_candidate(store, key.registration_id, int(time.time()), first.json()["comparison_code"])
    assert candidate["credential_id"] == b64encode(stranger.credential_id)
    # The other person sees that the link is used, also with the options from before.
    for refused in (client.post(COMPLETE, json=waiting), client.post(OPTIONS, json={"token": key.token})):
        assert _result(refused) == REFUSED
    assert _count(store, "broker_passkeys") == _count(store, "broker_admins") == 1
    assert _count(store, "broker_operator_sessions") == 0
    assert "set-cookie" not in first.headers and not client.cookies
    refused = _sign_in(client, stranger)
    assert (refused.status_code, refused.json()["detail"]) == (409, "credential is not registered")


@pytest.mark.parametrize("bootstrap", ["open", "consumed", "disabled"])
def test_link_works_in_each_state_of_the_bootstrap_and_does_not_change_it(broker, bootstrap) -> None:  # noqa: F811
    store, client = broker
    if bootstrap == "consumed":
        assert _enroll(client, SoftwareAuthenticator()).status_code == 200
    elif bootstrap == "disabled":
        app = create_broker_app(
            store, LeaseSigner.generate(), rp_id=RP_ID, origin=ORIGIN, policy=Policy({}, 7), enrollment_enabled=False
        )
        client = TestClient(app, headers={"Origin": ORIGIN})
    before = store.bootstrap_closed(), _count(store, "broker_passkeys")
    assert client.post(COMPLETE, json=_begin(client, _link(store).token)).status_code == 200
    assert (store.bootstrap_closed(), _count(store, "broker_passkeys")) == before
    assert before[0] is (bootstrap == "consumed")


# -- Refusals --------------------------------------------------------------


@pytest.mark.parametrize("state", ["used", "expired", "replaced", "unknown", "too long", "empty", "not ASCII"])
def test_each_link_that_cannot_be_used_gets_the_same_refusal(broker, state) -> None:  # noqa: F811
    store, client = broker
    token = _link(store).token
    body = _begin(client, token)
    if state == "used":
        assert client.post(COMPLETE, json=_begin(client, token)).status_code == 200
    elif state == "expired":
        store.connection.execute("UPDATE broker_registrations SET expires_at = 1")
    elif state == "replaced":
        _link(store)
    else:
        wrong = {"unknown": b64encode(bytes(32)), "too long": "A" * 100_000, "empty": "", "not ASCII": "é"}
        body["token"] = wrong[state]
    before = _count(store, "broker_ceremonies")
    for refused in (client.post(OPTIONS, json={"token": body["token"]}), client.post(COMPLETE, json=body)):
        assert _result(refused) == REFUSED
    assert _count(store, "broker_ceremonies") == before
    # Only the audit log has the reason. A token that is not in the database leaves no row.
    reason = {"used": "registration is already used", "expired": "registration is expired"}.get(state)
    assert _events(store, "passkey_registration_refused") == ([reason] * 2 if reason else [])


@pytest.mark.parametrize("origin", [None, "null", "https://other.example.test"])
def test_another_origin_is_refused_before_the_link_is_read(broker, origin) -> None:  # noqa: F811
    store, client = broker
    key = _link(store)
    body = _begin(client, key.token)
    del client.headers["origin"]
    headers = {} if origin is None else {"origin": origin}
    changes = store.connection.total_changes
    for url in (OPTIONS, COMPLETE):
        refused = client.post(url, json=body, headers=headers)
        assert _result(refused) == (403, {"detail": "valid origin header is required", "code": "access_denied"})
    assert store.connection.total_changes == changes
    assert client.post(COMPLETE, json=body, headers={"origin": ORIGIN}).status_code == 200


def test_body_that_is_not_valid_is_refused_without_its_content(broker) -> None:  # noqa: F811
    store, client = broker
    token = _link(store).token
    credential = _begin(client, token)["credential"]
    for url in (OPTIONS, COMPLETE):
        for value in ([token], {token: 1}, None, 1):
            refused = client.post(url, json={"token": value, "credential": credential})
            assert (refused.status_code, refused.json()["code"]) == (422, "invalid_request")
            assert token not in refused.text
        large = client.post(url, json={"token": "A" * MAX_REQUEST_BODY_BYTES, "credential": credential})
        assert (large.status_code, large.json()["code"]) == (413, "body_too_large")


def test_agent_is_refused_and_each_route_has_its_own_limit(broker) -> None:  # noqa: F811
    store, client = broker
    body = _begin(client, _link(store).token)
    for method, url, limit in (("GET", PAGE, 60), ("POST", OPTIONS, 19), ("POST", COMPLETE, 10)):
        json_body = body if method == "POST" else None
        refused = client.request(method, url, json=json_body, headers=PVE_REQ)
        assert (refused.status_code, refused.json()["code"]) == (403, "access_denied")
        # One call of the options is above.
        wrong = body | {"token": "unknown"} if json_body else None
        statuses = [client.request(method, url, json=wrong).status_code for _ in range(limit + 1)]
        assert 429 not in statuses[:-1] and statuses[-1] == 429


def test_token_is_in_no_log_audit_row_or_reply(broker, caplog) -> None:  # noqa: F811
    store, client = broker
    caplog.set_level(logging.DEBUG)
    token = _link(store).token
    replies = [client.get(PAGE), client.post(OPTIONS, json={"token": token})]
    refused = _begin(client, token)
    refused["credential"]["response"]["attestationObject"] = "AA"
    replies.append(client.post(COMPLETE, json=refused))
    assert replies[-1].json()["code"] == "passkey_refused"
    # The refused attempt did not use up the link.
    used = _begin(client, token)
    replies += [client.post(COMPLETE, json=used) for _ in range(2)]
    replies.append(client.post(OPTIONS, json={"token": [token]}))
    assert [reply.status_code for reply in replies] == [200, 200, 409, 200, 409, 422]
    for reply in replies:
        assert token not in f"{reply.text}{reply.headers}{reply.request.url}"
    assert caplog.records and token not in caplog.text
    dump = "\n".join(store.connection.iterdump())
    assert "passkey_candidate_registered" in dump and token not in dump


def test_bootstrap_and_link_get_the_same_kind_of_options(enrolled) -> None:  # noqa: F811
    store, client, authenticator = enrolled
    link = client.post(OPTIONS, json={"token": _link(store).token}).json()
    # Without a passkey, so that the bootstrap opens again. The link excludes the present one.
    for table in ("broker_passkeys", "broker_passkey_records", "broker_admins", "broker_bootstrap_state"):
        store.connection.execute(f"DELETE FROM {table}")
    enrollment_id, _ = begin_enrollment(client)
    first = client.get(f"/v1/broker/enrollments/{enrollment_id}/options").json()
    assert [item["id"] for item in link.pop("excludeCredentials")] == [b64encode(authenticator.credential_id)]
    assert first.pop("excludeCredentials") == []
    for options in (link, first):
        # Milliseconds: the lifetime of the challenge, not the 60 seconds of the library.
        assert options["timeout"] == 300_000
        assert options["authenticatorSelection"] == {
            "residentKey": "preferred", "requireResidentKey": False, "userVerification": "required"
        }
        assert options["attestation"] == "none"
        assert [item["alg"] for item in options["pubKeyCredParams"]] == [int(alg) for alg in PASSKEY_ALGORITHMS]
        for name in ("challenge", "user"):
            assert options.pop(name)
    assert link == first


# -- The script of the page, in Node.js ------------------------------------

# CI always runs these tests: a runner without Node.js must fail there.
needs_node = pytest.mark.skipif(
    shutil.which("node") is None and not os.environ.get("CI"), reason="Node.js is not installed"
)
READY = "Ready to register a passkey."
INCOMPLETE = "The link is not complete, or the page was loaded again. Open the complete link."
DEAD_LINK = (
    "This link cannot be used. It is used, expired, replaced or incomplete. A new link is necessary. If you did not "
    "use this link, another person possibly did. Tell the person who gave it to you."
)
NEUTRAL = (
    "Passkey registration could not be confirmed. Try again. If the link cannot be used then, a new link is necessary."
)
OTHER_AUTHENTICATOR = (
    "Passkey registration was not completed (NotAllowedError). It was cancelled, or the time ran out. "
    "Try again. If it fails again, use another authenticator."
)
SETTING = "PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS"
CANCELLED = "It was cancelled, or the time ran out. Try again. "
UNSUPPORTED = "The authenticator supports none of the offered algorithms. Use another one"
MAY_NOT = (
    "If it fails again: The authenticator may not support the permitted algorithms. Use another one, or ask the "
    f"admin who invited you about the setting {SETTING}."
)
EXISTING = "The authenticator already has a passkey for this broker. Use another authenticator."
OTHER = "Try again. If it fails again, use another authenticator."

_HARNESS = """
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const elements = {state: {textContent: ''}, code: {textContent: ''}, register: {}};
const document = {getElementById: name => elements[name]};
const shown = [], calls = [];
const location = {hash: input.hash, pathname: '/v1/broker/register', reload: () => calls.push('reload')};
const history = {replaceState: (data, title, url) => { calls.push(`address ${url}`); location.hash = ''; }};
const window = {};
const fetch = async (url, request) => {
  calls.push(`${request.method} ${url} ${JSON.parse(request.body).token}`);
  const reply = input.replies.shift();
  if (!reply) throw new TypeError('Failed to fetch');
  return new Response(reply.body, {status: reply.status});
};
const buffer = new Uint8Array([1]).buffer;
const navigator = {credentials: {create: async () => {
  calls.push(elements.register.disabled ? 'create' : 'create with an active button');
  // `true` is the usual refusal. A text is the name of another browser error.
  const failure = input.create_fails === true ? 'NotAllowedError' : input.create_fails;
  if (failure) throw new DOMException('', failure);
  return {id: 'AQ', rawId: buffer, type: 'public-key', response: {attestationObject: buffer, clientDataJSON: buffer}};
}}};
const names = ['document', 'location', 'history', 'window', 'navigator', 'fetch'];
new Function(...names, input.script)(document, location, history, window, navigator, fetch);
const show = () => shown.push([elements.state.textContent, elements.code.textContent, elements.register.disabled]);
(async () => {
  show();
  for (let click = 0; click < input.clicks; click++) { await elements.register.onclick(); show(); }
  if (input.other_link) window.onhashchange();
  console.log(JSON.stringify([shown, calls]));
})();
"""


def _run(client, *replies, clicks=1, token="demo-token", **options) -> tuple[list, list[str]]:
    """Return the text, the code and the state of the button after each click, and the calls of the script."""
    script = client.get(PAGE).text.partition("<script")[2].partition(">")[2].partition("</script>")[0]
    assert script
    replies = [reply and {"status": reply.status_code, "body": reply.text} for reply in replies]
    data = {"script": script, "hash": f"#{token}" if token else "", "replies": replies, "clicks": clicks, **options}
    result = subprocess.run(
        ["node", "-e", _HARNESS], input=json.dumps(data), capture_output=True, text=True, timeout=30, check=True
    )
    shown, calls = json.loads(result.stdout)
    return shown, calls


@needs_node
def test_page_shows_the_code_and_removes_the_token_from_the_address(broker) -> None:  # noqa: F811
    store, client = broker
    token = _link(store).token
    options = client.post(OPTIONS, json={"token": token})
    done = client.post(COMPLETE, json=_begin(client, token))
    (ready, end), calls = _run(client, options, done, token=token)
    assert ready == [READY, "", False]
    assert end[0].startswith("Passkey registered. It cannot sign in or approve yet. Give this comparison code to")
    # The button stays disabled, so another click cannot replace the text.
    assert end[1:] == [_grouped(done.json()["comparison_code"]), True]
    # The token is only in the bodies.
    assert calls == [f"address {PAGE}", f"POST {OPTIONS} {token}", "create", f"POST {COMPLETE} {token}"]


@needs_node
def test_page_can_try_again_after_a_failure(broker) -> None:  # noqa: F811
    store, client = broker
    options = client.post(OPTIONS, json={"token": _link(store).token})
    shown, calls = _run(client, options, options, clicks=2, create_fails="NotAllowedError")
    assert shown[1:] == [[OTHER_AUTHENTICATOR, "", False]] * 2
    assert calls[1:] == [f"POST {OPTIONS} demo-token", "create"] * 2
    # A lost reply, then a link that this page or another person used.
    dead = client.post(OPTIONS, json={"token": "unknown"})
    shown, _ = _run(client, options, None, dead, clicks=2)
    assert shown[1:] == [[NEUTRAL, "", False], [DEAD_LINK, "", False]]
    # The link can also end while the authenticator waits for the person.
    assert _run(client, options, dead)[0][1] == [DEAD_LINK, "", False]


@needs_node
@pytest.mark.parametrize(
    ("name", "invitation", "advice"),
    [
        ("NotAllowedError", True, f"{CANCELLED}{MAY_NOT}"),
        ("AbortError", False, f"{CANCELLED}If it fails again, use another authenticator."),
        ("InvalidStateError", True, EXISTING),
        ("InvalidStateError", False, EXISTING),
        ("NotSupportedError", True, f"{UNSUPPORTED}, or ask the admin who invited you about the setting {SETTING}."),
        ("NotSupportedError", False, f"{UNSUPPORTED}."),
        ("SecurityError", False, OTHER),
        ("<b>Error</b>", True, f"Try again. {MAY_NOT}"),
    ],
)
def test_page_shows_the_name_of_the_browser_error_as_text(broker, name, invitation, advice) -> None:  # noqa: F811
    store, client = broker
    options = client.post(OPTIONS, json={"token": _link(store).token})
    assert options.status_code == 200
    if invitation:  # Only the mark in the options tells the page that the link is an invitation.
        options = httpx.Response(200, json=options.json() | {"invitation": True})
    shown, _ = _run(client, options, create_fails=name)
    assert shown[1] == [f"Passkey registration was not completed ({name}). {advice}", "", False]


@needs_node
def test_page_shows_the_reason_of_another_refusal(broker) -> None:  # noqa: F811
    store, client = broker
    token = _link(store).token
    options = client.post(OPTIONS, json={"token": token})
    refused = client.post(COMPLETE, json={"token": token, "credential": {}})
    assert _run(client, options, refused)[0][1] == [
        "Passkey not registered: credential client data is invalid.", "", False
    ]


@needs_node
def test_page_without_a_token_does_nothing_and_loads_a_new_link(broker) -> None:  # noqa: F811
    client = broker[1]
    shown, calls = _run(client, clicks=0, token="", other_link=True)
    assert (shown, calls) == ([[INCOMPLETE, "", True]], [f"address {PAGE}", "reload"])

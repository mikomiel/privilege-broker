"""The text that the enrollment page shows for each result, from its own script in Node.js."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from html.parser import HTMLParser

import pytest
from test_pve_webauthn import BOOTSTRAP, SoftwareAuthenticator, begin_enrollment, service  # noqa: F401

# CI always runs these tests: a runner without Node.js must fail there.
pytestmark = pytest.mark.skipif(
    shutil.which("node") is None and not os.environ.get("CI"), reason="Node.js is not installed"
)

DEAD_LINK = "This enrollment link cannot be used: enrollment is not pending. Start a new enrollment."
CLOSED = (
    "The first enrollment of this broker is closed. A new one is not possible. "
    "If a passkey is enrolled, sign in with it."
)
OTHER_AUTHENTICATOR = (
    "Passkey enrollment was not completed (NotAllowedError). It was cancelled, or the time ran out. "
    "Try again. If it fails again, use another authenticator."
)
ADVICE = {
    "AbortError": "It was cancelled, or the time ran out. Try again. If it fails again, use another authenticator.",
    "InvalidStateError": "The authenticator already has a passkey for this broker. Use another authenticator.",
    "NotSupportedError": "The authenticator supports none of the offered algorithms. Use another authenticator.",
    "SecurityError": "Try again. If it fails again, use another authenticator.",
    "<b>Error</b>": "Try again. If it fails again, use another authenticator.",
}
NEUTRAL = "Passkey enrollment could not be confirmed. Try again."
STORED = {"status": 200, "body": '{"status": "enrolled", "operator": "operator-demo"}'}
UNUSABLE_REPLIES = {
    "lost connection": None,
    "proxy error": {"status": 502, "body": "<html>Bad Gateway</html>"},
    "no text as reason": {"status": 422, "body": '{"detail": [{"msg": "demo"}]}'},
}

_HARNESS = """
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const elements = {state: {textContent: ''}, enroll: {disabled: true}};
const document = {body: {dataset: {enrollmentId: '"demo-id"'}}, getElementById: name => elements[name]};
const calls = [];
const fetch = async url => {
  const name = url.split('/').pop();
  calls.push(name);
  if (!input[name]) throw new TypeError('Failed to fetch');
  return new Response(input[name].body, {status: input[name].status});
};
const buffer = new Uint8Array([1]).buffer;
const navigator = {credentials: {create: async () => {
  calls.push(elements.enroll.disabled ? 'create' : 'create with an active button');
  if (input.create_fails) throw new DOMException('', input.create_fails);
  return {id: 'AQ', rawId: buffer, type: 'public-key', response: {attestationObject: buffer, clientDataJSON: buffer}};
}}};
new Function('document', 'navigator', 'fetch', input.script)(document, navigator, fetch);
const atStart = elements.enroll.disabled;
elements.enroll.onclick().then(() => console.log(JSON.stringify(
  [elements.state.textContent, calls, [atStart, elements.enroll.disabled]])));
"""


class _Script(HTMLParser):
    """The text of the only script of a page."""

    def __init__(self, page: str) -> None:
        super().__init__()
        self.text = ""
        self.feed(page)

    def handle_data(self, data: str) -> None:
        if self.cdata_elem == "script":
            self.text += data


def _reply(response) -> dict:
    return {"status": response.status_code, "body": response.text}


def _click(client, *, options, complete=None, create_fails="") -> tuple[str, list[str]]:
    """Return the text after a click on the button, and the calls that the script made."""
    return _press(client, options=options, complete=complete, create_fails=create_fails)[:2]


def _press(client, *, options, complete=None, create_fails="") -> tuple[str, list[str], list[bool]]:
    """Also return whether the button is disabled at the start and after the click."""
    page = client.get("/v1/broker/enroll/demo-id").text
    data = {"script": _Script(page).text, "options": options, "complete": complete, "create_fails": create_fails}
    result = subprocess.run(
        ["node", "-e", _HARNESS], input=json.dumps(data), capture_output=True, text=True, timeout=30, check=True
    )
    text, calls, disabled = json.loads(result.stdout)
    return text, calls, disabled


@pytest.fixture
def opened(service):  # noqa: F811
    """A client, its store, a pending enrollment and the real reply with the options."""
    client, store = service
    enrollment_id, _ = begin_enrollment(client)
    return client, store, enrollment_id, _reply(client.get(f"/v1/broker/enrollments/{enrollment_id}/options"))


def test_stored_passkey_is_reported(opened) -> None:
    client, _, _, options = opened
    assert _click(client, options=options, complete=STORED) == ("Passkey enrolled.", ["options", "create", "complete"])


@pytest.mark.parametrize(
    ("state", "text"), [("expired", DEAD_LINK), ("replaced", DEAD_LINK), ("used", CLOSED), ("closed", CLOSED)]
)
def test_dead_link_asks_for_a_new_enrollment_only_if_it_can_help(opened, state, text) -> None:
    client, store, enrollment_id, options = opened
    if state == "expired":
        store.connection.execute("UPDATE broker_registrations SET expires_at = 1")
    elif state == "replaced":
        begin_enrollment(client)
    elif state == "closed":
        assert store.consume_bootstrap(BOOTSTRAP)
    else:
        challenge = json.loads(options["body"])["challenge"]
        credential = SoftwareAuthenticator().credential(challenge, registration=True, count=0)
        url = f"/v1/broker/enrollments/{enrollment_id}/complete"
        assert client.post(url, json={"credential": credential}).status_code == 200
    refused = _reply(client.get(f"/v1/broker/enrollments/{enrollment_id}/options"))
    assert refused["status"] == 409
    assert _click(client, options=refused) == (text, ["options"])
    # The link can also expire while the authenticator waits for the person.
    assert _click(client, options=options, complete=refused) == (text, ["options", "create", "complete"])


def test_failed_authenticator_gets_the_advice_to_use_another_one(opened) -> None:
    client, _, _, options = opened
    assert _click(client, options=options, create_fails="NotAllowedError") == (
        OTHER_AUTHENTICATOR,
        ["options", "create"],
    )


@pytest.mark.parametrize("name", ADVICE)
def test_failed_ceremony_shows_the_name_of_the_browser_error_as_text(opened, name) -> None:
    client, _, _, options = opened
    text, _ = _click(client, options=options, create_fails=name)
    assert text == f"Passkey enrollment was not completed ({name}). {ADVICE[name]}"


def test_button_is_disabled_after_success_and_active_again_after_a_failure(opened) -> None:
    client, _, _, options = opened
    assert _press(client, options=options, complete=STORED)[2] == [False, True]
    refused = {"status": 409, "body": '{"detail": "enrollment is not pending"}'}
    for failure in (
        {"options": refused},
        {"options": None},
        {"options": options, "create_fails": "NotAllowedError"},
        {"options": options, "complete": refused},
        {"options": options},
    ):
        assert _press(client, **failure)[2] == [False, False]


def test_refused_passkey_shows_the_reason_of_the_server(opened) -> None:
    client, _, enrollment_id, options = opened
    refused = client.post(f"/v1/broker/enrollments/{enrollment_id}/complete", json={"credential": {}})
    assert refused.json()["code"] == "passkey_refused"
    text, _ = _click(client, options=options, complete=_reply(refused))
    assert text == "Passkey not enrolled: credential client data is invalid."


def test_closed_bootstrap_does_not_advise_a_new_enrollment(opened) -> None:
    client, store, enrollment_id, options = opened
    assert store.consume_bootstrap(BOOTSTRAP)
    credential = SoftwareAuthenticator().credential(
        json.loads(options["body"])["challenge"], registration=True, count=0
    )
    refused = client.post(f"/v1/broker/enrollments/{enrollment_id}/complete", json={"credential": credential})
    assert refused.json()["code"] == "request_state_conflict"
    text, _ = _click(client, options=options, complete=_reply(refused))
    assert text == CLOSED


@pytest.mark.parametrize("reply", UNUSABLE_REPLIES.values(), ids=UNUSABLE_REPLIES)
def test_other_failure_gets_a_neutral_text(opened, reply) -> None:
    client, _, _, options = opened
    assert _click(client, options=reply) == (NEUTRAL, ["options"])
    assert _click(client, options=options, complete=reply) == (NEUTRAL, ["options", "create", "complete"])

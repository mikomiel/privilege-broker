"""Sign-in and the approval of each provider use one ceremony, each for its own purpose."""

from __future__ import annotations

import json
import time

import pytest
from test_operator_ui import (
    API_PREFIX,
    ORIGIN,
    PASSKEY_ID,
    PVE_REQ,
    UNIFI_OP,
    _create_unifi_create,
    _make_app,
    _ssh_pubkey,
)

from privilege_broker.core.canonical import b64encode
from privilege_broker.core.ceremony import Purpose
from privilege_broker.ui import operator

MISSING = "challenge is expired or missing"
FAILED = "passkey assertion verification failed"
SIGN_IN = "/v1/operator/session"
#: An identity change has no route yet.
WITH_ROUTE = [purpose for purpose in Purpose if purpose not in (Purpose.IDENTITY_CHANGE, Purpose.REGISTRATION)]


@pytest.fixture
def broker(tmp_path):
    store, client = _make_app(tmp_path)
    client.headers.update(UNIFI_OP | {"origin": ORIGIN})
    yield store, client
    store.close()


def _url(client, purpose: Purpose) -> str:
    """Return the route that decides, with a new pending request for an approval."""
    if purpose is Purpose.SIGN_IN:
        return SIGN_IN
    if purpose is Purpose.UNIFI_APPROVAL:
        return f"{API_PREFIX}/{_create_unifi_create(client)}/approval"
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": _ssh_pubkey()}
    created = client.post("/v1/broker/requests", headers=PVE_REQ, json=body)
    return f"/v1/broker/requests/{created.json()['request_id']}/approval"


def _start(store, client, url: str) -> tuple[str, str]:
    """Return the ID and the challenge of a new ceremony."""
    if url == SIGN_IN:
        answer = client.post(f"{url}/options").json()
        return answer["challenge_id"], answer["options"]["challenge"]
    challenge = client.get(f"{url}/options").json()["challenge"]
    row = store.connection.execute("SELECT ceremony_id FROM broker_ceremonies ORDER BY sequence DESC").fetchone()
    return row["ceremony_id"], challenge


def _send(client, url: str, ceremony: tuple[str, str], *, signed: str | None = None):
    ceremony_id, challenge = ceremony
    client_data = b64encode(json.dumps({"challenge": challenge}).encode())
    credential = {"id": PASSKEY_ID, "challenge": signed or challenge, "response": {"clientDataJSON": client_data}}
    body = {"credential": credential} | ({"challenge_id": ceremony_id} if url == SIGN_IN else {})
    answer = client.post(url, json=body)
    return answer.status_code, answer.json().get("detail")


def _refusals(store) -> list[str]:
    query = "SELECT summary FROM broker_audit_events WHERE event = 'passkey_ceremony_refused'"
    return [row["summary"] for row in store.connection.execute(query)]


@pytest.mark.parametrize("used", WITH_ROUTE)
@pytest.mark.parametrize("begun", WITH_ROUTE)
def test_challenge_decides_only_on_its_own_route(broker, begun, used) -> None:
    store, client = broker
    own, other = _url(client, begun), _url(client, used)
    ceremony = _start(store, client, own)
    if used != begun:
        assert _send(client, other, ceremony) == (409, MISSING)
        assert store.list_passkeys()[0].sign_count == 1
        assert not client.cookies
    assert _send(client, own, ceremony) == (200, None)
    assert _refusals(store) == []


@pytest.mark.parametrize("purpose", WITH_ROUTE)
def test_failed_attempt_uses_up_the_challenge_and_a_new_one_works(broker, purpose) -> None:
    store, client = broker
    url = _url(client, purpose)
    ceremony = _start(store, client, url)
    assert _send(client, url, ceremony, signed="other") == (409, FAILED)
    assert _send(client, url, ceremony) == (409, MISSING)
    assert store.list_passkeys()[0].sign_count == 1
    assert _refusals(store) == [f"{purpose}: {FAILED}"]
    assert _send(client, url, _start(store, client, url)) == (200, None)


@pytest.mark.parametrize(
    ("purpose", "seconds"),
    [
        (Purpose.SIGN_IN, operator.OPERATOR_CHALLENGE_TTL_SECONDS),
        (Purpose.PVE_APPROVAL, 300),
        (Purpose.UNIFI_APPROVAL, 300),
    ],
)
def test_expired_challenge_is_refused(broker, monkeypatch, purpose, seconds) -> None:
    store, client = broker
    now = int(time.time())
    clock = [now]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    url = _url(client, purpose)
    ceremony = _start(store, client, url)
    clock[0] = now + seconds + 1
    assert _send(client, url, ceremony) == (409, MISSING)
    assert _refusals(store) == [f"{purpose}: {MISSING}"]
    assert not client.cookies


def test_sign_in_has_its_own_limit_of_open_challenges(broker, monkeypatch) -> None:
    store, client = broker
    monkeypatch.setattr(operator, "_MAX_ACTIVE_CHALLENGES", 2)
    approval = _url(client, Purpose.UNIFI_APPROVAL)
    waiting = _start(store, client, approval)
    first, second, third = (_start(store, client, SIGN_IN) for _ in range(3))
    assert _send(client, SIGN_IN, first) == (409, MISSING)
    assert _send(client, SIGN_IN, second) == _send(client, SIGN_IN, third) == (200, None)
    assert _send(client, approval, waiting) == (200, None)

"""The approval link, the deadline and the poll interval in the replies to an agent."""

from __future__ import annotations

import time
from contextlib import closing
from functools import partial
from types import SimpleNamespace

import pytest
from test_operator_ui import ORIGIN, PVE_REQ, _make_app, _ssh_pubkey
from test_unifi import OPERATOR, REQUESTER, WORKER, app_at, approve, proposal

from privilege_broker import unifi
from privilege_broker.core.limits import MAX_PENDING_REQUESTS_PER_IDENTITY
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.service import create_broker_app

PVE = "/v1/broker/requests"
FIELDS = ("status", "expires_at", "poll_after_seconds")
NOW = 1_000_000


@pytest.fixture
def clock(monkeypatch):
    value = [NOW]
    monkeypatch.setattr(time, "time", lambda: value[0])
    return value


@pytest.fixture
def pve(tmp_path, clock):
    store, client = _make_app(tmp_path)
    with closing(store):
        yield store, client


@pytest.fixture
def firewall(tmp_path, clock):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    with closing(store):
        yield store, client


def _create_pve(client) -> dict:
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": _ssh_pubkey()}
    return client.post(PVE, headers=PVE_REQ, json=body).json()


def _create_unifi(client) -> dict:
    return client.post(unifi.API_PREFIX, headers=REQUESTER, json=proposal()).json()


def _read(client, url: str, headers: dict) -> tuple:
    reply = client.get(url, headers=headers)
    assert reply.status_code == 200
    return tuple(reply.json()[name] for name in FIELDS)


def test_pve_create_reply(pve):
    created = _create_pve(pve[1])
    assert set(created) == {
        "request_id", "status", "expires_at", "digest", "ssh_fingerprint", "approval_url", "poll_after_seconds",
    }
    assert created["approval_url"] == f"{ORIGIN}{PVE}/{created['request_id']}/approval"
    assert (created["expires_at"], created["poll_after_seconds"]) == (NOW + 300, 5)


def test_unifi_create_reply(firewall):
    created = _create_unifi(firewall[1])
    assert set(created) == {"request_id", "status", "approval_url", "expires_at", "poll_after_seconds"}
    assert created["approval_url"].endswith(f"{unifi.API_PREFIX}/{created['request_id']}/approval")
    assert (created["expires_at"], created["poll_after_seconds"]) == (NOW + 300, 5)


@pytest.mark.parametrize("provider", ["pve", "unifi"])
def test_the_link_equals_the_link_in_the_notification(tmp_path, monkeypatch, provider):
    sent = []
    notifier = SimpleNamespace(send=sent.append, backend="discord")
    with_notifier = partial(create_broker_app, notifier=notifier)
    monkeypatch.setattr("test_operator_ui.create_broker_app", with_notifier)
    monkeypatch.setattr("test_unifi.create_broker_app", with_notifier)
    if provider == "pve":
        store, client = _make_app(tmp_path)
        created = _create_pve(client)
    else:
        store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
        created = _create_unifi(client)
    store.close()
    (content,) = sent
    assert created["approval_url"] in content.split()


@pytest.mark.parametrize(
    ("columns", "expected"),
    [
        ({}, ("pending", NOW + 300, 5)),
        ({"status": "approved"}, ("approved", NOW + 300, 5)),
        ({"status": "approved", "certificate_fetched": 1}, ("approved", NOW + 300, None)),
        ({"status": "denied"}, ("denied", NOW + 300, None)),
        ({"status": "cancelled"}, ("cancelled", NOW + 300, None)),
        ({"expires_at": NOW - 1}, ("expired", NOW - 1, None)),
        ({"status": "approved", "expires_at": NOW - 1}, ("expired", NOW - 1, None)),
    ],
)
def test_pve_status(pve, columns, expected):
    store, client = pve
    url = f"{PVE}/{_create_pve(client)['request_id']}"
    for column, value in columns.items():
        store.connection.execute(f"UPDATE broker_requests SET {column} = ?", (value,))
    assert _read(client, url, PVE_REQ) == expected


def test_unifi_status_from_creation_to_the_result(firewall, clock):
    _, client = firewall
    done, lost = (f"{unifi.API_PREFIX}/{_create_unifi(client)['request_id']}" for _ in range(2))
    assert _read(client, done, REQUESTER) == ("pending", NOW + 300, 5)
    for url in (done, lost):
        assert client.post(f"{url}/approval", json=approve(client, url), headers=OPERATOR).status_code == 200
    assert _read(client, done, REQUESTER) == ("approved", NOW + 90, 5)
    clock[0] += 10
    for url in (done, lost):
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
    assert _read(client, done, REQUESTER) == ("approved", NOW + 100, 15)
    result = client.post(f"{done}/result", json={"state": "succeeded", "code": "UNIFI_VERIFIED"}, headers=WORKER)
    assert not {"expires_at", "poll_after_seconds"} & result.json().keys()
    assert _read(client, done, REQUESTER) == ("approved", NOW + 100, None)
    clock[0] = NOW + 100
    assert client.get(lost, headers=REQUESTER).json()["execution_state"] == "uncertain"
    assert _read(client, lost, REQUESTER) == ("approved", NOW + 100, None)


@pytest.mark.parametrize("late", [False, True], ids=["in time", "after uncertain"])
@pytest.mark.parametrize("state", ["succeeded", "failed", "refused", "uncertain"])
def test_unifi_status_with_each_result(firewall, clock, state, late):
    _, client = firewall
    url = f"{unifi.API_PREFIX}/{_create_unifi(client)['request_id']}"
    assert client.post(f"{url}/approval", json=approve(client, url), headers=OPERATOR).status_code == 200
    assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
    if late:
        clock[0] += 3600
        assert client.get(url, headers=REQUESTER).json()["execution_state"] == "uncertain"
    result = client.post(f"{url}/result", json={"state": state, "code": "UNIFI_DEMO"}, headers=WORKER)
    assert result.status_code == 200
    assert client.get(url, headers=REQUESTER).json()["execution_state"] == state
    assert _read(client, url, REQUESTER) == ("approved", NOW + 90, None)


@pytest.mark.parametrize("status", ["denied", "expired", "expired_unused"])
def test_unifi_status_of_a_request_that_ended(firewall, clock, status):
    _, client = firewall
    url = f"{unifi.API_PREFIX}/{_create_unifi(client)['request_id']}"
    if status == "denied":
        assert client.post(f"{url}/denial", headers=OPERATOR).status_code == 200
    elif status == "expired_unused":
        assert client.post(f"{url}/approval", json=approve(client, url), headers=OPERATOR).status_code == 200
    clock[0] += 0 if status == "denied" else 300
    deadline = NOW + (90 if status == "expired_unused" else 300)
    assert _read(client, url, REQUESTER) == (status.removesuffix("_unused"), deadline, None)


@pytest.mark.parametrize("provider", ["pve", "firewall"])
def test_the_interval_stays_below_the_status_limit(request, provider):
    """An agent and a worker with one identity follow the largest number of pending requests."""
    _, client = request.getfixturevalue(provider)
    create, prefix, headers = (
        (_create_pve, PVE, PVE_REQ) if provider == "pve" else (_create_unifi, unifi.API_PREFIX, REQUESTER)
    )
    urls = [f"{prefix}/{create(client)['request_id']}" for _ in range(MAX_PENDING_REQUESTS_PER_IDENTITY)]
    interval = client.get(urls[0], headers=headers).json()["poll_after_seconds"]
    calls = [client.get(url, headers=headers) for url in urls * 2 for _ in range(60 // interval)]
    assert {reply.status_code for reply in calls} == {200}

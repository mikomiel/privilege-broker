"""A UniFi create call that a client repeats with the same Idempotency-Key."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import partial
from types import SimpleNamespace

import pytest
from test_unifi import (
    OPERATOR,
    OTHER,
    REQUESTER,
    WORKER,
    app_at,
    approve,
    headers,
    proposal,
    reorder_proposal,
)

from privilege_broker.core.codes import Code
from privilege_broker.core.identity import TrustedProxyMtlsExtractor, VerifiedClient
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.service import create_broker_app
from privilege_broker.unifi import API_PREFIX

NOW = 1_000_000
UUID = "a0000000-0000-4000-8000-00000000000a"
OTHER_UUID = "a0000000-0000-4000-8000-00000000000b"
CONFLICT = "the idempotency key belongs to a request with different input"
NOT_VALID = "Idempotency-Key must be one UUID"
OUTSIDE = "firewall zone pair is outside the broker policy"
RETENTION = 30 * 86400


@pytest.fixture
def clock(monkeypatch):
    value = [NOW]
    monkeypatch.setattr(time, "time", lambda: value[0])
    return value


@pytest.fixture
def sent(monkeypatch):
    messages = []
    notifier = SimpleNamespace(send=messages.append)
    monkeypatch.setattr("test_unifi.create_broker_app", partial(create_broker_app, notifier=notifier))
    return messages


@pytest.fixture
def broker(tmp_path, clock, sent):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    with closing(store):
        yield store, client


def _create(client, key=UUID, identity=REQUESTER, **changes):
    extra = {} if key is None else {"Idempotency-Key": key}
    return client.post(API_PREFIX, headers=identity | extra, json=proposal() | changes)


def _check(response, status: int, detail: str, code: Code) -> None:
    assert (response.status_code, response.json()) == (status, {"detail": detail, "code": code})


def _dump(store) -> list[str]:
    return [*store.connection.iterdump()]


def _count(store) -> int:
    return store.connection.execute("SELECT count(*) FROM unifi_broker_requests").fetchone()[0]


def test_a_repeated_call_returns_the_first_request_and_changes_nothing(broker, clock, sent):
    store, client = broker
    first = _create(client)
    before = _dump(store)
    clock[0] += 100
    again = _create(client, UUID.upper())
    assert (first.status_code, again.status_code) == (201, 200)
    assert again.json() == first.json()
    assert first.json()["expires_at"] == NOW + 300
    assert _dump(store) == before
    assert len(sent) == 1


@pytest.mark.parametrize("body", [proposal() | {"reason": "other"}, reorder_proposal(), proposal("update")])
def test_a_different_proposal_is_a_conflict(broker, sent, body):
    store, client = broker
    _create(client)
    before = _dump(store)
    reply = client.post(API_PREFIX, headers=REQUESTER | {"Idempotency-Key": UUID}, json=body)
    _check(reply, 409, CONFLICT, Code.IDEMPOTENCY_CONFLICT)
    assert _dump(store) == before
    assert len(sent) == 1


def test_another_source_address_is_a_conflict(broker, monkeypatch):
    """The policy binds one address to an identity, so only a changed policy gives another one."""
    store, client = broker
    _create(client)
    before = _dump(store)
    moved = VerifiedClient(identity="agent-example", source_ip="192.0.2.20")
    monkeypatch.setattr(TrustedProxyMtlsExtractor, "extract", lambda self, request: moved)
    _check(_create(client, identity=headers(*vars(moved).values())), 409, CONFLICT, Code.IDEMPOTENCY_CONFLICT)
    assert _dump(store) == before


def test_another_identity_gets_its_own_request(broker):
    store, client = broker
    first, other = _create(client), _create(client, identity=OTHER, reason="other")
    assert (first.status_code, other.status_code) == (201, 201)
    assert first.json()["request_id"] != other.json()["request_id"]
    assert _count(store) == 2


def test_a_client_without_a_key_gets_a_new_request_each_time(broker, sent):
    store, client = broker
    assert [_create(client, None).status_code for _ in range(2)] == [201, 201]
    assert _count(store) == len(sent) == 2


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ("denied", ("denied", NOW + 300, None)),
        ("expired", ("expired", NOW + 300, None)),
        ("approved", ("approved", NOW + 90, 5)),
        ("claimed", ("approved", NOW + 90, 15)),
    ],
)
def test_a_repeated_call_shows_the_present_status(broker, clock, sent, state, expected):
    store, client = broker
    request_id = _create(client).json()["request_id"]
    url = f"{API_PREFIX}/{request_id}"
    if state == "denied":
        assert client.post(f"{url}/denial", headers=OPERATOR).status_code == 200
    elif state == "expired":
        clock[0] += 300
    else:
        assert client.post(f"{url}/approval", json=approve(client, url), headers=OPERATOR).status_code == 200
    if state == "claimed":
        assert client.post(f"{url}/claim", headers=WORKER).status_code == 200
    again = _create(client)
    reply = again.json()
    assert (again.status_code, reply["request_id"]) == (200, request_id)
    assert (reply["status"], reply["expires_at"], reply["poll_after_seconds"]) == expected
    assert _count(store) == len(sent) == 1


def test_a_full_pending_limit_stops_only_a_new_request(broker, monkeypatch):
    _, client = broker
    monkeypatch.setattr("privilege_broker.unifi.MAX_PENDING_REQUESTS_PER_IDENTITY", 1)
    first = _create(client)
    again = _create(client)
    assert (again.status_code, again.json()) == (200, first.json())
    refused = _create(client, OTHER_UUID)
    assert (refused.status_code, refused.json()["code"]) == (429, Code.PENDING_LIMIT_REACHED)


def test_a_changed_policy_stops_only_a_new_request(broker, tmp_path):
    store, client = broker
    first = _create(client)
    target = proposal()["target"] | {"site_id": "a0000000-0000-4000-8000-000000000099"}
    second, changed = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate(), targets=[target])
    with closing(second):
        again = _create(changed)
        assert (again.status_code, again.json()["request_id"]) == (200, first.json()["request_id"])
        _check(_create(changed, OTHER_UUID), 403, OUTSIDE, Code.POLICY_REFUSED)
    assert _count(store) == 1


def test_a_key_lives_as_long_as_its_request(broker, clock):
    store, client = broker
    first = _create(client).json()["request_id"]
    clock[0] += 300 + RETENTION
    # The repeated call does not run the retention, so it still finds the request.
    assert _create(client).json()["request_id"] == first
    assert client.get("/v1/unifi/work", headers=WORKER).status_code == 200
    assert _count(store) == 0
    again = _create(client)
    assert (again.status_code, again.json()["status"]) == (201, "pending")
    assert again.json()["request_id"] != first


@pytest.mark.parametrize("keys", [["text"], [UUID, UUID]])
def test_a_key_that_is_not_one_uuid_is_refused(broker, sent, keys):
    store, client = broker
    sent_headers = [*REQUESTER.items(), *(("Idempotency-Key", key) for key in keys)]
    reply = client.post(API_PREFIX, headers=sent_headers, json=proposal())
    _check(reply, 422, NOT_VALID, Code.INVALID_REQUEST)
    assert _count(store) == len(sent) == 0


def test_each_call_counts_against_the_route_limit(broker):
    _, client = broker
    assert 429 not in {_create(client).status_code for _ in range(60)}
    assert _create(client).json()["code"] == Code.RATE_LIMITED


def test_two_processes_with_the_same_key_make_one_request(broker, tmp_path, sent):
    store, client = broker
    second, other_client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    with closing(second), ThreadPoolExecutor(2) as pool:
        replies = [*pool.map(_create, [client, other_client])]
    assert sorted(reply.status_code for reply in replies) == [200, 201]
    assert len({reply.json()["request_id"] for reply in replies}) == 1
    assert _count(store) == len(sent) == 1

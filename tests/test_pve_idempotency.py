"""A PVE create call that a client repeats with the same Idempotency-Key."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from types import SimpleNamespace

import pytest
from test_operator_ui import PVE_REQ, _ssh_pubkey
from test_pve_refusals import BASE, KEY, _app, _check

from privilege_broker.core.codes import Code
from privilege_broker.pve.authorization import VerifiedClient
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore

NOW = 1_000_000
UUID = "a0000000-0000-4000-8000-00000000000a"
SOURCE = "x-pve-broker-mtls-source-ip"
IDENTITY = "x-pve-broker-mtls-identity"
CONFLICT = "the idempotency key belongs to a request with different input"
NOT_VALID = "Idempotency-Key must be one UUID"


class _Extractor:
    def extract(self, request) -> VerifiedClient:
        return VerifiedClient(identity=request.headers[IDENTITY], source_ip=request.headers[SOURCE])


@pytest.fixture
def clock(monkeypatch):
    value = [NOW]
    monkeypatch.setattr(time, "time", lambda: value[0])
    return value


@pytest.fixture
def broker(tmp_path, monkeypatch, clock):
    monkeypatch.setattr("test_pve_refusals._PveExtractor", _Extractor)
    sent = []
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as store:
        yield store, _app(store, notifier=SimpleNamespace(send=sent.append, backend="discord")), sent


def _create(client, key=UUID, headers=None, **changes):
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": KEY}
    sent = PVE_REQ | (headers or {}) | ({} if key is None else {"Idempotency-Key": key})
    return client.post(BASE, headers=sent, json=body | changes)


def _dump(store) -> list[str]:
    return [*store.connection.iterdump()]


def _count(store) -> int:
    return store.connection.execute("SELECT count(*) FROM broker_requests").fetchone()[0]


def test_a_repeated_call_returns_the_first_request_and_changes_nothing(broker, clock):
    store, client, sent = broker
    first = _create(client)
    before = _dump(store)
    clock[0] += 100
    # The stored values are normalized, so these spellings are the same input.
    again = _create(client, UUID.upper(), reason=" r ", requester="demo ", ssh_public_key=f"{KEY} comment")
    assert (first.status_code, again.status_code) == (201, 200)
    assert again.json() == first.json()
    assert first.json()["expires_at"] == NOW + 300
    assert _dump(store) == before
    assert len(sent) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"action": "ct.start"},
        {"ct_id": 9002},
        {"reason": "other"},
        {"requester": "other"},
        {"self_reported_hostname": "other"},
        {"ssh_public_key": _ssh_pubkey()},
        {"headers": {SOURCE: "192.0.2.21"}},
    ],
    ids=lambda changes: next(iter(changes)),
)
def test_different_input_is_a_conflict(broker, changes):
    store, client, sent = broker
    _create(client)
    before = _dump(store)
    _check(_create(client, **changes), 409, CONFLICT, Code.IDEMPOTENCY_CONFLICT)
    assert _dump(store) == before
    assert len(sent) == 1


def test_another_identity_gets_its_own_request(broker):
    store, client, _ = broker
    first = _create(client)
    other = _create(client, headers={IDENTITY: "other-agent"}, reason="other")
    assert (first.status_code, other.status_code) == (201, 201)
    assert first.json()["request_id"] != other.json()["request_id"]
    assert _count(store) == 2


def test_a_client_without_a_key_gets_a_new_request_each_time(broker):
    store, client, sent = broker
    replies = [_create(client, None) for _ in range(2)]
    assert [reply.status_code for reply in replies] == [201, 201]
    assert _count(store) == len(sent) == 2


@pytest.mark.parametrize("status", ["approved", "denied", "cancelled", "expired"])
def test_a_repeated_call_shows_the_present_status(broker, clock, status):
    store, client, sent = broker
    request_id = _create(client).json()["request_id"]
    if status == "expired":
        clock[0] += 301
    else:
        store.connection.execute("UPDATE broker_requests SET status = ?", (status,))
    again = _create(client)
    assert again.status_code == 200
    reply = again.json()
    assert (reply["request_id"], reply["status"]) == (request_id, status)
    assert reply["expires_at"] == NOW + 300
    assert reply["poll_after_seconds"] == (5 if status == "approved" else None)
    assert _count(store) == len(sent) == 1


def test_a_full_pending_limit_stops_only_a_new_request(broker, monkeypatch):
    _, client, _ = broker
    monkeypatch.setattr("privilege_broker.pve.service.MAX_PENDING_REQUESTS_PER_IDENTITY", 1)
    first = _create(client)
    again = _create(client)
    assert (again.status_code, again.json()) == (200, first.json())
    refused = _create(client, UUID[:-1] + "b")
    assert (refused.status_code, refused.json()["code"]) == (429, Code.PENDING_LIMIT_REACHED)


def test_a_changed_policy_stops_only_a_new_request(broker):
    store, client, _ = broker
    first = _create(client)
    changed = _app(store, policy=Policy({}, 8))
    again = _create(changed)
    assert (again.status_code, again.json()) == (200, first.json())
    text = "action 'ct.reboot' on CT 9001 is not permitted by the operate policy"
    _check(_create(changed, UUID[:-1] + "b"), 409, text, Code.POLICY_REFUSED)
    assert _count(store) == 1


@pytest.mark.parametrize(
    "keys",
    [
        [""],
        ["text"],
        [UUID.replace("-", "")],
        [f"{{{UUID}}}"],
        [f"urn:uuid:{UUID}"],
        [f"{UUID}, {UUID}"],
        [UUID, UUID],
    ],
)
def test_a_key_that_is_not_one_uuid_is_refused(broker, keys):
    store, client, sent = broker
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": KEY}
    headers = [*PVE_REQ.items(), *(("Idempotency-Key", key) for key in keys)]
    _check(client.post(BASE, headers=headers, json=body), 422, NOT_VALID, Code.INVALID_REQUEST)
    assert _count(store) == len(sent) == 0


@pytest.mark.parametrize("key", [UUID, "text"])
def test_each_call_counts_against_the_route_limit(broker, key):
    _, client, _ = broker
    assert 429 not in {_create(client, key).status_code for _ in range(10)}
    assert _create(client, key).json()["code"] == Code.RATE_LIMITED


def test_two_processes_with_the_same_key_make_one_request(broker, tmp_path):
    store, _, _ = broker
    policy = Policy({"ct.reboot": frozenset({9001})}, 7)
    agent = VerifiedClient(identity="pve-agent", source_ip="192.0.2.20")

    def submit(target: BrokerStore) -> tuple[str, bool]:
        row, created = target.submit_broker_request(
            "ct.reboot", 9001, "r", "demo", "", agent, KEY, policy=policy, key=UUID
        )
        return row["request_id"], created

    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as second, ThreadPoolExecutor(2) as pool:
        # Both calls wait for the write lock before they look for the key.
        store.connection.execute("PRAGMA busy_timeout = 10000")
        second.connection.execute("PRAGMA busy_timeout = 10000")
        results = [*pool.map(submit, [store, second])]
    assert len({request_id for request_id, _ in results}) == 1
    assert sorted(created for _, created in results) == [False, True]
    assert _count(store) == 1

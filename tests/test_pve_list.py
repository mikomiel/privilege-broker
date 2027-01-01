"""The list in which a requester finds its own PVE requests again."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing

import pytest
from test_pve_idempotency import IDENTITY, NOW, SOURCE, UUID, _create, _dump, _Extractor, clock  # noqa: F401
from test_pve_pull_routes import _add, _client
from test_pve_refusals import BASE, _app

from privilege_broker.core.audit import list_events
from privilege_broker.core.codes import Code
from privilege_broker.pve import service
from privilege_broker.pve.service import BrokerStore

AGENT = {IDENTITY: "agent-demo", SOURCE: "192.0.2.10"}
OTHER_IDENTITY = AGENT | {IDENTITY: "agent-other"}
OTHER_SOURCE = AGENT | {SOURCE: "192.0.2.99"}
EXECUTOR = {IDENTITY: "pve-node-a", SOURCE: "192.0.2.21"}
ITEM = {
    "request_id", "action", "target_kind", "target_id", "execution_mode", "status", "execution_state",
    "pickup_state", "pickup_deadline", "has_result", "created_at", "expires_at",
}
#: "expired" is first, because the other reads can store an expiry.
STATUSES = ("expired", "pending", "approved", "denied")


@pytest.fixture
def broker(tmp_path, monkeypatch, clock):  # noqa: F811
    monkeypatch.setattr("test_pve_refusals._PveExtractor", _Extractor)
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as store:
        yield store, _app(store)


def _uuid(number: int) -> str:
    return f"a0000000-0000-4000-8000-{number:012x}"


def _list(client, headers=AGENT, **query) -> dict:
    reply = client.get(BASE, headers=headers, params=query)
    assert reply.status_code == 200, reply.text
    return reply.json()


def _ids(page: dict) -> list[str]:
    return [item["request_id"] for item in page["requests"]]


def test_a_requester_without_a_request_gets_an_empty_list(broker):
    assert _list(broker[1]) == {"requests": [], "next_cursor": None}


def test_the_list_has_exactly_the_requests_that_the_single_read_permits(broker):
    store, client = broker
    callers = [AGENT, OTHER_IDENTITY, OTHER_SOURCE]
    known = [_add(store, mtls_identity=who[IDENTITY], observed_source_ip=who[SOURCE]) for who in callers]
    for caller, own in zip(callers, known, strict=True):
        readable = [name for name in known if client.get(f"{BASE}/{name}", headers=caller).status_code == 200]
        assert _ids(_list(client, caller)) == readable == [own]
        # A cursor from another caller gives no access to the rows of that caller.
        assert _ids(_list(client, caller, cursor=f"{NOW + 1}.{_uuid(1)}")) == [own]


def test_an_executor_and_an_unknown_caller_get_no_list(tmp_path, clock):  # noqa: F811
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as store:
        client = _client(store)
        request_id = _add(store)
        assert _ids(_list(client)) == [request_id]
        for caller in (EXECUTOR, OTHER_SOURCE, {}):
            for query in ("", "?unknown=1"):
                reply = client.get(BASE + query, headers=caller)
                assert (reply.status_code, reply.json()["code"]) == (403, Code.ACCESS_DENIED)
                assert request_id not in reply.text


def test_the_pages_are_newest_first_without_a_gap_or_a_repeat(broker):
    store, client = broker
    # The requests 3 to 6 have the same time. The insert order is not the order of the list.
    for number in (4, 1, 6, 3, 7, 5, 2):
        _add(store, request_id=_uuid(number), created_at=NOW + {1: 0, 2: 1, 7: 3}.get(number, 2))
    expected = [_uuid(number) for number in range(7, 0, -1)]
    for limit in (1, 2, 3, 6, 7):
        page, found = _list(client, limit=limit), []
        while True:
            assert len(page["requests"]) <= limit
            found += _ids(page)
            if page["next_cursor"] is None:
                break
            assert len(page["requests"]) == limit
            page = _list(client, limit=limit, cursor=page["next_cursor"])
        assert found == expected
    # Neither a new request nor the deletion of the last one of a page moves the next page.
    cursor = _list(client, limit=3)["next_cursor"]
    _add(store, request_id=_uuid(8), created_at=NOW + 9)
    store.connection.execute("DELETE FROM broker_requests WHERE request_id = ?", (_uuid(5),))
    assert _ids(_list(client, limit=2, cursor=cursor)) == [_uuid(4), _uuid(3)]


def test_a_request_of_the_same_second_can_join_a_next_page_but_none_is_repeated_or_lost(broker):
    store, client = broker
    for number in (2, 4, 6):
        _add(store, request_id=_uuid(number), created_at=NOW)
    first = _list(client, limit=2)
    for number in (1, 5, 7):
        _add(store, request_id=_uuid(number), created_at=NOW)
    rest = _list(client, limit=100, cursor=first["next_cursor"])
    assert (_ids(first), _ids(rest)) == ([_uuid(6), _uuid(4)], [_uuid(2), _uuid(1)])


@pytest.mark.parametrize("deleted", [(3,), (4, 3)], ids=["last of the page", "complete page"])
def test_a_request_that_another_process_deletes_during_the_list_is_left_out(broker, monkeypatch, deleted):
    store, client = broker
    for number in range(1, 5):
        _add(store, request_id=_uuid(number), created_at=NOW + number)
    read = store.get_broker_request

    def read_after_the_deletion(request_id, now=None):
        with closing(sqlite3.connect(store.connection.execute("PRAGMA database_list").fetchone()[2])) as other, other:
            other.executemany("DELETE FROM broker_requests WHERE request_id = ?", [(_uuid(n),) for n in deleted])
        return read(request_id, now)

    monkeypatch.setattr(store, "get_broker_request", read_after_the_deletion)
    page = _list(client, limit=2)
    assert _ids(page) == [_uuid(number) for number in (4, 3) if number not in deleted]
    assert _ids(_list(client, limit=2, cursor=page["next_cursor"])) == [_uuid(2), _uuid(1)]


def test_the_page_size_has_a_default_and_a_maximum(broker):
    store, client = broker
    for number in range(101):
        _add(store, request_id=_uuid(number), created_at=NOW + number)
    assert len(_list(client)["requests"]) == 20
    page = _list(client, limit=100)
    assert len(page["requests"]) == 100
    assert _ids(_list(client, limit=100, cursor=page["next_cursor"])) == [_uuid(0)]


@pytest.mark.parametrize(
    "query",
    [
        "limit=0", "limit=-1", "limit=101", "limit=abc", "limit=", "limit=1&limit=2", "private=1",
        "status=", "status=private", "status=cancelled", "status=held", "status=Pending",
        "status=pending&status=pending",
        "cursor=", "cursor=1", f"cursor={_uuid(1)}", f"cursor=-1.{_uuid(1)}", f"cursor=1.{_uuid(1)}%0A",
        f"cursor=1.{_uuid(10).upper()}", f"cursor={'9' * 16}.{_uuid(1)}", f"cursor=1.{_uuid(1)}&cursor=2.{_uuid(1)}",
    ],
)
def test_a_wrong_query_is_refused(broker, query):
    reply = broker[1].get(f"{BASE}?{query}", headers=AGENT)
    assert (reply.status_code, reply.json()["code"]) == (422, Code.INVALID_REQUEST)
    assert "private" not in reply.text


def test_each_state_is_that_of_the_single_read_and_nothing_private_is_shown(broker, clock):  # noqa: F811
    store, client = broker
    claimed = {"claimed_at": NOW, "claimed_by": "pve-node-a"}
    ssh = {"execution_mode": None, "target_kind": None, "target_id": None}
    now = NOW + 100
    rows = {
        "pending": ({"status": "pending", "expires_at": now + 1}, "pending", "not_executed"),
        "pull deadline": ({"status": "pending", "expires_at": now}, "expired", "not_executed"),
        "ssh deadline": (ssh | {"status": "pending", "expires_at": now}, "pending", "not_executed"),
        "ssh expired": (ssh | {"status": "pending", "expires_at": now - 1}, "expired", "not_executed"),
        "not picked up": ({"expires_at": now - 1}, "expired", "not_executed"),
        "hold": ({"expires_at": now + 9, "hold_until": now + 5}, "pending", "not_executed"),
        "claimed": (claimed | {"expires_at": now + 1, "grant_expires_at": now + 1}, "approved", "claimed"),
        "grant ended": (claimed | {"expires_at": now, "grant_expires_at": now}, "approved", "awaiting_report"),
        "result": (
            claimed | {"expires_at": now, "grant_expires_at": now, "result_state": "succeeded",
                       "result_code": "OPERATION_SUCCEEDED", "reported_at": NOW, "result_verified": 1},
            "approved", "succeeded",
        ),
        "fetched": (ssh | {"expires_at": now - 1, "certificate_fetched": 1}, "approved", "awaiting_report"),
        "denied": ({"status": "denied"}, "denied", "not_executed"),
        "cancelled": ({"status": "cancelled"}, "cancelled", "not_executed"),
    }
    secret = {
        "lease_json": '{"private": 1}', "lease_id": "private-lease", "ssh_public_key": "private-key",
        "approved_by": "private-operator", "self_reported_hostname": "private-host",
    }
    names = {
        name: _add(store, **secret | {"idempotency_key": f"private-{name}"} | changes)
        for name, (changes, _, _) in rows.items()
    }
    vm = _add(store, "vm.start", 8001, expires_at=now + 9)
    clock[0] = now
    reply = client.get(BASE, headers=AGENT)
    items = {item["request_id"]: item for item in reply.json()["requests"]}
    assert set(items) == {*names.values(), vm}
    assert "private" not in reply.text and "pve-node-a" not in reply.text
    # The expiry is stored with its event, as by the single read.
    assert [event["event"] for event in list_events(store, names["ssh expired"])] == ["request_expired"]
    assert [event["event"] for event in list_events(store, names["not picked up"])] == ["approval_not_picked_up"]
    for name, (_, status, execution_state) in rows.items():
        item = items[names[name]]
        assert set(item) == ITEM
        assert (item["status"], item["execution_state"]) == (status, execution_state), name
        assert (item["target_kind"], item["target_id"], item["created_at"]) == ("ct", 7001, NOW)
        view = client.get(f"{BASE}/{names[name]}", headers=AGENT).json()
        assert {key: view[key] for key in ITEM & set(view)} == {key: item[key] for key in ITEM & set(view)}
        assert item["has_result"] is (view["execution_report"] is not None) is (name == "result")
    assert (items[vm]["action"], items[vm]["target_kind"], items[vm]["target_id"]) == ("vm.start", "vm", 8001)


def test_an_unknown_stored_state_is_refused_as_in_the_single_read(broker):
    store, client = broker
    url = f"{BASE}/{_add(store, status='private')}"
    replies = [client.get(path, headers=AGENT) for path in (BASE, url)]
    assert [reply.status_code for reply in replies] == [409, 409]
    assert replies[0].text == replies[1].text


def test_the_list_finds_a_request_whose_create_reply_was_lost_and_changes_nothing(broker):
    store, client = broker
    first = _create(client, headers=AGENT).json()
    url = f"{BASE}/{first['request_id']}"
    before, view = _dump(store), client.get(url, headers=AGENT).json()
    assert _ids(_list(client)) == [first["request_id"]]
    assert UUID not in json.dumps(_list(client))
    assert client.get(url, headers=AGENT).json() == view
    again = _create(client, headers=AGENT)
    assert (again.status_code, again.json()) == (200, first)
    assert _dump(store) == before


def test_the_list_has_its_own_limit_for_each_identity(broker):
    _, client = broker
    assert [client.get(BASE, headers=AGENT).status_code for _ in range(61)] == [200] * 60 + [429]
    assert client.get(BASE, headers=OTHER_IDENTITY).status_code == 200
    assert client.get(f"{BASE}/{_uuid(1)}", headers=AGENT).status_code == 409


def test_each_page_uses_the_index_for_the_filter_the_cursor_and_the_order(broker):
    store, _ = broker
    values = {"identity": "a", "source": "b", "created_at": NOW, "request_id": _uuid(1), "rows": 21}
    plan = [row[3] for row in store.connection.execute(f"EXPLAIN QUERY PLAN {service._LIST_SQL}", values)]
    assert len(plan) == 1, plan
    assert plan[0].startswith("SEARCH broker_requests USING") and "idx_broker_requests_requester_created" in plan[0]
    assert "mtls_identity=? AND observed_source_ip=? AND " in plan[0] and "created_at" in plan[0]


@pytest.mark.parametrize("mode", ["ssh", "pull", None])
def test_the_status_filter_and_the_pickup_fields_agree_with_the_single_read(broker, clock, mode):  # noqa: F811
    store, client = broker
    now = NOW + 100
    # A pull request ends at ``expires_at``, and an SSH request one second later.
    at_end = "expired" if mode == "pull" else "approved"
    taken = {"claimed_at": NOW, "grant_expires_at": now} if mode == "pull" else {"certificate_fetched": 1}
    rows = [
        ({"status": "pending", "expires_at": now + 1}, "pending", None),
        ({"status": "pending", "expires_at": now}, "expired" if mode == "pull" else "pending", None),
        ({"status": "pending", "expires_at": now - 1}, "expired", None),
        ({"expires_at": now + 1}, "approved", "waiting"),
        ({"expires_at": now}, at_end, "expired_unused" if mode == "pull" else "waiting"),
        ({"expires_at": now - 1}, "expired", "expired_unused"),
        ({"expires_at": now + 9, "hold_until": now + 1}, "pending", None),
        ({"expires_at": now + 9, "hold_until": now}, "approved", "waiting"),
        (taken | {"expires_at": now - 1}, "approved", "picked_up"),
        (taken | {"expires_at": now + 9, "hold_until": now + 5}, "approved", "picked_up"),
        ({"status": "denied", "expires_at": now - 1, "pickup_deadline": None}, "denied", None),
        ({"status": "cancelled", "pickup_deadline": None}, "cancelled", None),
        ({"status": "expired", "pickup_deadline": None}, "expired", None),
    ]
    expected = {}
    for changes, status, pickup in rows:
        # A pending request has no pickup deadline yet.
        deadline = None if changes.get("status") == "pending" else changes.get("expires_at", now + 9)
        expected[_add(store, **{"pickup_deadline": deadline, "execution_mode": mode} | changes)] = (status, pickup)
    clock[0] = now
    # The filtered reads come before the others, so the query itself must find each expiry.
    found = {status: _list(client, status=status, limit=100)["requests"] for status in STATUSES}
    for status, items in found.items():
        assert {item["request_id"] for item in items} == {name for name, row in expected.items() if row[0] == status}
    everything = {item["request_id"]: item for item in _list(client, limit=100)["requests"]}
    assert set(everything) == set(expected)
    assert all(item == everything[item["request_id"]] for items in found.values() for item in items)
    for name, (status, pickup) in expected.items():
        item = everything[name]
        view = client.get(f"{BASE}/{name}", headers=AGENT).json()
        assert (item["status"], item["pickup_state"]) == (status, pickup), name
        assert item["execution_mode"] == (mode or "ssh")
        for key in ("status", "pickup_state", "pickup_deadline"):
            assert item[key] == view[key], (name, key)


def test_the_filter_applies_before_the_limit_and_the_cursor_continues_it(broker):
    store, client = broker
    for number in range(1, 10):
        status = "denied" if number in (2, 5, 6) else "cancelled"
        _add(store, request_id=_uuid(number), created_at=NOW + number, status=status)
    page = _list(client, status="denied", limit=1)
    found = _ids(page)
    while page["next_cursor"] is not None:
        page = _list(client, status="denied", limit=1, cursor=page["next_cursor"])
        found += _ids(page)
        assert len(page["requests"]) == 1
    assert found == [_uuid(6), _uuid(5), _uuid(2)]
    assert _list(client, status="denied", limit=3)["next_cursor"] is None
    assert _list(client, status="approved") == {"requests": [], "next_cursor": None}


def test_the_filter_keeps_the_scope_of_the_caller(broker):
    store, client = broker
    callers = [AGENT, OTHER_IDENTITY, OTHER_SOURCE]
    known = [
        _add(store, status="denied", mtls_identity=who[IDENTITY], observed_source_ip=who[SOURCE]) for who in callers
    ]
    for caller, own in zip(callers, known, strict=True):
        assert _ids(_list(client, caller, status="denied")) == [own]


def test_a_row_that_another_process_changes_during_the_list_is_not_in_the_wrong_filter(broker, monkeypatch):
    store, client = broker
    for number in (1, 2):
        _add(store, request_id=_uuid(number), created_at=NOW + number, status="pending")
    read = store.get_broker_request

    def read_after_the_denial(request_id, now=None):
        store.connection.execute("UPDATE broker_requests SET status = 'denied' WHERE request_id = ?", (_uuid(2),))
        return read(request_id, now)

    monkeypatch.setattr(store, "get_broker_request", read_after_the_denial)
    assert _ids(_list(client, status="pending")) == [_uuid(1)]


def test_a_filtered_page_uses_the_same_index(broker):
    store, _ = broker
    values = {
        "identity": "a", "source": "b", "created_at": NOW, "request_id": _uuid(1), "rows": 21,
        "now": NOW, "status": "pending",
    }
    plan = [row[3] for row in store.connection.execute(f"EXPLAIN QUERY PLAN {service._LIST_BY_STATUS_SQL}", values)]
    assert len(plan) == 1, plan
    assert "idx_broker_requests_requester_created (mtls_identity=? AND observed_source_ip=? AND " in plan[0]


def test_an_expiry_that_is_not_stored_yet_takes_no_place_in_a_filtered_page(broker, clock):  # noqa: F811
    store, client = broker
    now = NOW + 100
    live = _add(store, request_id=_uuid(1), created_at=NOW + 1, status="pending", expires_at=now + 9)
    old = _add(store, request_id=_uuid(2), created_at=NOW + 2, status="pending", expires_at=now - 1)
    clock[0] = now
    page = _list(client, status="pending", limit=1)
    assert (_ids(page), page["next_cursor"]) == ([live], None)
    assert list_events(store, old) == []
    assert _ids(_list(client, status="expired", limit=1)) == [old]

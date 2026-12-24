"""The result that a PVE worker reports: a claim that never gives authority."""

from __future__ import annotations

import html
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from test_operator_ui import PVE_REQ, _sign_in
from test_pve_refusals import BASE, KEY, UNKNOWN, _app, _check, _request

from privilege_broker.core.codes import Code
from privilege_broker.pve.authorization import VerifiedClient
from privilege_broker.pve.service import BrokerStore

NOW = 1_000_000
IDENTITY = "x-pve-broker-mtls-identity"
SOURCE = "x-pve-broker-mtls-source-ip"
EXPECTED = {"Execution-Report": "expected"}
DONE = {"state": "succeeded", "code": "OPERATION_SUCCEEDED"}
FAILED = {"state": "failed", "code": "OPERATION_FAILED"}
CONFLICT = "the report differs from an earlier report"
OTHER_CLIENT = "only the original requester identity and source can access this request"
NOT_FETCHED = "the certificate of this request was not fetched"


class _Extractor:
    def extract(self, request) -> VerifiedClient:
        if IDENTITY not in request.headers:
            raise PermissionError("not authorized")
        return VerifiedClient(identity=request.headers[IDENTITY], source_ip=request.headers[SOURCE])


@pytest.fixture
def clock(monkeypatch):
    value = [NOW]
    monkeypatch.setattr(time, "time", lambda: value[0])
    return value


@pytest.fixture
def broker(tmp_path, monkeypatch, clock):
    monkeypatch.setattr("test_pve_refusals._PveExtractor", _Extractor)
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as store:
        yield store, _app(store)


def _certificate(client, url: str, headers=None):
    return client.post(f"{url}/certificate", headers=headers or PVE_REQ, json={"ssh_public_key": KEY})


def _fetched(store, client, extra=EXPECTED) -> str:
    url = _request(store, client, approved=True)
    assert _certificate(client, url, PVE_REQ | extra).json()["status"] == "issued"
    return url


def _report(client, url: str, body: dict, headers: dict = PVE_REQ):
    return client.post(f"{url}/result", headers=headers, json=body)


def _outcome(client, url: str) -> tuple:
    reply = client.get(url, headers=PVE_REQ).json()
    return tuple(reply[name] for name in ("status", "execution_state", "execution_report", "poll_after_seconds"))


def _claim(code: str, at: int = NOW) -> dict:
    return {"code": code, "reported_at": at, "verified": False}


def _events(store, url: str) -> list[tuple[str, str]]:
    events = store.audit_events(url.rsplit("/", 1)[1])
    return [(row["event"], row["summary"]) for row in events if row["event"].startswith("execution_")]


@pytest.mark.parametrize("state", ["succeeded", "failed", "refused", "uncertain"])
def test_a_report_is_shown_as_not_verified(broker, clock, state):
    store, client = broker
    url = _fetched(store, client)
    assert _outcome(client, url) == ("approved", "awaiting_report", None, 15)
    clock[0] += 60
    reply = _report(client, url, {"state": state, "code": "DEMO_CODE"})
    assert reply.status_code == 200
    assert reply.json() == client.get(url, headers=PVE_REQ).json()
    assert _outcome(client, url) == ("approved", state, _claim("DEMO_CODE", NOW + 60), None)
    assert _events(store, url) == [("execution_reported", f"{state}: DEMO_CODE")]


@pytest.mark.parametrize(
    "extra",
    [{}, {"Execution-Report": "yes"}, {"Execution-Report": "Expected"}, {"Execution-Report": "expected, expected"}],
)
def test_without_the_statement_no_report_is_expected(broker, extra):
    store, client = broker
    url = _fetched(store, client, extra)
    assert _outcome(client, url) == ("approved", "awaiting_report", None, None)
    # The report itself does not need the statement.
    assert _report(client, url, DONE).status_code == 200


def test_the_statement_counts_only_with_the_issued_certificate(broker):
    store, client = broker
    url = _request(store, client, approved=True)
    other = client.post(f"{url}/certificate", headers=PVE_REQ | EXPECTED, json={"ssh_public_key": "text"})
    assert other.status_code == 409
    assert _certificate(client, url).status_code == 200
    assert _certificate(client, url, PVE_REQ | EXPECTED).status_code == 409
    assert _outcome(client, url)[3] is None


@pytest.mark.parametrize("approved", [False, True])
def test_a_report_before_the_certificate_is_refused(broker, approved):
    store, client = broker
    url = _request(store, client, approved=approved)
    before = _outcome(client, url)
    assert before[1:3] == ("not_executed", None)
    _check(_report(client, url, DONE), 409, NOT_FETCHED, Code.REQUEST_STATE_CONFLICT)
    assert _outcome(client, url) == before
    assert _events(store, url) == []


@pytest.mark.parametrize("changes", [{IDENTITY: "other-agent"}, {SOURCE: "192.0.2.21"}])
def test_only_the_original_client_can_report(broker, changes):
    store, client = broker
    url = _fetched(store, client)
    _check(_report(client, url, DONE, PVE_REQ | changes), 409, OTHER_CLIENT, Code.ACCESS_DENIED)
    assert _outcome(client, url)[1] == "awaiting_report"
    assert _events(store, url) == []


def test_a_report_for_an_unknown_request_is_refused(broker):
    _check(_report(broker[1], f"{BASE}/{UNKNOWN}", DONE), 409, "request not found", Code.REQUEST_NOT_FOUND)


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"state": "succeeded"},
        DONE | {"state": "executing"},
        DONE | {"state": "awaiting_report"},
        DONE | {"code": "text with spaces"},
        DONE | {"code": "A" * 65},
        DONE | {"output": "text"},
        {"state": "uncertain", "code": "CONFLICTING_REPORTS"},
    ],
)
def test_a_report_has_only_a_known_state_and_a_short_code(broker, body):
    store, client = broker
    url = _fetched(store, client)
    refused = _report(client, url, body)
    assert (refused.status_code, refused.json()["code"]) == (422, Code.INVALID_REQUEST)
    assert _outcome(client, url)[1] == "awaiting_report"


def test_the_same_report_again_changes_nothing(broker, clock):
    store, client = broker
    url = _fetched(store, client)
    first = _report(client, url, DONE)
    clock[0] += 60
    again = _report(client, url, DONE)
    assert (again.status_code, again.json()) == (200, first.json())
    assert len(_events(store, url)) == 1


@pytest.mark.parametrize("other", [FAILED, DONE | {"code": "OTHER_CODE"}, DONE | {"state": "failed"}])
def test_a_different_report_makes_the_outcome_uncertain_for_good(broker, tmp_path, clock, other):
    store, client = broker
    url = _fetched(store, client)
    assert _report(client, url, DONE).status_code == 200
    clock[0] += 60
    _check(_report(client, url, other), 409, CONFLICT, Code.RESULT_CONFLICT)
    conflict = ("approved", "uncertain", _claim("CONFLICTING_REPORTS", NOW + 60), None)
    text = f"succeeded: OPERATION_SUCCEEDED, then {other['state']}: {other['code']}"
    assert _events(store, url)[1:] == [("execution_report_conflict", text)]
    clock[0] += 60
    # Another process, as after a restart. The first report does not come back.
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as second:
        restarted = _app(second)
        for body in (DONE, other):
            _check(_report(restarted, url, body), 409, CONFLICT, Code.RESULT_CONFLICT)
        assert _outcome(restarted, url) == conflict
    assert len(_events(store, url)) == 2


def test_two_processes_with_different_reports_make_the_outcome_uncertain(broker, tmp_path):
    store, client = broker
    url = _fetched(store, client)
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as second, ThreadPoolExecutor(2) as pool:
        other = _app(second)
        replies = [*pool.map(lambda call: _report(call[0], url, call[1]), [(client, DONE), (other, FAILED)])]
    assert sorted(reply.status_code for reply in replies) == [200, 409]
    assert _outcome(client, url)[1:3] == ("uncertain", _claim("CONFLICTING_REPORTS"))


def test_a_late_report_is_stored(broker, clock):
    store, client = broker
    url = _fetched(store, client)
    clock[0] += 30 * 86400
    assert _outcome(client, url)[:2] == ("approved", "awaiting_report")
    assert _report(client, url, DONE).status_code == 200
    assert _outcome(client, url)[1:3] == ("succeeded", _claim("OPERATION_SUCCEEDED", clock[0]))


@pytest.mark.parametrize("state", ["succeeded", "failed", "refused", "uncertain"])
def test_no_report_permits_a_second_certificate(broker, state):
    store, client = broker
    url = _fetched(store, client)
    assert _report(client, url, {"state": state, "code": "DEMO_CODE"}).status_code == 200
    refused = _certificate(client, url)
    assert (refused.status_code, refused.json()["code"]) == (409, Code.CERTIFICATE_ALREADY_FETCHED)


def test_a_request_from_before_the_upgrade_awaits_no_report(broker):
    store, client = broker
    url = _fetched(store, client)
    store.connection.execute("UPDATE broker_requests SET report_expected = NULL")
    assert _outcome(client, url) == ("approved", "awaiting_report", None, None)


def test_the_interval_for_an_expected_report_stays_below_the_status_limit(broker):
    store, client = broker
    url = _fetched(store, client)
    interval = client.get(url, headers=PVE_REQ).json()["poll_after_seconds"]
    calls = [client.get(url, headers=PVE_REQ) for _ in range(10 * 60 // interval)]
    assert {reply.status_code for reply in calls} == {200}


def _page_view(client, url: str) -> dict:
    return json.loads(html.unescape(re.search(r'data-view="([^"]*)"', client.get(f"{url}/approval").text)[1]))


def _shown(client, url: str) -> list[dict | None]:
    """Return the claim on the approval page and in the history."""
    view = _page_view(client, url)
    items = client.get("/v1/operator/requests").json()["items"]
    [item] = [item for item in items if item["request_id"] == view["request_id"]]
    return [view["worker_report"], item["worker_report"]]


def test_the_page_and_the_history_show_the_report(broker):
    store, client = broker
    url = _request(store, client, approved=True)
    _sign_in(client)
    assert _shown(client, url) == [None, None]
    assert _certificate(client, url, PVE_REQ | EXPECTED).status_code == 200
    assert [claim["note"] for claim in _shown(client, url)] == ["no report yet"] * 2
    assert _report(client, url, DONE).status_code == 200
    note = {"reported_at": NOW, "note": "reported by the worker, not verified"}
    assert _shown(client, url) == [DONE | note | {"level": "neutral"}] * 2
    assert _report(client, url, FAILED).status_code == 409
    conflict = {"state": "uncertain", "code": "CONFLICTING_REPORTS", "level": "danger"}
    assert _shown(client, url) == [conflict | note] * 2
    for query, total in (("conflicting_reports", 1), ("operation_succeeded", 0)):
        assert client.get(f"/v1/operator/requests?q={query}").json()["total"] == total


def test_an_open_page_learns_when_to_ask_and_that_a_report_arrived(broker):
    store, client = broker

    def hints(url: str) -> tuple:
        status = client.get(f"{url}/status").json()
        # The page starts with the same interval that the status route gives.
        assert _page_view(client, url)["poll_after_seconds"] == status["poll_after_seconds"]
        return status["pickup_state"], status["report_state"], status["poll_after_seconds"]

    url = _fetched(store, client)
    assert hints(url) == ("picked_up", None, 15)
    assert _report(client, url, DONE).status_code == 200
    assert hints(url) == ("picked_up", "succeeded", None)
    assert hints(_fetched(store, client, {})) == ("picked_up", None, None)

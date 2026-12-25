"""An unknown outcome of a PVE operation is stored once, and only a signed-in operator closes it."""

from __future__ import annotations

import sqlite3
import time
from contextlib import closing

import pytest
from test_operator_ui import ORIGIN, PVE_REQ, _make_app, _sign_in
from test_pve_refusals import _Signer
from test_pve_result import DONE, EXPECTED, FAILED, _certificate, _fetched, _report
from test_unknown_outcomes import WAIT, _check, _claimed, _open
from test_unknown_outcomes import _run as _run_unifi

from privilege_broker.core.audit import event_totals, list_events
from privilege_broker.pve import service
from privilege_broker.pve.service import missing_report_job

OPENED, CHECKED = "pve_execution_uncertain", "pve_outcome_checked"
UNCERTAIN = {"state": "uncertain", "code": "NO_VALID_REPLY"}
#: The worker sends its report until 86400 seconds after the deadline.
REPORT_WAIT = 90_000


@pytest.fixture()
def broker(tmp_path):
    store, client = _make_app(tmp_path, cert_signer=_Signer())
    client.headers["origin"] = ORIGIN
    with closing(store):
        yield store, client


def _missing(store, client, extra=EXPECTED) -> str:
    """Return the URL of a request whose report cannot arrive any more, without a run of the job."""
    url = _fetched(store, client, extra)
    store.connection.execute(
        "UPDATE broker_requests SET expires_at = ? WHERE request_id = ?", (int(time.time()) - REPORT_WAIT, _id(url))
    )
    return url


def _id(url: str) -> str:
    return url.rsplit("/", 1)[1]


def _run(store) -> bool:
    return missing_report_job(store)(int(time.time()))


def _row(store, url: str) -> dict:
    return dict(store.connection.execute("SELECT * FROM broker_requests WHERE request_id = ?", (_id(url),)).fetchone())


def _events(store, url: str) -> list[str]:
    return [event["event"] for event in list_events(store, _id(url)) if event["event"] in (OPENED, CHECKED)]


def test_missing_report_opens_one_case_after_the_worker_stopped_to_send_it(broker) -> None:
    store, client = broker
    url = _fetched(store, client)
    due = _row(store, url)["expires_at"] + REPORT_WAIT
    job = missing_report_job(store)
    assert job(due - 1) is False
    assert _events(store, url) == []
    for now in (due, due + 60):
        job(now)
        assert _events(store, url) == [OPENED]
        assert _row(store, url)["outcome_unknown_at"] == due


@pytest.mark.parametrize(("extra", "body"), [({}, None), (EXPECTED, DONE), (EXPECTED, FAILED)])
def test_no_announcement_or_a_clear_report_is_no_case(broker, extra, body) -> None:
    store, client = broker
    url = _missing(store, client, extra)
    if body:
        assert _report(client, url, body).status_code == 200
    _run(store)
    assert _events(store, url) == []


@pytest.mark.parametrize("extra", [{}, EXPECTED], ids=["not-announced", "announced"])
@pytest.mark.parametrize("bodies", [(UNCERTAIN, UNCERTAIN), (DONE, FAILED, DONE), (UNCERTAIN, DONE)])
def test_uncertain_result_opens_the_case_at_once_and_only_once(broker, extra, bodies) -> None:
    store, client = broker
    url = _fetched(store, client, extra)
    for number, body in enumerate(bodies):
        _report(client, url, body)
        assert _events(store, url) == ([] if (number, body) == (0, DONE) else [OPENED])
    assert _row(store, url)["result_state"] == "uncertain"
    missing_report_job(store)(2**40)
    assert _events(store, url) == [OPENED]


@pytest.mark.parametrize("first", [None, DONE], ids=["uncertain", "different-reports"])
def test_result_and_its_case_are_one_transaction(broker, first) -> None:
    store, client = broker
    url = _fetched(store, client)
    if first:
        _report(client, url, first)
    before = _row(store, url)
    store.connection.execute(
        f"CREATE TRIGGER refuse BEFORE INSERT ON broker_audit_events WHEN NEW.event = '{OPENED}' "
        "BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    with pytest.raises(sqlite3.IntegrityError):
        _report(client, url, UNCERTAIN)
    assert _row(store, url) == before


@pytest.mark.parametrize("bodies", [(DONE,), (UNCERTAIN,), (DONE, FAILED)], ids=["clear", "uncertain", "different"])
@pytest.mark.parametrize("checked", [False, True], ids=["open", "checked"])
def test_late_result_is_stored_and_changes_no_case(broker, bodies, checked) -> None:
    store, client = broker
    url = _missing(store, client)
    _run(store)
    _sign_in(client)
    if checked:
        assert _check(client, _id(url)).status_code == 200
    assert _report(client, url, bodies[0]).status_code == 200
    assert _row(store, url)["result_state"] == bodies[0]["state"]
    for body in bodies[1:]:
        assert _report(client, url, body).status_code == 409
    _run(store)
    assert _open(client) == ([] if checked else [_id(url)])
    assert _events(store, url) == ([OPENED, CHECKED] if checked else [OPENED])


def test_checked_needs_a_session_and_the_origin_and_changes_nothing_else(broker) -> None:
    store, client = broker
    url = _fetched(store, client)
    _report(client, url, UNCERTAIN)
    before = _row(store, url)
    assert _check(client, _id(url), **PVE_REQ).status_code == 401
    _sign_in(client)
    assert _check(client, _id(url), origin="https://other.example.test").status_code == 403
    assert _row(store, url) == before
    assert _open(client) == [_id(url)]
    reply = _check(client, _id(url))
    assert reply.status_code == 200
    admin = store.connection.execute("SELECT admin_id FROM broker_admins").fetchone()[0]
    new = {"outcome_checked_at": reply.json()["outcome_checked_at"], "outcome_checked_by": admin}
    assert _row(store, url) == before | new
    assert list_events(store, _id(url))[-1]["summary"] == "operator operator-alice checked the target"
    # The case is closed for good, and the request cannot run again.
    assert _check(client, _id(url)).status_code == 409
    assert _certificate(client, url).status_code == 409
    assert _row(store, url) == before | new
    assert _events(store, url) == [OPENED, CHECKED]


def test_request_without_a_case_cannot_be_checked(broker) -> None:
    store, client = broker
    url = _fetched(store, client)
    _sign_in(client)
    refused = _check(client, _id(url))
    assert (refused.status_code, refused.json()["code"]) == (409, "request_state_conflict")


def test_console_shows_the_newest_case_of_both_providers_first(broker) -> None:
    store, client = broker
    old, new = _missing(store, client), _fetched(store, client)
    _run(store)
    unifi_id = _claimed(client, store)
    _run_unifi(store)
    _report(client, new, UNCERTAIN)
    for number, (table, request_id) in enumerate(
        [("broker_requests", _id(old)), ("unifi_broker_requests", unifi_id), ("broker_requests", _id(new))], start=1
    ):
        store.connection.execute(
            f"UPDATE {table} SET outcome_unknown_at = ? WHERE request_id = ?", (number, request_id)
        )
    _sign_in(client)
    assert _open(client) == [_id(new), unifi_id, _id(old)]
    assert _check(client, _id(old)).status_code == 200
    assert _open(client) == [_id(new), unifi_id]


def test_each_step_opens_at_most_100_cases_and_reads_no_other_row(broker) -> None:
    store, client = broker
    row = _row(store, _missing(store, client))
    with store.transaction():
        store.connection.executemany(
            f"INSERT INTO broker_requests ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
            [tuple((row | {"request_id": f"demo-{number}"}).values()) for number in range(149)],
        )
    assert [(_run(store), event_totals(store)[OPENED]) for _ in range(2)] == [(True, 100), (False, 150)]
    plan = store.connection.execute(
        f"EXPLAIN QUERY PLAN {service._MISSING_REPORT_SQL}", {"wait": REPORT_WAIT, "now": 1, "batch": 100}
    ).fetchall()
    assert ["INDEX idx_broker_requests_report_due (expires_at<?)" in row["detail"] for row in plan] == [True]


def test_app_opens_the_case_of_a_missing_report(broker) -> None:
    store, client = broker
    url = _missing(store, client)
    with client:
        began = time.monotonic()
        while not _events(store, url):
            assert time.monotonic() - began < WAIT
            time.sleep(0.01)

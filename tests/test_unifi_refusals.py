"""Each refusal of the UniFi and operator routes: status, text and code."""

from __future__ import annotations

import hashlib
import json
from contextlib import closing

import pytest
from test_operator_ui import ORIGIN, PASSKEY_ID, _make_app, _sign_in, _Verifier
from test_unifi import (
    OPERATOR,
    OTHER,
    OTHER_SITE,
    REQUESTER,
    RULE,
    TRAFFIC_LIST,
    WORKER,
    WORKER_V2,
    app_at,
    approve,
    proposal,
    reorder_proposal,
    traffic_list_proposal,
)

from privilege_broker.core.codes import Code
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.unifi import API_PREFIX

UNKNOWN = f"{API_PREFIX}/a0000000-0000-4000-8000-0000000000ff"
NOT_WAITING = "request is not awaiting approval"
UNAVAILABLE = "execution authorization is unavailable"
NO_RESULT = "result has no claim or conflicts with a stored result"
DONE = {"state": "succeeded", "code": "UNIFI_VERIFIED"}


@pytest.fixture
def broker(tmp_path):
    store, client = app_at(
        tmp_path / "broker.sqlite", LeaseSigner.generate(), allow_reorder=True,
        traffic_list_sites=[proposal()["target"]["site_id"]],
    )
    with closing(store):
        yield store, client


@pytest.fixture
def console(tmp_path):
    store, client = _make_app(tmp_path)
    client.headers["origin"] = ORIGIN
    with closing(store):
        yield store, client


def _check(response, status: int, detail: str, code: Code) -> None:
    assert (response.status_code, response.json()) == (status, {"detail": detail, "code": code})


def _request(client, body: dict | None = None, *, until: str = "pending") -> str:
    created = client.post(API_PREFIX, json=body or proposal(), headers=REQUESTER)
    assert created.status_code == 201, created.text
    url = f"{API_PREFIX}/{created.json()['request_id']}"
    if until != "pending":
        assert client.post(f"{url}/approval", json=approve(client, url), headers=OPERATOR).status_code == 200
    if until == "claimed":
        assert client.post(f"{url}/claim", headers=WORKER_V2).status_code == 200
    return url


def _store(store, text: str | None = None, **columns) -> None:
    """Change the only request, and its digest with a new proposal *text*."""
    if text is not None:
        columns |= {"proposal": text, "digest": hashlib.sha256(text.encode()).hexdigest()}
    for column, value in columns.items():
        store.connection.execute(f"UPDATE unifi_broker_requests SET {column} = ?", (value,))


@pytest.mark.parametrize(
    ("body", "detail"),
    [
        (proposal(site_id=OTHER_SITE), "firewall zone pair is outside the broker policy"),
        (traffic_list_proposal(site_id=OTHER_SITE), "traffic matching list site is outside the broker policy"),
    ],
)
def test_create_outside_the_policy(broker, body, detail):
    _check(broker[1].post(API_PREFIX, json=body, headers=REQUESTER), 403, detail, Code.POLICY_REFUSED)


def test_create_without_reordering(tmp_path):
    store, client = app_at(tmp_path / "closed.sqlite", LeaseSigner.generate())
    detail = "firewall policy reordering is not enabled in the broker policy"
    with closing(store):
        response = client.post(API_PREFIX, json=reorder_proposal(), headers=REQUESTER)
        _check(response, 403, detail, Code.POLICY_REFUSED)


def test_create_above_a_limit(broker, monkeypatch):
    monkeypatch.setattr("privilege_broker.unifi.MAX_PENDING_REQUESTS_PER_IDENTITY", 0)
    text = "too many pending requests for this identity; wait for a decision or for expiry"
    response = broker[1].post(API_PREFIX, json=proposal(), headers=REQUESTER)
    _check(response, 429, text, Code.PENDING_LIMIT_REACHED)
    monkeypatch.setattr("privilege_broker.unifi.MAX_PROPOSAL_BYTES", 1)
    response = broker[1].post(API_PREFIX, json=proposal(), headers=REQUESTER)
    _check(response, 413, "firewall proposal exceeds the broker limit", Code.BODY_TOO_LARGE)


@pytest.mark.parametrize(
    ("method", "path", "headers", "body"),
    [
        ("GET", "", REQUESTER, None),
        ("GET", "/approval", OPERATOR, None),
        ("GET", "/status", OPERATOR, None),
        ("GET", "/approval/options", OPERATOR, None),
        ("POST", "/approval", OPERATOR, {"credential": {}}),
        ("POST", "/denial", OPERATOR, None),
        ("GET", "/recovery", WORKER, None),
        ("POST", "/claim", WORKER, None),
        ("POST", "/result", WORKER, DONE),
    ],
)
def test_an_unknown_request(broker, method, path, headers, body):
    response = broker[1].request(method, UNKNOWN + path, headers=headers, json=body)
    _check(response, 404, "request not found", Code.REQUEST_NOT_FOUND)


def test_the_request_of_another_client_looks_unknown(broker):
    response = broker[1].get(_request(broker[1]), headers=OTHER)
    _check(response, 404, "request not found", Code.REQUEST_NOT_FOUND)


@pytest.mark.parametrize(
    ("method", "path"),
    [("GET", "/approval"), ("GET", "/status"), ("GET", "/approval/options"), ("POST", "/approval"),
     ("POST", "/denial")],
)
def test_operator_routes_need_the_proxy(broker, method, path):
    response = broker[1].request(method, UNKNOWN + path, json={"credential": {}})
    _check(response, 403, "operator proxy authorization is required", Code.ACCESS_DENIED)


def test_a_decision_on_a_request_that_does_not_wait(broker):
    store, client = broker
    url = _request(client)
    credential = approve(client, url)
    _store(store, status="denied")
    _check(client.get(f"{url}/approval/options", headers=OPERATOR), 409, NOT_WAITING, Code.REQUEST_STATE_CONFLICT)
    response = client.post(f"{url}/approval", json=credential, headers=OPERATOR)
    _check(response, 409, NOT_WAITING, Code.REQUEST_STATE_CONFLICT)
    response = client.post(f"{url}/denial", headers=OPERATOR)
    _check(response, 409, "request is not awaiting a decision", Code.REQUEST_STATE_CONFLICT)


@pytest.mark.parametrize(
    ("columns", "detail", "code"),
    [
        ({"digest": "other"}, "stored proposal digest is invalid", Code.DIGEST_MISMATCH),
        ({"text": "{}"}, "stored proposal is no longer eligible for approval", Code.REQUEST_STATE_CONFLICT),
        ({"text": json.dumps(proposal(site_id=OTHER_SITE))},
         "stored proposal is outside the current broker policy", Code.POLICY_REFUSED),
    ],
)
def test_a_stored_proposal_that_cannot_be_approved(broker, columns, detail, code):
    store, client = broker
    url = _request(client)
    credential = approve(client, url)
    _store(store, **columns)
    for response in (
        client.get(f"{url}/approval/options", headers=OPERATOR),
        client.post(f"{url}/approval", json=credential, headers=OPERATOR),
    ):
        _check(response, 409, f"{detail}; request a fresh proposal", code)


def test_the_passkey_of_an_approval(broker):
    store, client = broker
    url = _request(client)
    credential = approve(client, url)
    credential["credential"]["challenge"] = "wrong"
    response = client.post(f"{url}/approval", json=credential, headers=OPERATOR)
    _check(response, 409, "passkey assertion verification failed", Code.PASSKEY_REFUSED)
    store.connection.execute("DELETE FROM broker_passkeys")
    response = client.get(f"{url}/approval/options", headers=OPERATOR)
    _check(response, 409, "no registered passkeys", Code.NO_PASSKEY)


@pytest.mark.parametrize(
    ("values", "detail"),
    [
        (["policy", "reorder"], "repeated UniFi executor capabilities header is not allowed"),
        (["other"], "invalid UniFi executor capabilities header"),
    ],
)
def test_the_capabilities_header(broker, values, detail):
    headers = [*WORKER.items(), *(("x-unifi-executor-capabilities", value) for value in values)]
    for method, path in (("GET", "/v1/unifi/work"), ("GET", f"{UNKNOWN}/recovery"), ("POST", f"{UNKNOWN}/claim")):
        _check(broker[1].request(method, path, headers=headers), 400, detail, Code.INVALID_REQUEST)


LACKING = "executor does not advertise required capability"
ZONE = "firewall zone pair is outside the broker policy"
OUTSIDE = json.dumps(proposal(site_id=OTHER_SITE))


@pytest.mark.parametrize(
    ("until", "columns", "status", "detail", "code"),
    [
        ("pending", {}, 409, UNAVAILABLE, Code.REQUEST_STATE_CONFLICT),
        ("claimed", {}, 409, UNAVAILABLE, Code.REQUEST_STATE_CONFLICT),
        ("approved", {"text": "{}"}, 409, "stored proposal is no longer eligible for execution",
         Code.REQUEST_STATE_CONFLICT),
        ("approved", {"text": OUTSIDE}, 403, ZONE, Code.POLICY_REFUSED),
        ("approved", {"digest": "other"}, 409, "approval digest does not match", Code.DIGEST_MISMATCH),
        ("approved", {"text": json.dumps(reorder_proposal())}, 409, LACKING, Code.CAPABILITY_MISSING),
    ],
)
def test_claim_refusals(broker, until, columns, status, detail, code):
    store, client = broker
    url = _request(client, until=until)
    _store(store, **columns)
    _check(client.post(f"{url}/claim", headers=WORKER), status, detail, code)


@pytest.mark.parametrize(
    ("until", "columns", "status", "detail", "code"),
    [
        ("approved", {}, 409, "reconciliation is unavailable", Code.REQUEST_STATE_CONFLICT),
        ("claimed", {}, 409, "claim is still within its execution window", Code.REQUEST_STATE_CONFLICT),
        ("claimed", {"expires_at": 1, "digest": "other"}, 409, "approval digest does not match",
         Code.DIGEST_MISMATCH),
        ("claimed", {"expires_at": 1, "text": "{}"}, 409, "stored proposal cannot be reconciled",
         Code.REQUEST_STATE_CONFLICT),
        ("claimed", {"expires_at": 1, "text": OUTSIDE}, 403, ZONE, Code.POLICY_REFUSED),
        ("claimed", {"expires_at": 1, "text": json.dumps(reorder_proposal())}, 409, LACKING,
         Code.CAPABILITY_MISSING),
    ],
)
def test_recovery_refusals(broker, until, columns, status, detail, code):
    store, client = broker
    url = _request(client, until=until)
    _store(store, **columns)
    _check(client.get(f"{url}/recovery", headers=WORKER), status, detail, code)


@pytest.mark.parametrize(
    ("body", "observed", "detail"),
    [
        (proposal(), {"observed_list_id": TRAFFIC_LIST}, "policy operation cannot report observed_list_id"),
        (reorder_proposal(), {"observed_policy_id": RULE},
         "reorder operation cannot report observed_policy_id or observed_list_id"),
        (traffic_list_proposal(), {"observed_policy_id": RULE},
         "traffic-list operation cannot report observed_policy_id"),
    ],
)
def test_a_result_for_another_kind_of_operation(broker, body, observed, detail):
    url = _request(broker[1], body, until="claimed")
    response = broker[1].post(f"{url}/result", json=DONE | observed, headers=WORKER_V2)
    _check(response, 422, detail, Code.INVALID_REQUEST)


def test_a_result_without_a_claim_or_with_another_content(broker):
    _, client = broker
    response = client.post(f"{_request(client)}/result", json=DONE, headers=WORKER)
    _check(response, 409, NO_RESULT, Code.RESULT_CONFLICT)
    url = _request(client, until="claimed")
    assert client.post(f"{url}/result", json=DONE, headers=WORKER).status_code == 200
    response = client.post(f"{url}/result", json=DONE | {"state": "failed"}, headers=WORKER)
    _check(response, 409, NO_RESULT, Code.RESULT_CONFLICT)


SESSION = "/v1/operator/session"


@pytest.mark.parametrize("path", [f"{SESSION}/options", SESSION, "/v1/operator/logout"])
def test_a_wrong_origin_on_the_console(console, path):
    body = {"challenge_id": "x", "credential": {}}
    response = console[1].post(path, headers={"origin": "https://other.example.test"}, json=body)
    _check(response, 403, "valid origin header is required", Code.ACCESS_DENIED)


def test_sign_in_refusals(console):
    store, client = console
    response = client.post(SESSION, json={"challenge_id": "unknown", "credential": {}})
    _check(response, 409, "challenge is expired or missing", Code.PASSKEY_REFUSED)
    store.connection.execute("DELETE FROM broker_passkeys")
    _check(client.post(f"{SESSION}/options"), 409, "no registered passkeys", Code.NO_PASSKEY)


@pytest.mark.parametrize(
    ("changes", "operator", "detail"),
    [
        ({"challenge": "x"}, None, "passkey assertion verification failed"),
        ({"id": "unknown"}, None, "credential is not registered"),
        ({}, "other-operator", "credential operator mismatch"),
    ],
)
def test_a_sign_in_with_a_wrong_credential(console, monkeypatch, changes, operator, detail):
    store, client = console
    if operator:
        monkeypatch.setattr(_Verifier, "verify", lambda *_: (operator, 1))
    options = client.post(f"{SESSION}/options").json()
    credential = {"id": PASSKEY_ID, "challenge": options["options"]["challenge"]}
    body = {"challenge_id": options["challenge_id"], "credential": credential | changes}
    response = client.post(SESSION, json=body)
    _check(response, 409, detail, Code.PASSKEY_REFUSED)
    assert "set-cookie" not in response.headers
    assert store.connection.execute("SELECT COUNT(*) FROM broker_operator_sessions").fetchone()[0] == 0
    # The attempt used the challenge, so the right credential does not help now.
    monkeypatch.undo()
    _check(
        client.post(SESSION, json=body | {"credential": credential}),
        409,
        "challenge is expired or missing",
        Code.PASSKEY_REFUSED,
    )


def test_history_refusals(console):
    _, client = console
    url = "/v1/operator/requests"
    _check(client.get(url), 401, "operator authentication required", Code.AUTHENTICATION_REQUIRED)
    _sign_in(client)
    for query, detail in {
        "provider=x": "invalid provider filter",
        "status=x": "invalid status filter",
        f"q={'x' * 101}": "search query exceeds 100 characters",
        "limit=0": "limit must be between 1 and 100",
        "offset=-1": "offset must be non-negative",
    }.items():
        _check(client.get(f"{url}?{query}"), 400, detail, Code.INVALID_REQUEST)

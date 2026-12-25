"""Each refusal of the PVE and enrollment routes: status, text and code."""

from __future__ import annotations

import binascii
import json
import time
from contextlib import closing

import pytest
from fastapi.testclient import TestClient
from test_operator_ui import ORIGIN, PASSKEY_ID, PVE_REQ, _PveExtractor, _ssh_pubkey, _Verifier

from privilege_broker.core.canonical import b64encode
from privilege_broker.core.codes import Code, RefusedError
from privilege_broker.core.limits import PendingLimitError
from privilege_broker.core.passkeys import RegistrationResult
from privilege_broker.pve.authorization import LeaseSigner, Policy, VerifiedClient
from privilege_broker.pve.service import BrokerPasskey, BrokerStore, create_broker_app

BASE = "/v1/broker/requests"
ENROLLMENTS = "/v1/broker/enrollments"
KEY = _ssh_pubkey()
BOOTSTRAP = "test-enrollment-only"
UNKNOWN = "a0000000-0000-4000-8000-0000000000ff"
NOT_WAITING = "request is not awaiting approval"
NOT_PENDING = "enrollment is not pending"
REGISTRATION_FAILED = "passkey registration verification failed"
OTHER_CLIENT = "only the original requester identity and source can access this request"
MISSING = "challenge is expired or missing"


class _Signer:
    def sign(self, public_key: str, serial: str) -> str:
        return "synthetic-certificate"


class _Registration:
    def verify(self, credential, challenge, algorithms) -> RegistrationResult:
        if credential.get("id") != "new":
            raise ValueError("passkey registration verification failed")
        return RegistrationResult(PASSKEY_ID, b"pk-bytes", 0)


def _app(store, **options) -> TestClient:
    app = create_broker_app(
        store=store,
        signer=LeaseSigner.generate(),
        extractor=_PveExtractor(),
        rp_id="broker.example.test",
        origin=ORIGIN,
        verifier=_Verifier(),
        registration_verifier=_Registration(),
        cert_signer=_Signer(),
        enrollment_key=BOOTSTRAP,
        **{"enrollment_enabled": True, "policy": Policy({"ct.reboot": frozenset({9001})}, 7), **options},
    )
    return TestClient(app, base_url=ORIGIN, headers={"origin": ORIGIN}, client=("127.0.0.1", 40000))


@pytest.fixture
def broker(tmp_path):
    with closing(BrokerStore(tmp_path / "broker.sqlite3", BOOTSTRAP)) as store:
        yield store, _app(store)


def _passkey(store) -> None:
    if store.get_passkey(PASSKEY_ID) is None:
        store.add_passkey(BrokerPasskey(PASSKEY_ID, "operator-demo", b"pk-bytes", 1))


def _create(client, **changes):
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": KEY}
    return client.post(BASE, headers=PVE_REQ, json=body | changes)


def _credential(client, url: str, **changes) -> dict:
    challenge = client.get(f"{url}/approval/options").json()["challenge"]
    client_data = b64encode(json.dumps({"challenge": challenge}).encode())
    return {"id": PASSKEY_ID, "challenge": challenge, "response": {"clientDataJSON": client_data}} | changes


def _request(store, client, *, approved: bool = False, **columns) -> str:
    """Return the URL of a request, with *columns* changed in the database."""
    created = _create(client)
    assert created.status_code == 201
    request_id = created.json()["request_id"]
    url = f"{BASE}/{request_id}"
    if approved:
        _passkey(store)
        assert client.post(f"{url}/approval", json={"credential": _credential(client, url)}).status_code == 200
    for column, value in columns.items():
        store.connection.execute(f"UPDATE broker_requests SET {column} = ? WHERE request_id = ?", (value, request_id))
    return url


def _check(response, status: int, detail: str, code: Code) -> None:
    assert (response.status_code, response.json()) == (status, {"detail": detail, "code": code})


@pytest.mark.parametrize(
    ("changes", "detail", "code"),
    [
        ({"action": "ct.destroy"}, "action 'ct.destroy' is excluded", Code.POLICY_REFUSED),
        ({"ct_id": 9002}, "action 'ct.reboot' on CT 9002 is not permitted by the operate policy", Code.POLICY_REFUSED),
        ({"reason": " "}, "reason must contain 1 to 500 characters", Code.INVALID_REQUEST),
        ({"requester": " "}, "requester must contain 1 to 100 characters", Code.INVALID_REQUEST),
        ({"ssh_public_key": f" {KEY}"}, "invalid SSH public key: surrounding whitespace", Code.INVALID_REQUEST),
    ],
)
def test_create_refusals(broker, changes, detail, code):
    _check(_create(broker[1], **changes), 409, detail, code)


def test_the_text_of_the_pending_limit_does_not_change(broker, monkeypatch):
    """Clients of earlier releases know this case only by its text."""
    text = "too many pending requests for this identity; wait for a decision or for expiry"
    monkeypatch.setattr("privilege_broker.pve.service.MAX_PENDING_REQUESTS_PER_IDENTITY", 1)
    assert _create(broker[1]).status_code == 201
    _check(_create(broker[1]), 429, text, Code.PENDING_LIMIT_REACHED)
    assert str(PendingLimitError()) == text


CERTIFICATE = {"json": {"ssh_public_key": KEY}}
APPROVAL = {"json": {"credential": {}}}


@pytest.mark.parametrize(
    ("method", "path", "options", "status", "detail"),
    [
        ("GET", "", {"headers": PVE_REQ}, 409, "request not found"),
        ("GET", "/lease", {"headers": PVE_REQ}, 409, "request not found"),
        ("POST", "/certificate", {"headers": PVE_REQ} | CERTIFICATE, 409, "request not found"),
        ("POST", "/cancel", {"headers": PVE_REQ}, 409, "request not found"),
        ("GET", "/approval/options", {}, 409, "request not found"),
        ("POST", "/denial", {}, 409, "request not found"),
        ("GET", "/approval", {}, 404, "request not found"),
        ("GET", "/status", {}, 404, "not found"),
    ],
)
def test_an_unknown_request(broker, method, path, options, status, detail):
    response = broker[1].request(method, f"{BASE}/{UNKNOWN}{path}", **options)
    _check(response, status, detail, Code.REQUEST_NOT_FOUND)


@pytest.mark.parametrize(
    ("method", "path", "options", "status", "detail"),
    [
        ("GET", "", {}, 403, "access denied"),
        ("GET", "/lease", {}, 409, OTHER_CLIENT),
        ("POST", "/certificate", CERTIFICATE, 409, OTHER_CLIENT),
        ("POST", "/cancel", {}, 409, OTHER_CLIENT),
    ],
)
def test_the_request_of_another_client(broker, method, path, options, status, detail):
    store, client = broker
    url = _request(store, client, mtls_identity="another-agent")
    _check(client.request(method, url + path, headers=PVE_REQ, **options), status, detail, Code.ACCESS_DENIED)


@pytest.mark.parametrize("path", [f"{BASE}/{UNKNOWN}/approval", f"{BASE}/{UNKNOWN}/denial",
                                  f"{ENROLLMENTS}/{UNKNOWN}/complete"])
def test_a_wrong_origin(broker, path):
    response = broker[1].post(path, headers={"origin": "https://other.example.test"}, **APPROVAL)
    _check(response, 403, "valid origin header is required", Code.ACCESS_DENIED)


def test_status_refuses_an_unknown_state(broker):
    url = _request(*broker, status="other")
    _check(broker[1].get(url, headers=PVE_REQ), 409, "unknown broker request state", Code.REQUEST_STATE_CONFLICT)


LEASE_OVER = json.dumps({"expires_at": 1})


@pytest.mark.parametrize(
    ("path", "approved", "columns", "detail", "code"),
    [
        ("lease", False, {}, "request is not approved", Code.REQUEST_STATE_CONFLICT),
        ("lease", False, {"expires_at": 1}, "request has expired", Code.REQUEST_EXPIRED),
        ("lease", True, {"lease_json": None}, "no lease available", Code.REQUEST_STATE_CONFLICT),
        ("lease", True, {"lease_json": LEASE_OVER}, "lease has expired", Code.REQUEST_EXPIRED),
        ("lease", True, {"certificate_fetched": 1, "expires_at": 1}, "lease has expired", Code.REQUEST_EXPIRED),
        ("certificate", False, {}, "request is not approved", Code.REQUEST_STATE_CONFLICT),
        ("certificate", False, {"expires_at": 1}, "request has expired", Code.REQUEST_EXPIRED),
        ("certificate", True, {"lease_json": None}, "no active lease", Code.REQUEST_STATE_CONFLICT),
        ("certificate", True, {"lease_json": LEASE_OVER}, "lease has expired", Code.REQUEST_EXPIRED),
        ("certificate", True, {"certificate_fetched": 1}, "certificate has already been fetched",
         Code.CERTIFICATE_ALREADY_FETCHED),
        ("cancel", False, {"status": "denied"}, "request cannot be cancelled", Code.REQUEST_STATE_CONFLICT),
    ],
)
def test_the_state_of_the_request(broker, path, approved, columns, detail, code):
    store, client = broker
    url = f"{_request(store, client, approved=approved, **columns)}/{path}"
    if path == "lease":
        response = client.get(url, headers=PVE_REQ)
    else:
        response = client.post(url, headers=PVE_REQ, **(CERTIFICATE if path == "certificate" else {}))
    _check(response, 409, detail, code)


@pytest.mark.parametrize(
    ("key", "status", "detail", "code"),
    [
        ("", 400, "ssh_public_key is required", Code.INVALID_REQUEST),
        (f" {KEY}", 409, "invalid SSH public key: surrounding whitespace", Code.INVALID_REQUEST),
        (_ssh_pubkey(), 409, "public key fingerprint does not match the original request", Code.KEY_MISMATCH),
    ],
    # The keys are new in each process; parallel workers need equal test IDs.
    ids=["missing", "surrounding-whitespace", "another-key"],
)
def test_the_key_of_a_certificate_call(broker, key, status, detail, code):
    url = _request(*broker, approved=True)
    _check(broker[1].post(f"{url}/certificate", headers=PVE_REQ, json={"ssh_public_key": key}), status, detail, code)


@pytest.mark.parametrize(
    ("limit", "detail"), [("request", "request has expired"), ("lease", "lease has expired")]
)
def test_a_deadline_that_passes_during_signing(broker, monkeypatch, limit, detail):
    store, client = broker
    url = _request(store, client, approved=True)
    now = int(time.time())
    if limit == "lease":
        store.connection.execute("UPDATE broker_requests SET expires_at = ?", (now + 9999,))
    monkeypatch.setattr(_Signer, "sign", lambda *_: monkeypatch.setattr(time, "time", lambda: now + 5000) or "c")
    _check(client.post(f"{url}/certificate", headers=PVE_REQ, **CERTIFICATE), 409, detail, Code.REQUEST_EXPIRED)


@pytest.mark.parametrize(
    ("error", "logged"),
    [
        (ValueError("two\nlines"), "ValueError: 'two\\nlines'"),
        # The repr of this error contains the complete text.
        (UnicodeEncodeError("ascii", "private text \u00e9", 13, 14, "x"), "position 13: x"),
    ],
)
def test_an_error_inside_the_service_is_not_a_refusal(broker, monkeypatch, caplog, error, logged):
    def fail(*_):
        raise error

    url = _request(*broker, approved=True)
    monkeypatch.setattr(_Signer, "sign", fail)
    response = broker[1].post(f"{url}/certificate", headers=PVE_REQ, **CERTIFICATE)
    detail = "the broker has an internal error; contact the operator of the broker"
    _check(response, 409, detail, Code.INTERNAL_ERROR)
    [record] = [record for record in caplog.records if record.name == "privilege_broker.pve.service"]
    assert record.levelname == "ERROR"
    assert logged in record.getMessage()
    assert "private text" not in caplog.text


def test_a_decision_on_a_request_that_does_not_wait(broker):
    store, client = broker
    url = _request(store, client)
    _check(client.get(f"{url}/approval/options"), 409, "no registered passkeys", Code.NO_PASSKEY)
    _passkey(store)
    credential = _credential(client, url)
    store.connection.execute("UPDATE broker_requests SET status = 'cancelled'")
    for response in (
        client.get(f"{url}/approval/options"),
        client.post(f"{url}/denial"),
        client.post(f"{url}/approval", json={"credential": credential}),
    ):
        _check(response, 409, NOT_WAITING, Code.REQUEST_STATE_CONFLICT)


def test_approval_refuses_an_action_that_the_policy_no_longer_permits(broker):
    store, client = broker
    _passkey(store)
    url = _request(store, client, ct_id=9002)
    response = client.post(f"{url}/approval", json={"credential": _credential(client, url)})
    _check(response, 409, "operate lease cannot include action 'ct.reboot' on CT 9002", Code.POLICY_REFUSED)


@pytest.mark.parametrize(
    ("changes", "statement", "detail"),
    [
        ({"response": {}}, None, "credential client data is invalid"),
        ({"response": {"clientDataJSON": b64encode(b'{"challenge": "AAAA"}')}}, None, MISSING),
        ({}, "UPDATE broker_ceremonies SET expires_at = 1", MISSING),
        ({"id": "unknown"}, None, "credential is not registered"),
        ({"challenge": "wrong"}, None, "passkey assertion verification failed"),
    ],
    ids=["client-data", "unknown-challenge", "late", "unknown-passkey", "signature"],
)
def test_each_failure_of_the_passkey_check_has_one_code(broker, changes, statement, detail):
    store, client = broker
    _passkey(store)
    url = _request(store, client)
    credential = _credential(client, url, **changes)
    if statement:
        store.connection.execute(statement)
    _check(client.post(f"{url}/approval", json={"credential": credential}), 409, detail, Code.PASSKEY_REFUSED)


def test_a_passkey_of_another_operator_has_the_same_code(broker, monkeypatch):
    store, client = broker
    _passkey(store)
    url = _request(store, client)
    monkeypatch.setattr(_Verifier, "verify", lambda *_: ("another-operator", 2))
    response = client.post(f"{url}/approval", json={"credential": _credential(client, url)})
    _check(response, 409, "credential operator mismatch", Code.PASSKEY_REFUSED)


def _enroll(client, key: str | None = BOOTSTRAP, operator: str = "operator-demo"):
    headers = {} if key is None else {"x-broker-enrollment-key": key}
    return client.post(ENROLLMENTS, headers=headers, json={"operator": operator})


def _new_credential(client, url: str, credential_id: str = "new") -> dict:
    challenge = client.get(f"{url}/options").json()["challenge"]
    client_data = b64encode(json.dumps({"challenge": challenge}).encode())
    return {"id": credential_id, "response": {"clientDataJSON": client_data}}


def test_enrollment_start_refusals(broker):
    store, client = broker
    _check(_enroll(client, None), 401, "enrollment authentication required", Code.AUTHENTICATION_REQUIRED)
    _check(_enroll(client, "wrong"), 401, "enrollment authentication failed", Code.AUTHENTICATION_REQUIRED)
    _check(_enroll(client, operator=" "), 409, "name must contain 1 to 100 characters", Code.INVALID_REQUEST)


def test_enrollment_that_is_not_available_looks_the_same(broker):
    store, client = broker
    off = _enroll(_app(store, enrollment_enabled=False))
    _passkey(store)
    for response in (off, _enroll(client)):
        _check(response, 404, "not found", Code.ROUTE_NOT_FOUND)


def test_enrollment_completion_refusals(broker):
    store, client = broker

    def complete(url: str, credential_id: str = "new"):
        return client.post(f"{url}/complete", json={"credential": _new_credential(client, url, credential_id)})

    unknown = f"{ENROLLMENTS}/{UNKNOWN}"
    _check(client.get(f"{unknown}/options"), 409, NOT_PENDING, Code.REQUEST_STATE_CONFLICT)
    unknown_result = client.post(f"{unknown}/complete", json={"credential": {"id": "new"}})
    _check(unknown_result, 409, NOT_PENDING, Code.REQUEST_STATE_CONFLICT)
    first, second = (f"{ENROLLMENTS}/{_enroll(client).json()['enrollment_id']}" for _ in range(2))
    # The second enrollment replaced the first one.
    _check(client.get(f"{first}/options"), 409, NOT_PENDING, Code.REQUEST_STATE_CONFLICT)
    _check(complete(second, "bad"), 409, REGISTRATION_FAILED, Code.PASSKEY_REFUSED)
    known, unused = (_new_credential(client, second) for _ in range(2))
    _passkey(store)
    result = client.post(f"{second}/complete", json={"credential": known})
    _check(result, 409, "passkey is already registered", Code.PASSKEY_REFUSED)
    for table in ("broker_passkeys", "broker_passkey_records"):
        store.connection.execute(f"UPDATE {table} SET credential_id = 'other'")
    for result in (
        client.post(f"{second}/complete", json={"credential": unused}),
        client.get(f"{second}/options"),
        client.get(f"{unknown}/options"),
    ):
        _check(result, 409, "enrollment bootstrap is unavailable", Code.REQUEST_STATE_CONFLICT)


@pytest.mark.parametrize(
    ("error", "detail", "logged"),
    [
        (binascii.Error("Incorrect padding"), REGISTRATION_FAILED, "Error: 'Incorrect padding'"),
        (UnicodeEncodeError("ascii", "private text \u00e9", 13, 14, "x"), REGISTRATION_FAILED, "position 13: x"),
        (RefusedError("a text of the broker", Code.PASSKEY_REFUSED), "a text of the broker", None),
    ],
)
def test_an_enrollment_reply_has_no_text_of_a_library(broker, monkeypatch, caplog, error, detail, logged):
    def fail(*_):
        raise error

    _, client = broker
    url = f"{ENROLLMENTS}/{_enroll(client).json()['enrollment_id']}"
    credential = _new_credential(client, url)
    monkeypatch.setattr(_Registration, "verify", fail)
    _check(client.post(f"{url}/complete", json={"credential": credential}), 409, detail, Code.PASSKEY_REFUSED)
    messages = [record.getMessage() for record in caplog.records if record.name == "privilege_broker.core.ceremony"]
    assert [logged in message for message in messages] == ([True] if logged else [])
    assert "private text" not in caplog.text


def test_a_library_caller_still_gets_a_value_error(broker):
    client = VerifiedClient(identity="agent-demo", source_ip="192.0.2.10")
    with pytest.raises(ValueError, match="request not found") as refused:
        broker[0].cancel(UNKNOWN, client)
    assert isinstance(refused.value, RefusedError)
    assert refused.value.code is Code.REQUEST_NOT_FOUND

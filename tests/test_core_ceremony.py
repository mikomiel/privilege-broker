"""The passkey ceremony, on the PVE routes and with real WebAuthn messages."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import replace

import cbor2
import pytest
from fastapi.testclient import TestClient
from test_core_admins import _create, _enroll, _sign_in, broker, enrolled  # noqa: F401 - fixtures
from test_pve_webauthn import (  # noqa: F401 - service is a fixture
    ORIGIN,
    SoftwareAuthenticator,
    begin_approval,
    begin_enrollment,
    enroll,
    service,
)

from privilege_broker.core import ceremony, registrations
from privilege_broker.core.canonical import b64decode, b64encode
from privilege_broker.core.ceremony import MAX_OPEN_CEREMONIES, Ceremony, CeremonyError, Purpose, begin, decision
from privilege_broker.core.migrations import migrate
from privilege_broker.core.passkeys import BrokerPasskey, PasskeyStore
from privilege_broker.core.registrations import open_bootstrap
from privilege_broker.pve import service as pve

NOW = 1_000_000
MISSING = "challenge is expired or missing"
FAILED = "passkey assertion verification failed"


@pytest.fixture
def approval(service):  # noqa: F811
    """A pending PVE request, its open challenge and an enrolled authenticator."""
    client, store = service
    authenticator = enroll(client)
    return client, store, authenticator, *begin_approval(client)


def _approve(client, request_id, credential, **arguments):
    return client.post(f"/v1/broker/requests/{request_id}/approval", json={"credential": credential}, **arguments)


def _challenge(client, request_id):
    return client.get(f"/v1/broker/requests/{request_id}/approval/options").json()["challenge"]


def _refusals(store, subject):
    query = "SELECT summary FROM broker_audit_events WHERE request_id = ? AND event = 'passkey_ceremony_refused'"
    return [row["summary"] for row in store.connection.execute(query, (subject,))]


# -- The routes ------------------------------------------------------------


@pytest.mark.parametrize("origin", [None, "null", "https://other.example.test", f"{ORIGIN}/"])
def test_browser_decisions_need_the_exact_origin(service, origin) -> None:  # noqa: F811
    client, store = service
    headers = {} if origin is None else {"Origin": origin}
    foreign = TestClient(client.app, headers=headers)
    authenticator = SoftwareAuthenticator()
    enrollment_id, challenge = begin_enrollment(client)
    url = f"/v1/broker/enrollments/{enrollment_id}/complete"
    body = {"credential": authenticator.credential(challenge, registration=True, count=0)}
    refused = foreign.post(url, json=body)
    assert (refused.status_code, refused.json()["detail"]) == (403, "valid origin header is required")
    assert not store.has_passkey()
    assert client.post(url, json=body).status_code == 200

    request_id, challenge = begin_approval(client)
    credential = authenticator.credential(challenge)
    assert _approve(foreign, request_id, credential).status_code == 403
    assert _refusals(store, request_id) == []
    # The refusal came before the challenge was used up.
    assert _approve(client, request_id, credential).status_code == 200


@pytest.mark.parametrize(
    "changes",
    [{"origin": "https://other.example.test"}, {"uv": False}, {"count": 0}],
    ids=["wrong-origin", "no-user-verification", "counter"],
)
def test_failed_attempt_uses_up_the_challenge_and_a_new_one_works(approval, changes) -> None:
    client, store, authenticator, request_id, challenge = approval
    store.connection.execute("UPDATE broker_passkeys SET sign_count = 1")
    refused = _approve(client, request_id, authenticator.credential(challenge, **{"count": 2, **changes}))
    assert (refused.status_code, refused.json()["detail"]) == (409, FAILED)
    assert _refusals(store, request_id) == [f"pve-approval: {FAILED}"]

    again = _approve(client, request_id, authenticator.credential(challenge, count=2))
    assert (again.status_code, again.json()["detail"]) == (409, MISSING)
    # An unknown challenge does not fill the audit log.
    assert len(_refusals(store, request_id)) == 1
    assert store.get_broker_request(request_id)["lease_json"] is None

    new = authenticator.credential(_challenge(client, request_id), count=2)
    assert _approve(client, request_id, new).status_code == 200


def test_attempt_with_another_challenge_leaves_the_one_of_the_operator(approval) -> None:
    client, store, authenticator, request_id, challenge = approval
    for other in (b64encode(b"unknown"), _challenge(client, request_id)):
        attempt = SoftwareAuthenticator().credential(other)
        assert _approve(client, request_id, attempt).status_code == 409
    assert _refusals(store, request_id) == ["pve-approval: credential is not registered"]
    assert _approve(client, request_id, authenticator.credential(challenge)).status_code == 200


def test_challenge_of_a_request_with_the_same_digest_is_refused(approval) -> None:
    client, store, authenticator, first, _ = approval
    second, _ = begin_approval(client)
    row = store.connection.execute("SELECT * FROM broker_requests WHERE request_id = ?", (first,)).fetchone()
    copied = [name for name in row.keys() if name not in ("request_id", "created_at", "expires_at")]  # noqa: SIM118
    store.connection.execute(
        f"UPDATE broker_requests SET {', '.join(f'{name} = ?' for name in copied)} WHERE request_id = ?",
        (*(row[name] for name in copied), second),
    )
    credential = authenticator.credential(_challenge(client, second))
    refused = _approve(client, first, credential)
    assert (refused.status_code, refused.json()["detail"]) == (409, MISSING)
    assert store.get_broker_request(first)["status"] == "pending"
    assert _approve(client, second, credential).status_code == 200


def test_two_operators_do_not_cancel_each_other(approval) -> None:
    client, store, first, request_id, challenge = approval
    second = SoftwareAuthenticator()
    numbers = second.credential(b64encode(b"x"), registration=True, count=0)
    verified = pve.WebAuthnRegistrationVerifier("broker.example.test", ORIGIN).verify(numbers, b"x")
    store.add_passkey(BrokerPasskey(verified.credential_id, "second-demo", verified.public_key, 0))
    later = _challenge(client, request_id)
    assert _approve(client, request_id, first.credential(challenge)).status_code == 200
    refused = _approve(client, request_id, second.credential(later))
    assert (refused.status_code, refused.json()["detail"]) == (409, "request is not awaiting approval")
    assert store.get_broker_request(request_id)["approved_by"] == "operator-demo"
    assert _refusals(store, request_id) == ["pve-approval: request is not awaiting approval"]


def test_passkey_that_is_removed_during_the_ceremony_cannot_approve(approval, tmp_path) -> None:
    client, store, authenticator, request_id, challenge = approval
    transactions, removed = [], []
    # The route runs in another thread than the test.
    database = tmp_path / "broker.sqlite3"
    with closing(sqlite3.connect(database, isolation_level=None, check_same_thread=False)) as other:

        def remove_after_the_challenge_was_used(statement: str) -> None:
            if statement == "BEGIN IMMEDIATE":
                transactions.append(statement)
                if len(transactions) == 2:
                    removed.append(other.execute("DELETE FROM broker_passkeys").rowcount)

        store.connection.set_trace_callback(remove_after_the_challenge_was_used)
        refused = _approve(client, request_id, authenticator.credential(challenge))
        store.connection.set_trace_callback(None)
    assert removed == [1]
    assert (refused.status_code, refused.json()["detail"]) == (409, "credential is not registered")
    assert store.get_broker_request(request_id)["lease_json"] is None
    assert _refusals(store, request_id) == ["pve-approval: credential is not registered"]


@pytest.mark.parametrize(
    "response",
    [None, "text", {}, {"clientDataJSON": 1}, {"clientDataJSON": "ä"}, {"clientDataJSON": b64encode(b"[" * 150_000)}]
    + [{"clientDataJSON": b64encode(data)} for data in (b"\xff", b"[]", b'{"challenge": 1}', b"{}")],
)
def test_unreadable_client_data_changes_nothing(approval, response) -> None:
    client, store, authenticator, request_id, challenge = approval
    credential = authenticator.credential(challenge)
    refused = _approve(client, request_id, {**credential, "response": response})
    assert (refused.status_code, refused.json()["detail"]) == (409, "credential client data is invalid")
    assert _refusals(store, request_id) == []
    assert _approve(client, request_id, credential).status_code == 200


def test_passkey_of_another_operator_cannot_approve(approval, monkeypatch) -> None:
    client, store, authenticator, request_id, challenge = approval
    monkeypatch.setattr(pve.WebAuthnAssertionVerifier, "verify", lambda *_: ("other-demo", 1))
    refused = _approve(client, request_id, authenticator.credential(challenge))
    assert (refused.status_code, refused.json()["detail"]) == (409, "credential operator mismatch")
    assert _refusals(store, request_id) == ["pve-approval: credential operator mismatch"]
    assert store.get_broker_request(request_id)["status"] == "pending"
    assert store.list_passkeys()[0].sign_count == 0


def test_lease_that_expires_before_the_decision_is_refused(approval, monkeypatch) -> None:
    client, store, authenticator, request_id, challenge = approval
    create_lease = pve.LeaseFactory.create_lease

    def expired(*args, **kwargs):
        lease = create_lease(*args, **kwargs)
        return replace(lease, expires_at=lease.issued_at - 1)

    monkeypatch.setattr(pve.LeaseFactory, "create_lease", expired)
    refused = _approve(client, request_id, authenticator.credential(challenge))
    assert (refused.status_code, refused.json()["detail"]) == (409, "lease has expired")
    assert _refusals(store, request_id) == ["pve-approval: lease has expired"]
    request = store.get_broker_request(request_id)
    assert (request["status"], request["lease_json"]) == ("pending", None)
    assert store.list_passkeys()[0].sign_count == 0


def test_unexpected_error_leaves_an_event_without_its_text(approval, monkeypatch) -> None:
    client, store, authenticator, request_id, challenge = approval
    monkeypatch.setattr(pve, "pve_pickup_deadline", lambda *_: int("private text"))
    credential = authenticator.credential(challenge)
    assert _approve(client, request_id, credential).status_code == 409
    assert _refusals(store, request_id) == ["pve-approval: the decision failed"]
    assert store.list_passkeys()[0].sign_count == 0


@pytest.mark.parametrize("start", ["approval", "enrollment"])
def test_start_and_its_audit_event_commit_together(service, monkeypatch, start) -> None:  # noqa: F811
    client, store = service
    if start == "approval":
        enroll(client)
        request_id, _ = begin_approval(client)

    def fail(*_):
        raise sqlite3.OperationalError("synthetic failure")

    monkeypatch.setattr(pve if start == "approval" else registrations, "append_event", fail)
    before = [*store.connection.iterdump()]
    with pytest.raises(sqlite3.OperationalError, match="synthetic"):
        if start == "approval":
            store.begin_authentication(request_id)
        else:
            with store.transaction():
                open_bootstrap(store, "operator", NOW)
    assert [*store.connection.iterdump()] == before


def test_page_tells_the_operator_to_click_again(approval) -> None:
    client, _, _, request_id, _ = approval
    page = client.get(f"/v1/broker/requests/{request_id}/approval").text
    assert "approval: ['Not approved', 'Approve with passkey'], denial: ['Not denied', 'Deny']" in page
    assert 'Click "${button}" to try again.' in page
    assert "The result of this attempt is not known." in page
    assert "approval: 'the request is still pending, and a new attempt needs a new challenge'" in page
    assert "denial: 'the request is still pending'" in page
    assert "too many attempts, wait one minute" in page
    assert '<button id="approve">Approve with passkey</button>' in page
    assert '<button id="deny">Deny</button>' in page


# -- The form of authenticator data ----------------------------------------

#: The signature covers each of these values, so only the form is wrong.
TAGGED = {
    "tag": cbor2.CBORTag(65000, 1),
    "tag-in-list": [cbor2.CBORTag(65000, "x" * 10)],
    "tag-in-map": {"demo": cbor2.CBORTag(65000, 1)},
}
PLAIN_EXTENSIONS = cbor2.dumps({"demo": ["x" * 10, True, 24]})


def _record_calls(monkeypatch, name: str) -> list:
    """Return the list of the calls of one function of the `webauthn` package."""
    calls, function = [], getattr(pve, name)

    def record(*values, **arguments):
        calls.append((values, arguments))
        return function(*values, **arguments)

    monkeypatch.setattr(pve, name, record)
    return calls


def _decide_with_extensions(client, authenticator, route: str, extensions: bytes):
    if route == "sign-in":
        return _sign_in(client, authenticator, extensions=extensions)
    _, url, headers = _create(client, route)
    challenge = client.get(f"{url}/options", headers=headers).json()["challenge"]
    credential = authenticator.credential(challenge, extensions=extensions)
    return client.post(url, json={"credential": credential}, headers=headers)


@pytest.mark.parametrize("value", TAGGED.values(), ids=TAGGED)
@pytest.mark.parametrize("route", ["sign-in", "pve", "unifi"])
def test_assertion_with_a_tag_is_refused(enrolled, monkeypatch, route, value) -> None:  # noqa: F811
    store, client, authenticator = enrolled
    calls = _record_calls(monkeypatch, "verify_authentication_response")
    refused = _decide_with_extensions(client, authenticator, route, cbor2.dumps({"demo": value}))
    assert (refused.status_code, refused.json()["detail"]) == (409, FAILED)
    assert calls == []
    assert store.list_passkeys()[0].sign_count == 0


@pytest.mark.parametrize("route", ["sign-in", "pve", "unifi"])
def test_assertion_with_a_plain_extension_map_is_accepted(enrolled, monkeypatch, route) -> None:  # noqa: F811
    store, client, authenticator = enrolled
    calls = _record_calls(monkeypatch, "verify_authentication_response")
    assert _decide_with_extensions(client, authenticator, route, PLAIN_EXTENSIONS).status_code == 200
    assert len(calls) == 1
    assert store.list_passkeys()[0].sign_count == 1


@pytest.mark.parametrize("value", TAGGED.values(), ids=TAGGED)
@pytest.mark.parametrize("place", ["extensions", "key"])
def test_registration_with_a_tag_is_refused(broker, monkeypatch, place, value) -> None:  # noqa: F811
    store, client = broker
    names = ("parse_attestation_object", "verify_registration_response")
    calls = [_record_calls(monkeypatch, name) for name in names]
    changes = {"key_entries": {"demo": value}}
    if place == "extensions":
        changes = {"extensions": cbor2.dumps({"demo": value})}
    refused = _enroll(client, SoftwareAuthenticator(), **changes)
    assert (refused.status_code, refused.json()["detail"]) == (409, "passkey registration verification failed")
    assert calls == [[], []]
    assert not store.has_passkey()


def test_registration_with_a_plain_extension_map_is_accepted(broker) -> None:  # noqa: F811
    store, client = broker
    enrolled_now = _enroll(client, SoftwareAuthenticator(), extensions=PLAIN_EXTENSIONS, key_entries={"demo": 1})
    assert enrolled_now.status_code == 200
    assert store.has_passkey()


# -- The core module -------------------------------------------------------


class Accepts:
    """Accepts an assertion that holds exactly the expected challenge."""

    def verify(self, credential, challenge, passkey):
        if credential["demo"] != challenge:
            raise ValueError("another challenge")
        return passkey.operator, passkey.sign_count + 1


@pytest.fixture
def store(tmp_path):
    with closing(PasskeyStore(tmp_path / "ceremony.sqlite3")) as opened:
        migrate(opened)
        opened.add_passkey(BrokerPasskey("demo", "operator-demo", b"key", 0))
        yield opened


def _begin(store, purpose=Purpose.SIGN_IN, subject="demo", digest="d", now=NOW):
    with store.transaction():
        _, challenge = begin(store, purpose, subject, digest, now=now, expires_at=now + 60)
    client_data = b64encode(b'{"challenge": "%s"}' % b64encode(challenge).encode())
    return {"id": "demo", "demo": challenge, "response": {"clientDataJSON": client_data}}


def _decide(store, credential, purpose=Purpose.SIGN_IN, subject="demo", digest="d", now=NOW):
    with decision(store, purpose, subject, credential, now) as opened:
        return opened.verify(store, credential, digest, Accepts()).operator


@pytest.mark.parametrize("used", list(Purpose))
@pytest.mark.parametrize("begun", list(Purpose))
def test_challenge_works_only_for_its_purpose(store, begun, used) -> None:
    credential = _begin(store, begun)
    if used != begun:
        with pytest.raises(CeremonyError, match=MISSING):
            _decide(store, credential, used)
    assert _decide(store, credential, begun) == "operator-demo"


@pytest.mark.parametrize(
    "change",
    [{"purpose": Purpose.SIGN_IN}, {"subject": "b"}, {"nonce": bytes(32)}, {"expires_at": NOW + 1}, {"digest": "e"}],
    ids=lambda change: next(iter(change)),
)
def test_challenge_covers_every_field(change) -> None:
    fields = {"purpose": Purpose.PVE_APPROVAL, "subject": "a", "nonce": b"n" * 32, "expires_at": NOW, "digest": "d"}
    challenge, changed = (
        Ceremony(**{name: value for name, value in values.items() if name != "digest"}).challenge(values["digest"])
        for values in (fields, fields | change)
    )
    assert len(challenge) == 32
    assert challenge != changed


def test_decision_without_a_verified_passkey_is_refused(store) -> None:
    credential = _begin(store)
    with (
        pytest.raises(CeremonyError, match="no passkey was verified"),
        decision(store, Purpose.SIGN_IN, "demo", credential, NOW),
    ):
        store.connection.execute("DELETE FROM broker_passkeys")
    assert store.has_passkey()
    assert _refusals(store, "demo") == ["sign-in: no passkey was verified"]


def test_deadline_that_passes_in_the_decision_is_refused(store, monkeypatch) -> None:
    clock = [NOW + 60]
    monkeypatch.setattr(ceremony.time, "time", lambda: clock[0])
    credential = _begin(store)
    with (
        pytest.raises(CeremonyError, match=MISSING),
        decision(store, Purpose.SIGN_IN, "demo", credential) as opened,
    ):
        opened.verify(store, credential, "d", Accepts())
        clock[0] += 1
    assert store.list_passkeys()[0].sign_count == 0
    assert _refusals(store, "demo") == [f"sign-in: {MISSING}"]


def test_document_that_changed_is_refused(store) -> None:
    with pytest.raises(CeremonyError, match=FAILED):
        _decide(store, _begin(store), digest="changed")
    assert store.list_passkeys()[0].sign_count == 0


def test_expired_challenge_is_refused_with_one_event(store) -> None:
    on_time, late = _begin(store), _begin(store)
    assert _decide(store, on_time, now=NOW + 60) == "operator-demo"
    for now in (NOW + 61, NOW):
        # The clock moves back after the first refusal.
        with pytest.raises(CeremonyError, match=MISSING):
            _decide(store, late, now=now)
    events = store.connection.execute("SELECT event, summary FROM broker_audit_events").fetchall()
    assert [tuple(row) for row in events] == [("passkey_ceremony_refused", f"sign-in: {MISSING}")]


def test_new_ceremony_replaces_the_oldest_and_deletes_the_expired(store) -> None:
    expired = _begin(store, now=NOW - 61)
    other = _begin(store, subject="other")
    opened = [_begin(store) for _ in range(MAX_OPEN_CEREMONIES + 1)]
    count = "SELECT COUNT(*) FROM broker_ceremonies"
    assert store.connection.execute(count).fetchone()[0] == MAX_OPEN_CEREMONIES + 1
    for refused in (expired, opened[0]):
        with pytest.raises(CeremonyError, match=MISSING):
            _decide(store, refused, now=NOW)
    for usable in (opened[1], opened[-1]):
        assert _decide(store, usable) == "operator-demo"
    assert _decide(store, other, subject="other") == "operator-demo"


def test_challenge_is_random(store) -> None:
    first, second = _begin(store)["demo"], _begin(store)["demo"]
    assert first != second
    assert b64decode(b64encode(first)) == first
    assert ceremony.MAX_OPEN_CEREMONIES == 20

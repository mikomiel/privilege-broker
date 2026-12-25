"""Only an active passkey of an active admin signs in and approves, for both providers."""

from __future__ import annotations

import hashlib
import sqlite3
import time
from contextlib import closing

import pytest
from fastapi.testclient import TestClient
from test_operator_ui import PROXY_TOKEN, PVE_REQ, UNIFI_OP, _create_unifi_create, _PveExtractor, _ssh_pubkey
from test_pve_webauthn import BOOTSTRAP, ORIGIN, RP_ID, SoftwareAuthenticator
from test_unifi import DESTINATION, SITE, SOURCE

from privilege_broker.core.canonical import b64decode, b64encode
from privilege_broker.core.passkeys import BrokerPasskey
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore, WebAuthnRegistrationVerifier, create_broker_app
from privilege_broker.unifi import API_PREFIX, UniFiPolicy

HANDLE = hashlib.sha256(b"pve-broker:operator-demo").digest()
TABLES = {"pve": "broker_requests", "unifi": "unifi_broker_requests"}
SIGN_IN = "/v1/operator/session"

#: Each one ends the authority of all present passkeys. An earlier release
#: accepts only the first one, so a revocation always deletes the row too.
REVOCATIONS = {
    "row": "DELETE FROM broker_passkeys",
    "record": "UPDATE broker_passkey_records SET revoked_at = 1",
    "admin": "UPDATE broker_admins SET removed_at = 1",
    "no record": "DELETE FROM broker_passkey_records",
}


def _start(path) -> tuple[BrokerStore, TestClient]:
    store = BrokerStore(path, BOOTSTRAP)
    app = create_broker_app(
        store,
        LeaseSigner.generate(),
        extractor=_PveExtractor(),
        policy=Policy({"ct.reboot": frozenset({9001})}, 7),
        rp_id=RP_ID,
        origin=ORIGIN,
        enrollment_enabled=True,
        enrollment_key=BOOTSTRAP,
        unifi_policy=UniFiPolicy(
            requesters={"unifi-req": "192.0.2.10"},
            executor="unifi-exec",
            executor_sources=["192.0.2.11"],
            targets=[{"site_id": SITE, "source_zone": SOURCE, "destination_zone": DESTINATION}],
        ),
        unifi_operator_token=PROXY_TOKEN,
    )
    return store, TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN}, client=("127.0.0.1", 40000))


@pytest.fixture
def broker(tmp_path):
    store, client = _start(tmp_path / "broker.sqlite3")
    with closing(store):
        yield store, client


def _enroll(client, authenticator, **changes):
    started = client.post(
        "/v1/broker/enrollments", json={"operator": "operator-demo"}, headers={"X-Broker-Enrollment-Key": BOOTSTRAP}
    )
    assert started.status_code == 201, started.text
    url = f"/v1/broker/enrollments/{started.json()['enrollment_id']}"
    options = client.get(f"{url}/options").json()
    assert len(b64decode(options["user"]["id"])) == 64
    credential = authenticator.credential(options["challenge"], registration=True, count=0, **changes)
    return client.post(f"{url}/complete", json={"credential": credential})


@pytest.fixture
def enrolled(broker):
    authenticator = SoftwareAuthenticator()
    assert _enroll(broker[1], authenticator).status_code == 200
    return *broker, authenticator


def _add_admin(store, name: str) -> SoftwareAuthenticator:
    authenticator = SoftwareAuthenticator()
    numbers = authenticator.credential(b64encode(b"x"), registration=True, count=0)
    key = WebAuthnRegistrationVerifier(RP_ID, ORIGIN).verify(numbers, b"x")
    store.add_passkey(BrokerPasskey(key.credential_id, name, key.public_key, 0))
    return authenticator


def _create(client, provider: str) -> tuple[str, str, dict]:
    """Create a request and return its ID, its approval URL and the headers of the operator."""
    if provider == "unifi":
        request_id = _create_unifi_create(client)
        return request_id, f"{API_PREFIX}/{request_id}/approval", UNIFI_OP
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "Demo", "requester": "agent"}
    created = client.post("/v1/broker/requests", json=body | {"ssh_public_key": _ssh_pubkey()}, headers=PVE_REQ)
    assert created.status_code == 201, created.text
    request_id = created.json()["request_id"]
    return request_id, f"/v1/broker/requests/{request_id}/approval", {}


def _sign_in(client, authenticator, count=1, extensions=b"", **response):
    opened = client.post(f"{SIGN_IN}/options").json()
    credential = authenticator.credential(opened["options"]["challenge"], count=count, extensions=extensions)
    credential["response"].update(response)
    return client.post(SIGN_IN, json={"challenge_id": opened["challenge_id"], "credential": credential})


def _reference(authenticator) -> str:
    return hashlib.sha256(b64encode(authenticator.credential_id).encode()).hexdigest()


def _handle(store) -> str:
    """Return the user handle of the first admin."""
    return b64encode(store.connection.execute("SELECT user_handle FROM broker_admins ORDER BY rowid").fetchone()[0])


def _events(store, event: str) -> list[str]:
    rows = store.connection.execute("SELECT summary FROM broker_audit_events WHERE event = ?", (event,))
    return [row["summary"] for row in rows]


@pytest.mark.parametrize("provider", TABLES)
def test_fresh_installation_names_the_admin_and_the_passkey_of_an_approval(enrolled, provider) -> None:
    store, client, authenticator = enrolled
    admin = store.connection.execute("SELECT * FROM broker_admins").fetchone()
    record = store.connection.execute("SELECT * FROM broker_passkey_records").fetchone()
    assert (admin["display_name"], admin["created_by"]) == ("operator-demo", "bootstrap")
    assert len(admin["user_handle"]) == 64
    assert (record["name"], record["admin_id"], record["last_used_at"]) == ("Passkey 1", admin["admin_id"], None)
    assert admin["created_at"] == record["created_at"] > 0

    request_id, url, headers = _create(client, provider)
    challenge = client.get(f"{url}/options", headers=headers).json()["challenge"]
    # The name is only for display. A new name does not change the identity.
    store.connection.execute("UPDATE broker_admins SET display_name = 'new-name'")
    approved = client.post(url, json={"credential": authenticator.credential(challenge)}, headers=headers)
    assert approved.json() == {"status": "approved"}
    row = store.connection.execute(
        f"SELECT approved_by, approved_admin_id, approved_passkey FROM {TABLES[provider]} WHERE request_id = ?",
        (request_id,),
    ).fetchone()
    assert tuple(row) == ("new-name", admin["admin_id"], _reference(authenticator))
    assert store.connection.execute("SELECT last_used_at FROM broker_passkey_records").fetchone()[0] > 0


@pytest.mark.parametrize("revocation", REVOCATIONS)
@pytest.mark.parametrize("provider", TABLES)
def test_revocation_after_the_options_stops_the_approval(enrolled, tmp_path, provider, revocation) -> None:
    store, client, authenticator = enrolled
    request_id, url, headers = _create(client, provider)
    challenge = client.get(f"{url}/options", headers=headers).json()["challenge"]
    transactions = []
    # Another process revokes after the challenge was used and before the decision.
    database = sqlite3.connect(tmp_path / "broker.sqlite3", isolation_level=None, check_same_thread=False)
    with closing(database) as other:

        def revoke(statement: str) -> None:
            if statement == "BEGIN IMMEDIATE":
                transactions.append(statement)
                if len(transactions) == 2:
                    assert other.execute(REVOCATIONS[revocation]).rowcount == 1

        store.connection.set_trace_callback(revoke)
        refused = client.post(url, json={"credential": authenticator.credential(challenge)}, headers=headers)
        store.connection.set_trace_callback(None)
    assert len(transactions) >= 2
    assert (refused.status_code, refused.json()["detail"]) == (409, "credential is not registered")
    row = store.connection.execute(
        f"SELECT status, approved_admin_id FROM {TABLES[provider]} WHERE request_id = ?", (request_id,)
    ).fetchone()
    assert tuple(row) == ("pending", None)
    # Without an active passkey, nobody can start an approval or a sign-in.
    assert client.get(f"{url}/options", headers=headers).json()["code"] == "no_passkey"
    assert client.post(f"{SIGN_IN}/options").json()["code"] == "no_passkey"


@pytest.mark.parametrize("revocation", REVOCATIONS)
def test_revocation_ends_the_session(enrolled, revocation) -> None:
    store, client, authenticator = enrolled
    assert _sign_in(client, authenticator).json()["operator"] == "operator-demo"
    session = store.connection.execute("SELECT * FROM broker_operator_sessions").fetchone()
    assert session["session_id"]
    assert session["credential_id"] == b64encode(authenticator.credential_id)
    assert client.get("/v1/operator/requests").status_code == 200
    store.connection.execute(REVOCATIONS[revocation])
    assert client.get("/v1/operator/requests").status_code == 401


def test_session_of_an_earlier_release_is_not_valid(enrolled) -> None:
    store, client, authenticator = enrolled
    _sign_in(client, authenticator)
    store.connection.execute("UPDATE broker_operator_sessions SET session_id = NULL, admin_id = NULL")
    assert client.get("/v1/operator/requests").status_code == 401


@pytest.mark.parametrize("provider", TABLES)
def test_two_admins_on_one_request(enrolled, provider) -> None:
    store, client, first = enrolled
    second = _add_admin(store, "second-demo")
    request_id, url, headers = _create(client, provider)
    earlier, later = (client.get(f"{url}/options", headers=headers).json()["challenge"] for _ in range(2))
    # A passkey with the handle of the other admin is refused.
    wrong = second.credential(later)
    wrong["response"]["userHandle"] = _handle(store)
    assert client.post(url, json={"credential": wrong}, headers=headers).status_code == 409
    approved = client.post(url, json={"credential": first.credential(earlier)}, headers=headers)
    assert approved.status_code == 200, approved.text
    names = store.connection.execute(f"SELECT approved_by FROM {TABLES[provider]}").fetchall()
    assert [row[0] for row in names] == ["operator-demo"]
    assert _events(store, "passkey_ceremony_refused") == [
        f"{provider}-approval: user handle does not belong to the passkey"
    ]


@pytest.mark.parametrize("handle", [None, "", "own"], ids=["none", "empty", "own"])
def test_user_handle_that_is_missing_or_right_is_accepted(enrolled, handle) -> None:
    store, client, authenticator = enrolled
    handle = _handle(store) if handle == "own" else handle
    assert _sign_in(client, authenticator, userHandle=handle).status_code == 200


@pytest.mark.parametrize("handle", [b64encode(b"other"), "ä", 1, [], {}, False])
def test_user_handle_that_is_wrong_is_refused(enrolled, handle) -> None:
    store, client, authenticator = enrolled
    refused = _sign_in(client, authenticator, userHandle=handle)
    assert (refused.status_code, refused.json()["code"]) == (409, "passkey_refused")
    assert _events(store, "passkey_ceremony_refused") == ["sign-in: user handle does not belong to the passkey"]


EMBEDDED = [{"crossOrigin": True}, {"crossOrigin": "false"}, {"topOrigin": "https://other.example.test"}]


@pytest.mark.parametrize("client_data", EMBEDDED)
def test_assertion_from_an_embedded_page_is_refused(enrolled, client_data) -> None:
    _, client, authenticator = enrolled
    _, url, _ = _create(client, "pve")
    challenge = client.get(f"{url}/options").json()["challenge"]
    refused = client.post(url, json={"credential": authenticator.credential(challenge, client_data=client_data)})
    assert (refused.status_code, refused.json()["detail"]) == (409, "passkey assertion verification failed")


@pytest.mark.parametrize("client_data", EMBEDDED)
def test_registration_from_an_embedded_page_is_refused(broker, client_data) -> None:
    store, client = broker
    refused = _enroll(client, SoftwareAuthenticator(), client_data=client_data)
    assert (refused.status_code, refused.json()["detail"]) == (409, "passkey registration verification failed")
    assert not store.has_passkey()


def test_passkey_with_a_record_cannot_be_enrolled_again(broker) -> None:
    store, client = broker
    authenticator = SoftwareAuthenticator()
    store.connection.execute(
        "INSERT INTO broker_passkey_records (credential_id, admin_id, name, public_key, revoked_at) "
        "VALUES (?, 'removed', 'Passkey 1', x'00', 1)",
        (b64encode(authenticator.credential_id),),
    )
    refused = _enroll(client, authenticator)
    assert (refused.status_code, refused.json()["detail"]) == (409, "passkey is already registered")


def _enroll_with_an_earlier_release(path, authenticator) -> None:
    """Store what release 0.7.0 stores at the end of an enrollment."""
    credential = authenticator.credential(b64encode(b"x"), registration=True, count=0)
    key = WebAuthnRegistrationVerifier(RP_ID, ORIGIN).verify(credential, b"x")
    with closing(sqlite3.connect(path)) as release, release:
        release.execute(
            "INSERT INTO broker_passkeys VALUES (?, 'operator-demo', ?, 0)", (key.credential_id, key.public_key)
        )
        release.execute("INSERT OR IGNORE INTO broker_bootstrap_state VALUES ('consumed', ?)", (int(time.time()),))


def test_passkey_that_an_earlier_release_enrolled_is_adopted_once(tmp_path) -> None:
    path = tmp_path / "broker.sqlite3"
    _start(path)[0].close()
    authenticator = SoftwareAuthenticator()
    _enroll_with_an_earlier_release(path, authenticator)
    for count in (1, 2):
        store, client = _start(path)
        with closing(store):
            signed_in = _sign_in(client, authenticator, count, userHandle=b64encode(HANDLE))
            assert signed_in.json()["operator"] == "operator-demo"
            reference = _reference(authenticator)[:16]
            assert _events(store, "passkey_adopted") == [f"passkey {reference} of operator-demo"]
            assert store.connection.execute("SELECT COUNT(*) FROM broker_admins").fetchone()[0] == 1


def test_passkey_without_a_record_gets_no_authority_after_the_first_admin(enrolled, tmp_path) -> None:
    store, _, first = enrolled
    # Also a removed admin counts, or the row of a removed admin could return.
    store.connection.execute("UPDATE broker_admins SET removed_at = 1")
    other = SoftwareAuthenticator()
    _enroll_with_an_earlier_release(tmp_path / "broker.sqlite3", other)
    again, client = _start(tmp_path / "broker.sqlite3")
    with closing(again):
        assert again.list_passkeys() == []
        assert client.post(f"{SIGN_IN}/options").json()["code"] == "no_passkey"
        assert _events(again, "passkey_without_admin") == [f"passkey {_reference(other)[:16]} of operator-demo"]
        assert _events(again, "passkey_adopted") == []

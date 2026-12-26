"""A registered passkey is only a candidate: it is unique, it matches the offer, and it has no authority."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

import pytest
from test_core_admin_changes import _apply, admins  # noqa: F401
from test_core_admin_removal import _propose
from test_core_admins import (  # noqa: F401
    REVOCATIONS,
    SIGN_IN,
    TABLES,
    _create,
    _enroll,
    _events,
    _handle,
    _sign_in,
    _start,
    broker,
    enrolled,
)
from test_core_algorithms import NUMBERS, Authenticator
from test_core_migrations import _create as _database
from test_core_migrations import _fill
from test_pve_webauthn import ORIGIN, RP_ID, SoftwareAuthenticator, begin_enrollment

from privilege_broker.core import migrations, registrations
from privilege_broker.core.algorithms import PASSKEY_ALGORITHMS
from privilege_broker.core.canonical import b64encode, sha256
from privilege_broker.core.ceremony import CeremonyError
from privilege_broker.core.codes import Code
from privilege_broker.core.maintenance import Maintenance
from privilege_broker.core.migrations import SchemaVersionError, migrate
from privilege_broker.core.registrations import (
    LIFETIME_SECONDS,
    RegistrationKey,
    RegistrationPurpose,
    accept_registration,
    begin_registration,
    end_registration,
    expiry_job,
    open_addition,
    open_bootstrap,
    open_invitation,
    open_recovery,
    require_candidate,
)
from privilege_broker.core.store import Store
from privilege_broker.pve.service import WebAuthnRegistrationVerifier

VERIFIER = WebAuthnRegistrationVerifier(RP_ID, ORIGIN)
#: The list of an added passkey without the older algorithms, as the design gives it.
OFFER = [NUMBERS[name] for name in ("ML-DSA-87", "ML-DSA-65", "ML-DSA-44", "ES384", "RS256")]
ALL = [*OFFER, NUMBERS["ES256"]]
NOW = 1000
DUPLICATE = "passkey is already registered"
UNSUPPORTED = "this authenticator cannot be used"
MISSING = "challenge is expired or missing"
NOT_OPEN = "registration is not open"


def _open(store, opener, *values, now=NOW, **options) -> RegistrationKey:
    with store.transaction():
        return opener(store, *values, now=now, **options)


def _invite(store, actor, name="new-demo", algorithms=ALL, now=NOW) -> RegistrationKey:
    return _open(store, open_invitation, actor.admin_id, name, algorithms, now=now)


def _credential(store, key, authenticator, now=NOW, **changes) -> dict:
    challenge = b64encode(begin_registration(store, key, now).challenge)
    return authenticator.credential(challenge, registration=True, count=0, **changes)


def _accept(store, key, authenticator=None, now=NOW, **changes) -> str:
    credential = _credential(store, key, authenticator or SoftwareAuthenticator(), now, **changes)
    return accept_registration(store, key, credential, VERIFIER, now)


def _rows(store) -> list[sqlite3.Row]:
    return store.connection.execute("SELECT * FROM broker_registrations ORDER BY rowid").fetchall()


# -- The flow of each purpose ----------------------------------------------


def test_each_purpose_gives_a_candidate_with_its_own_deadline(admins) -> None:  # noqa: F811
    store, first, _ = admins
    keys = {
        "bootstrap": _open(store, open_bootstrap, "Boot"),
        "add": _open(store, open_addition, first.id, ALL),
        "invitation": _invite(store, first, " Zoe\u0308 "),
        "recovery": _open(store, open_recovery, admin_id=first.admin_id),
    }
    assert {row["purpose"]: row["expires_at"] - NOW for row in _rows(store)} == {
        "bootstrap": 300,
        "add": 600,
        "invitation": 86400,
        "recovery": 900,
    }
    handle = store.connection.execute(
        "SELECT user_handle FROM broker_admins WHERE admin_id = ?", (first.admin_id,)
    ).fetchone()[0]
    names = {"bootstrap": "Boot", "add": "operator-demo", "invitation": "Zoë", "recovery": "operator-demo"}
    active = {passkey.credential_id for passkey in store.list_passkeys()}
    for purpose, key in keys.items():
        assert (key.token is not None) == (purpose in ("invitation", "recovery"))
        start = begin_registration(store, key, NOW)
        assert start.name == names[purpose]
        assert {passkey.credential_id for passkey in start.exclude} == active
        if purpose in ("add", "recovery"):
            assert start.user_handle == handle
        else:
            assert len(start.user_handle) == 64
        offered = PASSKEY_ALGORITHMS if purpose in ("bootstrap", "recovery") else ALL
        assert start.algorithms == [int(algorithm) for algorithm in offered]
        authenticator = SoftwareAuthenticator()
        code = _accept(store, key, authenticator)
        with store.transaction():
            candidate = require_candidate(store, key.registration_id, NOW, code)
        assert candidate["credential_id"] == b64encode(authenticator.credential_id)
    assert {passkey.credential_id for passkey in store.list_passkeys()} == active
    assert len(_events(store, "passkey_candidate_registered")) == 4


def test_token_is_stored_only_as_a_hash_and_no_secret_is_in_the_audit_log(admins) -> None:  # noqa: F811
    store, first, _ = admins
    key = _invite(store, first)
    authenticator = SoftwareAuthenticator()
    code = _accept(store, key, authenticator)
    assert _rows(store)[0]["token_hash"] == sha256(key.token.encode())
    dump = "\n".join(store.connection.iterdump())
    summaries = " ".join(row[0] for row in store.connection.execute("SELECT summary FROM broker_audit_events"))
    assert key.token not in dump and code not in dump and key.token not in repr(key)
    assert b64encode(authenticator.credential_id) not in summaries


def test_registration_needs_its_own_key(admins) -> None:  # noqa: F811
    store, first, second = admins
    invitation, addition = _invite(store, first), _open(store, open_addition, first.id, ALL)
    for key in (
        RegistrationKey(invitation.registration_id),
        RegistrationKey(token="unknown"),
        RegistrationKey(token=addition.registration_id),
        RegistrationKey(addition.registration_id),
        RegistrationKey(addition.registration_id, second.id),
    ):
        with pytest.raises(CeremonyError, match=NOT_OPEN):
            begin_registration(store, key, NOW)
        with pytest.raises(CeremonyError, match=NOT_OPEN):
            accept_registration(store, key, {}, VERIFIER, NOW)
    # An unknown key must not fill the audit log.
    assert _events(store, "passkey_registration_refused") == []


def test_ended_session_cannot_continue_its_registration(admins) -> None:  # noqa: F811
    store, first, _ = admins
    key = _open(store, open_addition, first.id, ALL)
    credential = _credential(store, key, SoftwareAuthenticator())
    store.connection.execute("DELETE FROM broker_operator_sessions WHERE session_id = ?", (first.id,))
    with pytest.raises(CeremonyError, match="session is not active") as refused:
        accept_registration(store, key, credential, VERIFIER, NOW)
    assert refused.value.code is Code.AUTHENTICATION_REQUIRED
    with pytest.raises(CeremonyError, match="session is not active"):
        _open(store, open_addition, first.id, ALL)


# -- Refused passkeys ------------------------------------------------------


@pytest.mark.parametrize("place", ["active", "record", "candidate"])
def test_passkey_that_is_known_in_any_place_is_refused(admins, place) -> None:  # noqa: F811
    store, first, second = admins
    authenticator = second.authenticator
    if place == "record":
        _apply(store, first, _propose(store, first, "admin.remove", admin=second.admin_id))
        assert store.get_passkey(b64encode(authenticator.credential_id)) is None
    elif place == "candidate":
        authenticator = SoftwareAuthenticator()
        _accept(store, _invite(store, first, "other-demo"), authenticator)
    key = _invite(store, first)
    with pytest.raises(CeremonyError, match=DUPLICATE):
        _accept(store, key, authenticator)
    assert _events(store, "passkey_ceremony_refused") == [f"registration: {DUPLICATE}"]
    # The registration stays open for another authenticator.
    assert _accept(store, key)


def test_passkey_of_an_expired_candidate_can_be_registered(admins) -> None:  # noqa: F811
    store, first, _ = admins
    authenticator = SoftwareAuthenticator()
    _accept(store, _open(store, open_addition, first.id, ALL), authenticator)
    key = _invite(store, first)
    assert _accept(store, key, authenticator, now=NOW + 601)
    assert [row["registration_id"] for row in _rows(store)] == [key.registration_id]


@pytest.mark.parametrize(
    ("name", "label"),
    [("ES256", None), ("EdDSA", None), ("ES256", NUMBERS["ES384"]), ("RS256-2047", None)],
    ids=["ES256 not offered", "EdDSA not offered", "wrong curve", "short RSA key"],
)
def test_key_that_does_not_match_the_offer_is_refused(admins, name, label) -> None:  # noqa: F811
    store, first, _ = admins
    key = _invite(store, first, algorithms=OFFER)
    with pytest.raises(CeremonyError, match=UNSUPPORTED):
        _accept(store, key, Authenticator(name, label))
    assert _rows(store)[0]["credential_id"] is None
    # The bootstrap does not offer ES384, but this list does.
    assert _accept(store, key, Authenticator("ES384"))


def test_changed_registration_makes_the_challenge_invalid(admins) -> None:  # noqa: F811
    store, first, _ = admins
    key = _invite(store, first)
    credential = _credential(store, key, SoftwareAuthenticator())
    store.connection.execute("UPDATE broker_registrations SET name = 'other'")
    with pytest.raises(CeremonyError, match="registration verification failed"):
        accept_registration(store, key, credential, VERIFIER, NOW)


# -- One use ---------------------------------------------------------------


def test_failed_attempt_uses_up_the_challenge_but_not_the_link(admins) -> None:  # noqa: F811
    store, first, _ = admins
    key, authenticator = _invite(store, first), SoftwareAuthenticator()
    good = _credential(store, key, authenticator)
    bad = {**good, "response": {**good["response"], "attestationObject": ""}}
    with pytest.raises(CeremonyError, match="registration verification failed"):
        accept_registration(store, key, bad, VERIFIER, NOW)
    with pytest.raises(CeremonyError, match=MISSING):
        accept_registration(store, key, good, VERIFIER, NOW)
    assert _accept(store, key, authenticator)


def test_challenge_of_another_registration_is_refused(admins) -> None:  # noqa: F811
    store, first, _ = admins
    mine, other = _invite(store, first), _invite(store, first, "other-demo")
    credential = _credential(store, other, SoftwareAuthenticator())
    with pytest.raises(CeremonyError, match=MISSING):
        accept_registration(store, mine, credential, VERIFIER, NOW)
    # The attempt did not use up the challenge.
    assert accept_registration(store, other, credential, VERIFIER, NOW)


def test_first_success_uses_the_link(admins) -> None:  # noqa: F811
    store, first, _ = admins
    key = _invite(store, first)
    later = _credential(store, key, SoftwareAuthenticator())
    _accept(store, key)
    for attempt in (
        lambda: begin_registration(store, key, NOW),
        lambda: accept_registration(store, key, later, VERIFIER, NOW),
    ):
        with pytest.raises(CeremonyError, match="registration is already used"):
            attempt()
    assert _events(store, "passkey_registration_refused") == ["registration is already used"] * 2


def test_two_results_for_one_registration_from_two_processes(admins, tmp_path) -> None:  # noqa: F811
    store, first, _ = admins
    key = _invite(store, first)
    credentials = [_credential(store, key, SoftwareAuthenticator()) for _ in range(2)]
    start = Barrier(2)

    def accept(position: int) -> str:
        with closing(_start(tmp_path / "broker.sqlite3")[0]) as process:
            waited = []

            def wait(statement: str) -> None:
                # Both found the registration open. The second transaction is the decision.
                if statement == "BEGIN IMMEDIATE":
                    waited.append(statement)
                    if len(waited) == 2:
                        start.wait(20)

            process.connection.set_trace_callback(wait)
            try:
                accept_registration(process, key, credentials[position], VERIFIER, NOW)
            except CeremonyError as exc:
                return str(exc)
            return "accepted"

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(accept, range(2))) == ["accepted", "registration is already used"]
    assert len(_events(store, "passkey_candidate_registered")) == 1


# -- Deadline, limits and end ----------------------------------------------


@pytest.mark.parametrize("purpose", RegistrationPurpose)
def test_expired_registration_is_refused_and_then_deleted(admins, purpose) -> None:  # noqa: F811
    store, first, _ = admins
    key = {
        "bootstrap": lambda: _open(store, open_bootstrap, "Boot"),
        "add": lambda: _open(store, open_addition, first.id, ALL),
        "invitation": lambda: _invite(store, first),
        "recovery": lambda: _open(store, open_recovery, name="Rescue"),
    }[purpose]()
    end = NOW + LIFETIME_SECONDS[purpose]
    # A challenge does not outlast its registration.
    credential = _credential(store, key, SoftwareAuthenticator(), now=end)
    assert store.connection.execute("SELECT expires_at FROM broker_ceremonies").fetchone()[0] == end
    for attempt in (
        lambda: begin_registration(store, key, end + 1),
        lambda: accept_registration(store, key, credential, VERIFIER, end + 1),
    ):
        with pytest.raises(CeremonyError, match="registration is expired"):
            attempt()
    expire = expiry_job(store)
    assert expire(end) is False and len(_rows(store)) == 1
    assert expire(end + 1) is False and _rows(store) == []


def test_expired_candidate_cannot_be_confirmed(admins) -> None:  # noqa: F811
    store, first, _ = admins
    key = _invite(store, first)
    code = _accept(store, key)
    with pytest.raises(CeremonyError, match="no open candidate"):
        require_candidate(store, key.registration_id, NOW + 86401, code)


def test_service_deletes_expired_registrations(admins, enrolled, monkeypatch) -> None:  # noqa: F811
    store, first, _ = admins
    _invite(store, first)
    runs = []
    monkeypatch.setattr(Maintenance, "_repeat", lambda self: runs.append(self.run()))
    with enrolled[1]:
        pass
    assert runs and _rows(store) == []


def test_number_of_open_registrations_is_bounded(admins) -> None:  # noqa: F811
    store, first, second = admins
    for number in range(5):
        _invite(store, first, f"new-{number}")
    with pytest.raises(CeremonyError, match="too many invitations"):
        _invite(store, second)
    for _ in range(2):
        _open(store, open_bootstrap, "Boot")
        _open(store, open_recovery, name="Rescue")
        for session in (first, second):
            last = _open(store, open_addition, session.id, ALL)
    purposes = [row["purpose"] for row in _rows(store)]
    assert {purpose: purposes.count(purpose) for purpose in RegistrationPurpose} == {
        "bootstrap": 1,
        "recovery": 1,
        "add": 2,
        "invitation": 5,
    }
    assert _rows(store)[-1]["registration_id"] == last.registration_id
    # An expired invitation gives its place free.
    assert _invite(store, second, now=NOW + 86401)


def test_name_in_use_is_refused_except_for_a_recovery(admins) -> None:  # noqa: F811
    store, first, _ = admins
    with pytest.raises(CeremonyError, match="already in use"):
        _invite(store, first, "SECOND-demo")
    with pytest.raises(CeremonyError, match="already in use"):
        _open(store, open_bootstrap, "second-demo")
    assert _open(store, open_recovery, name="second-demo")
    with pytest.raises(CeremonyError, match="hidden character"):
        _open(store, open_recovery, name="a\u202eb")
    with pytest.raises(CeremonyError, match="admin does not exist"):
        _open(store, open_recovery, admin_id="unknown")
    for options in ({}, {"admin_id": first.admin_id, "name": "Rescue"}):
        with pytest.raises(CeremonyError, match="an admin or a name"):
            _open(store, open_recovery, **options)


def test_end_deletes_only_a_registration_of_the_given_purpose(admins) -> None:  # noqa: F811
    store, first, _ = admins
    recovery, invitation = _open(store, open_recovery, admin_id=first.admin_id), _invite(store, first)
    for key in (recovery, RegistrationKey("unknown")):
        with pytest.raises(CeremonyError, match=NOT_OPEN), store.transaction():
            end_registration(store, RegistrationPurpose.INVITATION, key.registration_id, NOW)
    with store.transaction():
        end_registration(store, RegistrationPurpose.INVITATION, invitation.registration_id, NOW)
    assert [row["purpose"] for row in _rows(store)] == ["recovery"]
    assert _events(store, "passkey_registration_ended") == ["invitation"]
    with pytest.raises(CeremonyError, match=NOT_OPEN):
        begin_registration(store, invitation, NOW)


def test_removed_admin_loses_open_registrations_but_not_a_recovery(admins) -> None:  # noqa: F811
    store, first, second = admins
    _open(store, open_addition, second.id, ALL)
    _invite(store, second)
    recovery = _open(store, open_recovery, admin_id=second.admin_id)
    kept = [_open(store, open_addition, first.id, ALL), _invite(store, first, "other-demo"), recovery]
    _apply(store, first, _propose(store, first, "admin.remove", admin=second.admin_id))
    assert {row["registration_id"] for row in _rows(store)} == {key.registration_id for key in kept}
    # The recovery continues for the removed admin.
    assert _accept(store, recovery)
    assert begin_registration(store, _open(store, open_recovery, admin_id=second.admin_id), NOW).name == "second-demo"


# -- Comparison code -------------------------------------------------------


def test_comparison_code_has_a_fixed_form() -> None:
    codes = {
        registrations._comparison_code(*values)
        for values in (("r", "c", b"k"), ("s", "c", b"k"), ("r", "d", b"k"), ("r", "c", b"l"))
    }
    # Each of the three values changes the code.
    assert len(codes) == 4
    assert all(len(code) == 12 and not set(code) - set("0123456789ABCDEFGHJKMNPQRSTVWXYZ") for code in codes)
    # A page and a host command of different releases must agree.
    assert registrations._comparison_code("r", "c", b"k") == "C4CWD24S9WE4"


@pytest.mark.parametrize("purpose", ["invitation", "recovery"])
def test_linked_candidate_needs_the_right_code(admins, purpose) -> None:  # noqa: F811
    store, first, _ = admins
    key = _invite(store, first) if purpose == "invitation" else _open(store, open_recovery, name="Rescue")
    with pytest.raises(CeremonyError, match="no open candidate"):
        require_candidate(store, key.registration_id, NOW, "0" * 12)
    code = _accept(store, key)
    wrong = ("1" if code[0] == "0" else "0") + code[1:]
    for value in (None, "", wrong, code[:-1], code + "0", "é" * 12):
        with pytest.raises(CeremonyError, match="comparison code does not match"):
            require_candidate(store, key.registration_id, NOW, value)
    typed = f"{code[:4]}-{code[4:8]} {code[8:]}".lower().replace("0", "o").replace("1", "l")
    assert require_candidate(store, key.registration_id, NOW, typed)["registration_id"] == key.registration_id


def test_added_candidate_needs_no_code_but_refuses_a_wrong_one(admins) -> None:  # noqa: F811
    store, first, _ = admins
    key = _open(store, open_addition, first.id, ALL)
    _accept(store, key)
    assert require_candidate(store, key.registration_id, NOW)
    with pytest.raises(CeremonyError, match="comparison code does not match"):
        require_candidate(store, key.registration_id, NOW, "wrong")


# -- No authority ----------------------------------------------------------


@pytest.mark.parametrize("purpose", RegistrationPurpose)
def test_candidate_cannot_sign_in_or_approve(admins, enrolled, purpose) -> None:  # noqa: F811
    store, first, _ = admins
    client, candidate = enrolled[1], SoftwareAuthenticator()
    key = {
        "bootstrap": lambda: _open(store, open_bootstrap, "Boot"),
        "add": lambda: _open(store, open_addition, first.id, ALL),
        "invitation": lambda: _invite(store, first),
        "recovery": lambda: _open(store, open_recovery, admin_id=first.admin_id),
    }[purpose]()
    _accept(store, key, candidate)
    sessions = store.connection.execute("SELECT COUNT(*) FROM broker_operator_sessions").fetchone()[0]
    refused = _sign_in(client, candidate)
    assert (refused.status_code, refused.json()["detail"]) == (409, "credential is not registered")
    assert store.connection.execute("SELECT COUNT(*) FROM broker_operator_sessions").fetchone()[0] == sessions
    for provider, table in TABLES.items():
        _, url, headers = _create(client, provider)
        options = client.get(f"{url}/options", headers=headers).json()
        assert b64encode(candidate.credential_id) not in str(options)
        credential = candidate.credential(options["challenge"])
        refused = client.post(url, json={"credential": credential}, headers=headers)
        assert (refused.status_code, refused.json()["detail"]) == (409, "credential is not registered")
        assert store.connection.execute(f"SELECT status FROM {table}").fetchone()[0] == "pending"


def test_only_a_candidate_does_not_count_as_a_passkey(broker) -> None:  # noqa: F811
    store, client = broker
    _accept(store, _open(store, open_bootstrap, "Boot"))
    assert not store.has_passkey()
    assert client.post("/v1/operator/session/options").json()["code"] == "no_passkey"
    # A new enrollment replaces the candidate.
    assert _enroll(client, SoftwareAuthenticator()).status_code == 200


# -- Bootstrap: the only registration without a candidate --------------------

ENROLLMENTS = "/v1/broker/enrollments"
CLOSED = "enrollment bootstrap is unavailable"


def _complete(client, enrollment_id, challenge, authenticator=None):
    credential = (authenticator or SoftwareAuthenticator()).credential(challenge, registration=True, count=0)
    return client.post(f"{ENROLLMENTS}/{enrollment_id}/complete", json={"credential": credential})


def test_bootstrap_creates_the_first_admin_with_the_stored_handle(broker) -> None:  # noqa: F811
    store, client = broker
    enrollment_id, challenge = begin_enrollment(client)
    options = client.get(f"{ENROLLMENTS}/{enrollment_id}/options").json()
    handle, authenticator = _rows(store)[0]["user_handle"], SoftwareAuthenticator()
    assert options["user"]["id"] == b64encode(handle)
    assert _complete(client, enrollment_id, challenge, authenticator).status_code == 200
    assert _handle(store) == b64encode(handle)
    assert _rows(store) == []
    # An earlier release reads only these two tables.
    row = store.connection.execute("SELECT * FROM broker_passkeys").fetchone()
    assert (row["credential_id"], row["operator"]) == (b64encode(authenticator.credential_id), "operator-demo")
    assert store.connection.execute("SELECT COUNT(*) FROM broker_bootstrap_state").fetchone()[0] == 1
    assert _sign_in(client, authenticator, userHandle=b64encode(handle)).status_code == 200


WRITES = {
    "candidate": "UPDATE ON broker_registrations",
    "bootstrap": "INSERT ON broker_bootstrap_state",
    "admin": "INSERT ON broker_admins",
    "record": "INSERT ON broker_passkey_records",
    "passkey": "INSERT ON broker_passkeys",
    "end": "DELETE ON broker_registrations",
    "enrolled": "INSERT ON broker_audit_events WHEN NEW.event = 'passkey_enrolled'",
    "completed": "INSERT ON broker_audit_events WHEN NEW.event = 'enrollment_bootstrap_completed'",
}


@pytest.mark.parametrize("write", WRITES.values(), ids=WRITES)
def test_bootstrap_that_fails_at_a_write_leaves_nothing(broker, write) -> None:  # noqa: F811
    store, client = broker

    def content() -> list[str]:
        ignored = ("broker_ceremonies", "sqlite_sequence", "passkey_ceremony_refused")
        return [line for line in store.connection.iterdump() if not any(name in line for name in ignored)]

    enrollment_id, challenge = begin_enrollment(client)
    before = content()
    store.connection.execute(f"CREATE TEMP TRIGGER fail BEFORE {write} BEGIN SELECT RAISE(ABORT, 'synthetic'); END")
    with pytest.raises(sqlite3.IntegrityError, match="synthetic"):
        _complete(client, enrollment_id, challenge)
    store.connection.execute("DROP TRIGGER fail")
    assert content() == before
    assert _events(store, "passkey_ceremony_refused") == ["registration: the decision failed"]
    challenge = client.get(f"{ENROLLMENTS}/{enrollment_id}/options").json()["challenge"]
    assert _complete(client, enrollment_id, challenge).status_code == 200


def test_two_results_for_one_bootstrap_from_two_processes(broker, tmp_path) -> None:  # noqa: F811
    store, client = broker
    enrollment_id, first = begin_enrollment(client)
    second = client.get(f"{ENROLLMENTS}/{enrollment_id}/options").json()["challenge"]
    start = Barrier(2)

    def complete(challenge: str) -> tuple[int, str | None]:
        process, browser = _start(tmp_path / "broker.sqlite3")
        with closing(process):
            waited = []

            def wait(statement: str) -> None:
                # Both found the enrollment open. The second transaction is the decision.
                if statement == "BEGIN IMMEDIATE":
                    waited.append(statement)
                    if len(waited) == 2:
                        start.wait(20)

            process.connection.set_trace_callback(wait)
            reply = _complete(browser, enrollment_id, challenge)
            return reply.status_code, reply.json().get("detail")

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(complete, (first, second)), key=str) == [(200, None), (409, CLOSED)]
    for table in ("broker_admins", "broker_passkeys", "broker_passkey_records", "broker_bootstrap_state"):
        assert store.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 1
    assert len(_events(store, "enrollment_bootstrap_completed")) == 1


def test_enrollment_that_an_earlier_release_started_must_start_again(broker) -> None:  # noqa: F811
    store, client = broker
    store.connection.execute(
        "INSERT INTO broker_enrollments (enrollment_id, operator, challenge, status, expires_at) "
        "VALUES ('earlier', 'operator-demo', ?, 'pending', 9999999999)",
        (b"c" * 32,),
    )
    for refused in (
        client.get(f"{ENROLLMENTS}/earlier/options"),
        _complete(client, "earlier", b64encode(b"c" * 32)),
    ):
        assert (refused.status_code, refused.json()["detail"]) == (409, "enrollment is not pending")
    assert client.post(f"{SIGN_IN}/options").json()["code"] == "no_passkey"
    assert _enroll(client, SoftwareAuthenticator()).status_code == 200


# -- Schema step -----------------------------------------------------------


def test_step_10_adds_an_empty_table_and_keeps_the_passkeys(tmp_path) -> None:
    path = _database(tmp_path / "broker.sqlite3", "step-9", 9)
    before = _fill(path)
    with closing(Store(path)) as store:
        migrate(store)
        assert _rows(store) == []
        passkeys = store.connection.execute("SELECT * FROM broker_passkeys").fetchall()
        assert [dict(row) for row in passkeys] == before["broker_passkeys"]


def test_return_to_an_earlier_release_gives_a_candidate_no_authority(admins, tmp_path, monkeypatch) -> None:  # noqa: F811
    """This is what "Return to an earlier release" in ``docs/database.md`` says."""
    store, first, _ = admins
    authenticator = SoftwareAuthenticator()
    _accept(store, _invite(store, first), authenticator)
    # Release 0.7.0 ignores the number and accepts each row of this table.
    rows = store.connection.execute("SELECT credential_id FROM broker_passkeys").fetchall()
    assert len(rows) == 2 and b64encode(authenticator.credential_id) not in {row[0] for row in rows}
    current = len(migrations.STEPS)
    monkeypatch.setattr(migrations, "STEPS", migrations.STEPS[:9])
    with closing(Store(tmp_path / "broker.sqlite3")) as release:
        with pytest.raises(SchemaVersionError, match=f"schema number {current}, but this release knows only 9"):
            migrate(release)
        assert release.connection.total_changes == 0

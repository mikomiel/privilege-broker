"""Recovery on the host: a link, a comparison code, and one transaction that gives the authority."""

from __future__ import annotations

import os
import re
import sqlite3
import time
from contextlib import closing

import pytest
from test_core_admin_changes import _apply, _propose, admins  # noqa: F401
from test_core_admins import _add_admin, _enroll, _events, _reference, _sign_in, broker, enrolled  # noqa: F401
from test_core_migrations import LAST, _create
from test_pve_admin_command import ES256, _dump, _refused, _rows, _run, path  # noqa: F401
from test_pve_webauthn import BOOTSTRAP, ORIGIN, SoftwareAuthenticator
from test_registration_page import COMPLETE, _begin, _grouped

from privilege_broker.core.admins import MAX_ADMINS, propose_change
from privilege_broker.core.canonical import b64encode
from privilege_broker.core.registrations import open_invitation
from privilege_broker.pve import admin_command

NAME = "operator-demo"


@pytest.fixture(autouse=True)
def origin(path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("PVE_BROKER_ORIGIN", ORIGIN)


def _start(capsys, *target: str) -> str:
    """Return the token of a new link."""
    output = _run(capsys, "recover", "start", *(target or ("--admin", NAME)))
    (token,) = re.findall(rf"^Link: {ORIGIN}/v1/broker/register#(\S+)$", output, re.MULTILINE)
    assert output.count(token) == 1
    assert re.search(r"^Valid until: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC$", output, re.MULTILINE)
    return token


def _register(client, token: str, authenticator=None) -> str:
    """Register a passkey through the page routes and return the comparison code."""
    done = client.post(COMPLETE, json=_begin(client, token, authenticator))
    assert done.status_code == 200, done.text
    return done.json()["comparison_code"]


def _finish(capsys, code: str, *options: str) -> str:
    return _run(capsys, "recover", "finish", "--code", code, *options)


def _finish_refused(capsys, path, code: str, *options: str) -> str:  # noqa: F811
    """Refuse without a change, except for one audit row."""
    ignored = "broker_audit_events|broker_event_totals|sqlite_sequence"

    def state() -> list[str]:
        return [line for line in _dump(path) if not re.search(ignored, line)]

    before = state()
    error = _refused(capsys, command=("recover", "finish", "--code", code, *options))
    assert state() == before
    return error


def _active(store) -> dict[str, str]:
    return {key.operator: key.credential_id for key in store.list_passkeys()}


def _admin_id(store, name: str = NAME) -> str:
    return store.connection.execute("SELECT admin_id FROM broker_admins WHERE display_name = ?", (name,)).fetchone()[0]


def _remove(store, actor, name: str) -> None:
    params = {"admin": _admin_id(store, name)}
    _apply(store, actor, propose_change(store, actor.id, "admin.remove", params, origin=ORIGIN))


# -- The complete way ------------------------------------------------------


def test_finish_accepts_the_code_in_the_groups_that_the_page_shows(path, enrolled, capsys) -> None:  # noqa: F811
    client = enrolled[1]
    code = _register(client, _start(capsys))
    assert f"Recovered admin: {NAME}\n" in _finish(capsys, _grouped(code))


@pytest.mark.parametrize("revoked", [False, True])
def test_new_passkey_replaces_the_earlier_ones_in_the_running_service(path, enrolled, capsys, revoked) -> None:  # noqa: F811
    store, client, old = enrolled
    spare, other, new = _add_admin(store, NAME), _add_admin(store, "second-demo"), SoftwareAuthenticator()
    assert _sign_in(client, old).status_code == 200
    identity = _rows(store, "broker_admins", "admin_id, user_handle, display_name, created_at")
    if revoked:
        for key in (old, spare):
            _run(capsys, "revoke", _reference(key), "--last")
    token = _start(capsys)
    code = _register(client, token, new)
    assert _sign_in(client, new).status_code == 409
    output = _finish(capsys, f" {code[:4]}-{code[4:].lower()} ")
    assert f"Recovered admin: {NAME}\nNew passkey: {_reference(new)}\n" in output
    assert "sign in one time" in output and "'list'" in output and "not picked up" in output

    assert client.get("/v1/operator/requests").status_code == 401
    for key in (old, spare):
        assert _sign_in(client, key, 5).status_code == 409
    assert _sign_in(client, new).status_code == 200
    assert _sign_in(client, other).status_code == 200
    assert _rows(store, "broker_admins", "admin_id, user_handle, display_name, created_at") == identity
    assert _rows(store, "broker_registrations") == []
    assert store.bootstrap_closed()
    event = _rows(store, "broker_identity_events", "kind, actor, target, document, signature")[-1]
    assert event == ("admin.recover", "host", _admin_id(store), None, None)
    assert _events(store, "admin_recovered") == [f"host, target {_admin_id(store)}, passkey {_reference(new)[:16]}"]
    # The same code does not work again.
    assert "no recovery is open" in _finish_refused(capsys, path, code)


@pytest.mark.parametrize("bootstrap", ["open", "consumed"])
def test_new_admin_without_any_passkey(broker, capsys, bootstrap) -> None:  # noqa: F811
    """The state of the enrollment has no effect. The recovery closes it."""
    store, client = broker
    if bootstrap == "consumed":
        assert store.consume_bootstrap(BOOTSTRAP)
    new = SoftwareAuthenticator()
    _finish(capsys, _register(client, _start(capsys, "--new-admin", " New demo "), new))
    assert _active(store) == {"New demo": b64encode(new.credential_id)}
    assert _rows(store, "broker_admins", "created_by, removed_at") == [("host", None)]
    store.connection.execute("DELETE FROM broker_passkeys")
    assert not store.consume_bootstrap(BOOTSTRAP)


def test_token_is_only_in_the_output_of_start(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, _ = enrolled
    token = _start(capsys)
    code = _register(client, token)
    outputs = [_finish_refused(capsys, path, "wrong"), _finish(capsys, code), _run(capsys, "list")]
    for text in (*outputs, "\n".join(store.connection.iterdump())):
        assert token not in text


# -- Refusals --------------------------------------------------------------


def test_stranger_who_used_the_link_gets_no_authority(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, old = enrolled
    stranger = SoftwareAuthenticator()
    code = _register(client, _start(capsys), stranger)
    # The real person has no code of this registration, for example only one from before.
    for wrong in ("0" * 12, "", code[:-1], f"{code}0"):
        assert "comparison code does not match" in _finish_refused(capsys, path, wrong)
    assert _events(store, "passkey_registration_refused") == ["recovery: comparison code does not match"] * 4
    new = SoftwareAuthenticator()
    second = _register(client, _start(capsys), new)
    assert "comparison code does not match" in _finish_refused(capsys, path, code)
    _finish(capsys, second)
    assert _active(store) == {NAME: b64encode(new.credential_id)}
    assert _sign_in(client, stranger).status_code == _sign_in(client, old, 2).status_code == 409


def test_finish_needs_an_open_recovery_with_a_passkey(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, _ = enrolled
    assert "no recovery is open" in _finish_refused(capsys, path, "0" * 12)
    token = _start(capsys)
    assert "registration has no open candidate" in _finish_refused(capsys, path, "0" * 12)
    code = _register(client, token)
    store.connection.execute("UPDATE broker_registrations SET expires_at = ?", (int(time.time()) - 1,))
    assert "no recovery is open" in _finish_refused(capsys, path, code)


def test_candidate_of_another_purpose_cannot_be_finished(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, _ = enrolled
    with store.transaction():
        key = open_invitation(store, _admin_id(store), "Invited", [-7], int(time.time()))
    assert "no recovery is open" in _finish_refused(capsys, path, _register(client, key.token), "--remove-others")


WRITES = {
    "remove": "UPDATE ON broker_admins",
    "revoke": "DELETE ON broker_passkeys",
    "session": "DELETE ON broker_operator_sessions",
    "bootstrap": "INSERT ON broker_bootstrap_state",
    "record": "INSERT ON broker_passkey_records",
    "passkey": "INSERT ON broker_passkeys",
    "event": "INSERT ON broker_identity_events WHEN NEW.kind = 'admin.recover'",
    "audit": "INSERT ON broker_audit_events WHEN NEW.event = 'admin_recovered'",
    "end": "DELETE ON broker_registrations WHEN OLD.purpose = 'recovery'",
}


@pytest.mark.parametrize("write", WRITES.values(), ids=WRITES)
def test_finish_that_fails_at_a_write_leaves_everything(path, enrolled, admins, capsys, write) -> None:  # noqa: F811
    store = admins[0]
    code = _register(enrolled[1], _start(capsys))
    store.connection.execute(f"CREATE TRIGGER fail BEFORE {write} BEGIN SELECT RAISE(ABORT, 'synthetic'); END")
    before = _dump(path)
    command = ("recover", "finish", "--code", code, "--remove-others")
    assert "synthetic" in _refused(capsys, command=command)
    assert _dump(path) == before
    store.connection.execute("DROP TRIGGER fail")
    _finish(capsys, code, "--remove-others")


# -- Other admins ----------------------------------------------------------


@pytest.mark.parametrize("attack", ["remove", "remove and take the name", "limit"])
def test_hostile_admin_cannot_stop_the_recovery(path, enrolled, admins, capsys, attack) -> None:  # noqa: F811
    store, _, hostile = admins
    client, admin_id, new = enrolled[1], _admin_id(store), SoftwareAuthenticator()
    token = _start(capsys)
    _remove(store, hostile, NAME)
    if attack == "remove and take the name":
        _apply(store, hostile, _propose(store, hostile, NAME.upper()))
    elif attack == "limit":
        for number in range(MAX_ADMINS - 1):
            _add_admin(store, f"demo-{number}")
    code = _register(client, token, new)
    if attack != "remove":
        problem = "name is already in use" if "name" in attack else "too many admins are active"
        error = _finish_refused(capsys, path, code)
        assert problem in error and "--remove-others" in error
        _finish(capsys, code, "--remove-others")
        assert _active(store) == {NAME: b64encode(new.credential_id)}
    else:
        _finish(capsys, code)
        assert set(_active(store)) == {NAME, "second-demo"}
    active = "SELECT admin_id FROM broker_admins WHERE display_name = ? AND removed_at IS NULL"
    assert store.connection.execute(active, (NAME,)).fetchone()[0] == admin_id
    assert _sign_in(client, new).status_code == 200


def test_remove_others_leaves_only_the_recovered_admin(path, enrolled, admins, capsys) -> None:  # noqa: F811
    store, first, second = admins
    now = int(time.time())
    store.connection.execute("INSERT INTO broker_passkeys VALUES ('later', 'earlier-release', ?, 0)", (ES256,))
    for session in (first, second):
        _propose(store, session)
        with store.transaction():
            open_invitation(store, session.admin_id, f"Invited by {session.id}", [-7], now)
    # Neither belongs to an admin that is present.
    with store.transaction():
        open_invitation(store, "unknown", "Invited by nobody", [-7], now)
    store.connection.execute(
        "INSERT INTO broker_operator_sessions (token_hash, operator, created_at, expires_at, admin_id, session_id) "
        "VALUES ('old', 'x', 0, ?, 'unknown', 'old')",
        (now + 900,),
    )
    code = _register(enrolled[1], _start(capsys))
    assert "Removed other admins: 1. All sessions ended.\n" in _finish(capsys, code, "--remove-others")
    assert set(_active(store)) == {NAME}
    for table, rows in (("broker_passkeys", 1), ("broker_operator_sessions", 0), ("broker_identity_pending", 0),
                        ("broker_registrations", 0)):
        assert len(_rows(store, table)) == rows, table
    assert _rows(store, "broker_identity_events", "kind, actor") == [
        ("admin.bootstrap", "bootstrap"),
        ("admin.remove", "host"), ("passkey.revoke", "host"), ("admin.recover", "host"),
    ]
    assert _events(store, "admin_removed") == [f"host, target {second.admin_id}"]


def test_recovery_ends_only_the_open_work_of_its_admin(path, enrolled, admins, capsys) -> None:  # noqa: F811
    store, first, second = admins
    for session in (first, second):
        _propose(store, session)
        with store.transaction():
            open_invitation(store, session.admin_id, f"Invited by {session.id}", [-7], int(time.time()))
    _finish(capsys, _register(enrolled[1], _start(capsys)))
    assert _rows(store, "broker_registrations", "created_by") == [(second.admin_id,)]
    assert _rows(store, "broker_identity_pending", "session_id") == [(second.id,)]
    assert _rows(store, "broker_operator_sessions", "session_id") == [(second.id,)]


@pytest.mark.parametrize("removes", [False, True])
def test_new_admin_with_the_name_of_an_active_one(path, enrolled, capsys, removes) -> None:  # noqa: F811
    store, client, _ = enrolled
    earlier, new = _admin_id(store), SoftwareAuthenticator()
    code = _register(client, _start(capsys, "--new-admin", NAME.upper()), new)
    if not removes:
        assert "name is already in use" in _finish_refused(capsys, path, code)
        return
    _finish(capsys, code, "--remove-others")
    assert _active(store) == {NAME.upper(): b64encode(new.credential_id)}
    assert _admin_id(store, NAME.upper()) != earlier


@pytest.mark.parametrize("admins_before", [MAX_ADMINS - 1, MAX_ADMINS])
def test_limit_of_active_admins(path, enrolled, capsys, admins_before) -> None:  # noqa: F811
    store, client, _ = enrolled
    for number in range(admins_before - 1):
        _add_admin(store, f"demo-{number}")
    code = _register(client, _start(capsys, "--new-admin", "New demo"))
    if admins_before == MAX_ADMINS:
        assert "too many admins are active" in _finish_refused(capsys, path, code)
        # The recovery of a present admin adds none.
        code = _register(client, _start(capsys))
    _finish(capsys, code)
    assert len(_active(store)) == MAX_ADMINS


def test_migrated_name_that_breaks_the_present_rules_stays_valid(path, admins, enrolled, capsys) -> None:  # noqa: F811
    store, _, second = admins
    store.connection.execute("UPDATE broker_admins SET display_name = 'old\u200bname' WHERE display_name = ?", (NAME,))
    token = _start(capsys, "--admin", "old⟦U+200B⟧name")
    _remove(store, second, "old\u200bname")
    assert "Recovered admin: old⟦U+200B⟧name\n" in _finish(capsys, _register(enrolled[1], token))


# -- Start -----------------------------------------------------------------


def test_removed_admin_can_be_named_and_an_active_one_comes_first(path, admins, enrolled, capsys) -> None:  # noqa: F811
    store, _, second = admins
    removed = _admin_id(store)
    _remove(store, second, NAME)
    _start(capsys)
    assert _rows(store, "broker_registrations", "admin_id") == [(removed,)]
    _add_admin(store, NAME)
    _start(capsys)
    ((present,),) = _rows(store, "broker_registrations", "admin_id")
    assert present != removed
    store.connection.execute("UPDATE broker_admins SET removed_at = 1")
    error = _refused(capsys, command=("recover", "start", "--admin", NAME))
    assert "more than one admin has this name" in error


@pytest.mark.parametrize(
    ("target", "problem"),
    [
        (("--admin", "unknown"), "no admin has this name"),
        (("--admin", ""), "no admin has this name"),
        (("--new-admin", " "), "name must contain 1 to 100 characters"),
        (("--new-admin", "a\u200bb"), "name contains a hidden character"),
    ],
)
def test_start_refuses_a_wrong_name(path, enrolled, capsys, target, problem) -> None:  # noqa: F811
    before = _dump(path)
    assert problem in _refused(capsys, command=("recover", "start", *target))
    assert _dump(path) == before


def test_start_that_fails_keeps_the_open_recovery(path, enrolled, capsys) -> None:  # noqa: F811
    _start(capsys)
    enrolled[0].connection.execute(
        "CREATE TRIGGER fail BEFORE INSERT ON broker_audit_events BEGIN SELECT RAISE(ABORT, 'synthetic'); END"
    )
    before = _dump(path)
    assert "synthetic" in _refused(capsys, command=("recover", "start", "--admin", NAME))
    assert _dump(path) == before


@pytest.mark.parametrize(
    "value",
    [None, "http://broker.example.test", f"{ORIGIN}/", f"{ORIGIN}/a", "https://", "https://a@b", "https://A.test",
     f"{ORIGIN}\x1b[2J", f"{ORIGIN}:x", f"{ORIGIN}:443", "https://192.0.2.10", "http://127.0.0.1:8765"],
)
def test_start_refuses_a_wrong_origin_before_the_database_is_opened(path, monkeypatch, capsys, value) -> None:  # noqa: F811
    monkeypatch.delenv("PVE_BROKER_ORIGIN")
    if value:
        monkeypatch.setenv("PVE_BROKER_ORIGIN", value)
    monkeypatch.setattr(admin_command, "open_database", lambda path: pytest.fail("the database was opened"))
    error = _refused(capsys, 2, ("recover", "start", "--new-admin", "demo"))
    assert "PVE_BROKER_ORIGIN " + ("must be an https:// origin" if value else "is not set") in error


COMMANDS = [("recover", "start", "--new-admin", "demo"), ("recover", "finish", "--code", "0")]


@pytest.mark.parametrize("command", COMMANDS)
def test_database_that_this_release_did_not_open_is_refused(path, capsys, command) -> None:  # noqa: F811
    _create(path, f"step-{LAST - 1}", LAST - 1)
    before = _dump(path)
    assert "this release did not open the database yet" in _refused(capsys, command=command)
    assert _dump(path) == before


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("account", ["root", "other"])
def test_another_account_is_refused(path, monkeypatch, capsys, command, account) -> None:  # noqa: F811
    _create(path, f"step-{LAST}", LAST)
    if account == "root" and os.geteuid() == 0:
        os.chown(path, 65534, -1)
    monkeypatch.setattr("os.geteuid", lambda: 0 if account == "root" else path.stat().st_uid + 1)
    before = path.read_bytes()
    assert "run it as the account of the service" in _refused(capsys, command=command)
    assert path.read_bytes() == before


def test_finish_waits_for_a_decision_of_the_service(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, _ = enrolled
    code = _register(client, _start(capsys))
    with closing(sqlite3.connect(path, isolation_level=None)) as other:
        other.execute("BEGIN IMMEDIATE")
        with pytest.MonkeyPatch.context() as patch:
            real = admin_command.finish_recovery

            def finish(*values, **options):
                values[0].connection.execute("PRAGMA busy_timeout = 1")
                return real(*values, **options)

            patch.setattr(admin_command, "finish_recovery", finish)
            assert "database is locked" in _refused(capsys, command=("recover", "finish", "--code", code))
        other.execute("ROLLBACK")
    _finish(capsys, code)
    assert len(_active(store)) == 1

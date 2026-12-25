"""The host command shows the admins of a database, and changes only what it is told to."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import subprocess
import sys
from contextlib import closing

import cbor2
import pytest
from test_core_admins import BOOTSTRAP, _add_admin, _events, _sign_in, broker, enrolled  # noqa: F401
from test_core_migrations import LAST, SCHEMAS, _create

from privilege_broker.core.admins import revision
from privilege_broker.core.algorithms import algorithm_name
from privilege_broker.core.audit import event_totals
from privilege_broker.core.canonical import b64encode
from privilege_broker.core.migrations import migrate
from privilege_broker.pve import admin_command
from privilege_broker.pve.admin_command import main
from privilege_broker.pve.service import BrokerStore

ES256 = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: b"x" * 32, -3: b"y" * 32})


@pytest.fixture
def path(tmp_path, monkeypatch):
    path = tmp_path / "broker.sqlite3"
    monkeypatch.setenv("PVE_BROKER_DATABASE", str(path))
    return path


def _list(capsys) -> str:
    assert main(["list"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    return captured.out


def _refused(capsys, code: int = 1, command: tuple[str, ...] = ("list",)) -> str:
    assert main([*command]) == code
    captured = capsys.readouterr()
    assert captured.out == ""
    return captured.err


def _dump(path) -> list[str]:
    with closing(sqlite3.connect(path)) as connection:
        return [*connection.iterdump(), str(connection.execute("PRAGMA user_version").fetchone()[0])]


def _reference(credential_id: str) -> str:
    return hashlib.sha256(credential_id.encode()).hexdigest()


def test_list_shows_admins_passkeys_and_sessions_while_the_service_runs(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, first = enrolled
    second = _add_admin(store, "second-demo")
    assert _sign_in(client, first).status_code == 200
    session = store.connection.execute("SELECT * FROM broker_operator_sessions").fetchone()
    before = _dump(path)
    # The service holds the write lock.
    with store.transaction():
        output = _list(capsys)
    assert _dump(path) == before

    blocks = [block.splitlines() for block in f"\n{output}".split("\nAdmin: ")[1:]]
    assert [block[0] for block in blocks] == ["operator-demo", "second-demo"]
    for authenticator, name in ((first, "operator-demo"), (second, "second-demo")):
        assert f"Passkey: {_reference(b64encode(authenticator.credential_id))}\n  Admin: {name}\n" in output
    assert output.count("  Name: Passkey 1\n") == 2
    assert output.count("  Algorithm: ES256\n") == 2
    assert f"Session: {session['session_id']}\n  Admin: operator-demo\n" in output
    # No credential ID, public key, token hash or user handle.
    secrets = [session["token_hash"]]
    for table, column in (
        ("broker_passkeys", "credential_id"),
        ("broker_passkeys", "public_key"),
        ("broker_admins", "user_handle"),
    ):
        secrets += [row[0] for row in store.connection.execute(f"SELECT {column} FROM {table}")]
    for value in secrets:
        for text in (value,) if isinstance(value, str) else (value.hex(), b64encode(value), repr(value)):
            assert text not in output
    assert client.get("/v1/operator/requests").status_code == 200


def test_list_shows_a_present_name_and_hidden_characters(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, authenticator = enrolled
    _sign_in(client, authenticator)
    store.connection.execute("UPDATE broker_admins SET display_name = ?", ("new\nAdmin: other\u202e",))
    store.connection.execute("UPDATE broker_passkey_records SET name = ?", ("key\x1b[2J",))
    output = _list(capsys)
    assert output.count("Admin: new⟦U+000A⟧Admin: other⟦U+202E⟧\n") == 3
    assert "  Name: key⟦U+001B⟧[2J\n" in output
    assert "operator-demo" not in output


def test_list_hides_what_was_revoked_and_marks_a_passkey_without_an_admin(path, enrolled, capsys) -> None:  # noqa: F811
    store, _, _ = enrolled
    store.connection.execute("INSERT INTO broker_passkeys VALUES ('later', 'earlier-release', ?, 0)", (ES256,))
    output = _list(capsys)
    block = f"Passkey: {_reference('later')}\n  Admin: earlier-release\n  Status: no active admin has this passkey"
    block += ", but an earlier release accepts it\n"
    assert block in output
    assert output.count("Status: ") == 1

    store.connection.execute("UPDATE broker_admins SET removed_at = 1")
    output = _list(capsys)
    assert not output.startswith("Admin: ")
    assert output.count("Status: ") == 2


@pytest.mark.parametrize("schema", sorted(file.stem for file in SCHEMAS.glob("*.sql")))
def test_list_reads_each_schema_without_a_migration(path, capsys, schema) -> None:
    number = int(schema.removeprefix("step-")) if schema.startswith("step-") else 0
    _create(path, schema, number)
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("INSERT INTO broker_passkeys VALUES ('demo', 'operator-demo', ?, 7)", (ES256,))
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
        if "broker_operator_sessions" in tables:
            connection.execute(
                "INSERT INTO broker_operator_sessions (token_hash, operator, created_at, expires_at) "
                "VALUES ('hash-demo', 'operator-demo', 0, 86400)"
            )
    before = _dump(path)
    output = _list(capsys)
    assert _dump(path) == before
    assert f"Passkey: {_reference('demo')}\n  Admin: operator-demo\n" in output
    assert "  Algorithm: ES256\n" in output
    assert ("An earlier release wrote this database." in output) is (number < 8)
    if "broker_operator_sessions" in tables:
        assert "Session: without an ID\n  Admin: operator-demo\n  Created: 1970-01-01 00:00:00 UTC\n" in output
        assert "  Expires: 1970-01-02 00:00:00 UTC\n" in output
    else:
        assert output.endswith("No session\n")
    assert "hash-demo" not in output
    # No admin was ever created, so the next start adopts the passkey.
    assert ("has this passkey, but the next service start gives it one\n" in output) is (number >= 8)


def test_empty_broker_database(path, broker, capsys) -> None:  # noqa: F811
    assert _list(capsys) == "No passkey\nNo session\n"


@pytest.mark.parametrize(
    ("key", "name"),
    [
        (ES256, "ES256"),
        (cbor2.dumps({1: 1, 3: -8, -1: 6, -2: b"x" * 32}), "EdDSA"),
        (cbor2.dumps({1: 7, 3: -49, -1: b"x"}), "ML-DSA-65"),
        (cbor2.dumps({1: 3, 3: -257, -1: b"n", -2: b"e"}), "RS256"),
        (cbor2.dumps({1: 2, 3: -999, -1: 1, -2: b"x", -3: b"y"}), "unknown"),
        (cbor2.dumps({1: 99, 3: -7}), "unknown"),
        (cbor2.dumps([1]), "unknown"),
        (b"\xff", "unknown"),
        (b"", "unknown"),
    ],
)
def test_algorithm_comes_from_the_key(key, name) -> None:
    assert algorithm_name(key) == name


def test_damaged_values_do_not_hide_a_passkey(path, enrolled, capsys) -> None:  # noqa: F811
    store = enrolled[0]
    store.connection.execute("UPDATE broker_passkeys SET public_key = x'00'")
    store.connection.execute("UPDATE broker_passkey_records SET created_at = ?, last_used_at = ?", (2**63 - 1, "x\n"))
    output = _list(capsys)
    assert f"  Created: {2**63 - 1}\n  Last used: x⟦U+000A⟧\n  Algorithm: unknown\n" in output


@pytest.mark.parametrize("account", ["root", "other"])
def test_another_account_is_refused_before_the_database_is_opened(path, monkeypatch, capsys, account) -> None:
    _create(path, f"step-{LAST}", LAST)
    owner = path.stat().st_uid
    user = 0 if account == "root" else owner + 1
    if user == owner:
        # The test runs as root, so the database gets another owner.
        os.chown(path, 65534, -1)
    monkeypatch.setattr(admin_command.os, "geteuid", lambda: user)
    monkeypatch.setattr(admin_command, "PasskeyStore", lambda path: pytest.fail("the database was opened"))
    assert "run it as the account of the service" in _refused(capsys)


def test_missing_database_is_not_created(path, monkeypatch, capsys) -> None:
    missing = path.parent / "missing" / "broker.sqlite3"
    monkeypatch.setenv("PVE_BROKER_DATABASE", str(missing))
    assert "No such file" in _refused(capsys)
    assert not missing.parent.exists()


def test_file_that_is_not_a_database_of_this_release_is_refused(path, capsys) -> None:
    path.mkdir()
    assert "is not a file" in _refused(capsys)
    path.rmdir()
    path.touch()
    assert "is not a database of the broker" in _refused(capsys)
    path.write_bytes(b"text" * 1000)
    assert "the database cannot be used" in _refused(capsys)
    path.unlink()
    _create(path, f"step-{LAST}", LAST + 1)
    assert f"has schema number {LAST + 1}" in _refused(capsys)


@pytest.mark.parametrize(("value", "problem"), [(None, "is not set"), ("broker.sqlite3", "must be an absolute path")])
def test_wrong_configuration(monkeypatch, capsys, value, problem) -> None:
    monkeypatch.delenv("PVE_BROKER_DATABASE", raising=False)
    if value:
        monkeypatch.setenv("PVE_BROKER_DATABASE", value)
    assert f"PVE_BROKER_DATABASE {problem}" in _refused(capsys, 2)


def test_command_runs_as_a_module(path) -> None:
    _create(path, f"step-{LAST}", LAST)
    result = subprocess.run(
        [sys.executable, "-I", "-m", "privilege_broker.pve.admin_command", "list"],
        capture_output=True,
        text=True,
        timeout=60,
        env={"PVE_BROKER_DATABASE": str(path)},
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, "No passkey\nNo session\n", "")


# -- Revocation and sign-out ---------------------------------------------------


def _run(capsys, *command: str) -> str:
    assert main([*command]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    return captured.out


def _rows(store, table: str, columns: str = "*") -> list[tuple]:
    return [tuple(row) for row in store.connection.execute(f"SELECT {columns} FROM {table}")]


def test_revocation_takes_effect_in_the_running_service(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, first = enrolled
    second = _add_admin(store, "second-demo")
    _sign_in(client, second)
    _sign_in(client, first)
    reference = _reference(b64encode(first.credential_id))
    before = revision(store)
    opened = client.post("/v1/operator/session/options").json()
    # Each admin has one session.
    output = _run(capsys, "revoke", reference[:12], "--last")
    assert output == f"Revoked passkey {reference} of operator-demo. Ended sessions: 1\n"

    assert client.get("/v1/operator/requests").status_code == 401
    credential = first.credential(opened["options"]["challenge"], count=2)
    refused = client.post(
        "/v1/operator/session", json={"challenge_id": opened["challenge_id"], "credential": credential}
    )
    assert refused.status_code == 409
    assert _sign_in(client, second, 2).status_code == 200

    record = "revoked_at IS NOT NULL, revoked_by"
    assert sorted(_rows(store, "broker_passkey_records", record), key=str) == [(0, None), (1, "host")]
    # The event makes each open proposal stale. It has no evidence.
    assert revision(store) == before + 1
    columns = "kind, actor, target, document, digest, passkey, signature"
    assert _rows(store, "broker_identity_events", columns)[1:] == [
        ("passkey.revoke", "host", reference, None, None, None, None)
    ]
    assert _events(store, "passkey_revoked") == [f"host, target {reference[:36]}"]
    assert event_totals(store)["passkey_revoked"] == 1


def test_last_passkey_needs_the_option_and_keeps_bootstrap_closed(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, authenticator = enrolled
    _add_admin(store, "second-demo")
    reference = _reference(b64encode(authenticator.credential_id))
    before = _dump(path)
    # Another admin does not make it less final for this one.
    error = _refused(capsys, command=("revoke", reference))
    assert "the last passkey of operator-demo" in error
    assert "'recover start' on this host is the only way back" in error
    assert _dump(path) == before

    store.connection.execute("DELETE FROM broker_bootstrap_state")
    for passkey in store.list_passkeys():
        _run(capsys, "revoke", passkey.reference, "--last")
    assert not store.has_passkey()
    assert not store.consume_bootstrap(BOOTSTRAP)
    # The enrollment does not even start.
    start = {"json": {"operator": "third-demo"}, "headers": {"x-broker-enrollment-key": BOOTSTRAP}}
    assert client.post("/v1/broker/enrollments", **start).status_code == 404
    assert _rows(store, "broker_registrations") == []
    assert client.post("/v1/operator/session/options").json()["code"] == "no_passkey"


def test_passkey_of_an_admin_with_two_needs_no_option(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, first = enrolled
    second = _add_admin(store, "operator-demo")
    _run(capsys, "revoke", _reference(b64encode(first.credential_id)))
    assert _sign_in(client, second).status_code == 200


def test_last_passkey_of_one_operator_in_an_earlier_schema_needs_the_option(path, capsys) -> None:
    _create(path, "step-7", 7)
    with closing(sqlite3.connect(path)) as connection, connection:
        for name in ("first-demo", "second-demo"):
            connection.execute("INSERT INTO broker_passkeys VALUES (?, ?, ?, 0)", (name, name, ES256))
    before = _dump(path)
    # The passkey of the other operator does not make it less final for this one.
    error = _refused(capsys, command=("revoke", _reference("first-demo")))
    assert "the last passkey of first-demo" in error
    assert _dump(path) == before


def test_revoke_shows_hidden_characters_of_a_name(path, enrolled, capsys) -> None:  # noqa: F811
    store, _, authenticator = enrolled
    store.connection.execute("UPDATE broker_admins SET display_name = ?", ("new\nname\x1b[2J\u202e",))
    reference = _reference(b64encode(authenticator.credential_id))
    shown = "new⟦U+000A⟧name⟦U+001B⟧[2J⟦U+202E⟧"
    outputs = [_refused(capsys, command=("revoke", reference)), _run(capsys, "revoke", reference, "--last")]
    for output in outputs:
        assert f" of {shown}" in output
        assert output.count("\n") == 1
        assert "\x1b" not in output and "\u202e" not in output


def test_passkey_without_an_admin_is_revoked_for_an_earlier_release(path, enrolled, capsys) -> None:  # noqa: F811
    store = enrolled[0]
    store.connection.execute("INSERT INTO broker_passkeys VALUES ('later', 'earlier-release', ?, 0)", (ES256,))
    _run(capsys, "revoke", _reference("later"))
    assert ("later",) not in _rows(store, "broker_passkeys", "credential_id")
    assert len(store.list_passkeys()) == 1


def test_sign_out_ends_one_session_or_all(path, enrolled, capsys) -> None:  # noqa: F811
    store, client, authenticator = enrolled
    _sign_in(client, authenticator)
    _sign_in(client, authenticator, 2)
    insert = (
        "INSERT INTO broker_operator_sessions (token_hash, operator, created_at, expires_at) VALUES (?, 'old', 0, 0)"
    )
    store.connection.execute(insert, ("earlier-release",))
    present = [row[0] for row in _rows(store, "broker_operator_sessions", "session_id") if row[0]]
    assert len(present) >= 1
    assert _run(capsys, "sign-out", present[0]) == "Ended sessions: 1\n"
    assert (present[0],) not in _rows(store, "broker_operator_sessions", "session_id")
    assert _run(capsys, "sign-out", "--all") == f"Ended sessions: {len(present)}\n"
    assert _rows(store, "broker_operator_sessions") == []
    assert client.get("/v1/operator/requests").status_code == 401
    # Nothing to end is not a change.
    assert _run(capsys, "sign-out", "--all") == "Ended sessions: 0\n"
    assert _rows(store, "broker_identity_events", "kind, actor, target")[1:] == [
        ("session.end", "host", present[0]),
        ("session.end-all", "host", "all"),
    ]
    assert _events(store, "session_ended") == [f"host, target {present[0]}"]
    assert _events(store, "all_sessions_ended") == ["host, target all"]


def test_empty_unknown_or_unclear_value_changes_nothing(path, enrolled, capsys) -> None:  # noqa: F811
    store = enrolled[0]
    names = ("demo-a", "demo-b", "demo-c")
    for name in names:
        store.connection.execute("INSERT INTO broker_passkeys VALUES (?, 'demo', ?, 0)", (name, ES256))
        store.connection.execute(
            "INSERT INTO broker_operator_sessions VALUES (?, 'demo', 0, 0, ?, NULL, NULL)", (name, name)
        )
    # Seventeen references have at least two with the same first character.
    for number in range(17):
        store.connection.execute("INSERT INTO broker_passkeys VALUES (?, 'demo', ?, 0)", (f"key-{number}", ES256))
    first = [_reference(row[0])[0] for row in _rows(store, "broker_passkeys", "credential_id")]
    shared = next(character for character in first if first.count(character) > 1)
    before = _dump(path)
    for command, problem in (
        (("revoke", ""), "the passkey reference is empty"),
        (("revoke", "x"), "no passkey reference starts with this text"),
        (("revoke", shared, "--last"), "more than one passkey reference starts with this text"),
        (("sign-out", ""), "the session ID is empty"),
        (("sign-out", "x"), "no session ID starts with this text"),
        (("sign-out", "demo-"), "more than one session ID starts with this text"),
    ):
        assert problem in _refused(capsys, command=command)
    assert _dump(path) == before


@pytest.mark.parametrize("values", [(), ("--all", "demo"), ("--all", ""), ("demo", "--all")])
def test_sign_out_needs_one_session_or_all(path, enrolled, capsys, values) -> None:  # noqa: F811
    store, client, authenticator = enrolled
    _sign_in(client, authenticator)
    with pytest.raises(SystemExit) as stopped:
        main(["sign-out", *values])
    assert stopped.value.code == 2
    assert "--all" in capsys.readouterr().err
    assert len(_rows(store, "broker_operator_sessions")) == 1


@pytest.mark.parametrize("command", ["revoke", "sign-out"])
def test_change_without_its_audit_row_is_not_applied(path, enrolled, capsys, command) -> None:  # noqa: F811
    store, client, authenticator = enrolled
    _sign_in(client, authenticator)
    store.connection.execute(
        "CREATE TRIGGER refuse BEFORE INSERT ON broker_audit_events BEGIN SELECT RAISE(ABORT, 'refused'); END"
    )
    before = _dump(path)
    values = [_reference(b64encode(authenticator.credential_id)), "--last"] if command == "revoke" else ["--all"]
    assert "the database cannot be used" in _refused(capsys, command=(command, *values))
    assert _dump(path) == before


@pytest.mark.parametrize("schema", sorted(file.stem for file in SCHEMAS.glob("*.sql")))
def test_changes_in_each_schema_use_only_its_tables(path, capsys, schema) -> None:
    number = int(schema.removeprefix("step-")) if schema.startswith("step-") else 0
    _create(path, schema, number)
    session = (
        "INSERT INTO broker_operator_sessions (token_hash, operator, created_at, expires_at) VALUES (?, 'x', 0, 0)"
    )
    with closing(sqlite3.connect(path, isolation_level=None)) as connection:
        connection.row_factory = sqlite3.Row
        execute = connection.execute
        schema_query = "SELECT name, sql FROM sqlite_master ORDER BY name"
        tables = [tuple(row) for row in execute(schema_query)]
        names = {name for name, _ in tables}
        for name in ("demo-a", "demo-b"):
            execute("INSERT INTO broker_passkeys VALUES (?, 'operator-demo', ?, 7)", (name, ES256))
        has_sessions = "broker_operator_sessions" in names
        if has_sessions:
            execute(session, ("one",))
        # Below step 8, both belong to one admin. At step 8 and later, no admin has them yet.
        options = () if number < 8 else ("--last",)
        ended = int(has_sessions)
        assert f"Ended sessions: {ended}\n" in _run(capsys, "revoke", _reference("demo-a"), *options)
        if has_sessions:
            execute(session, ("two",))
        assert _run(capsys, "sign-out", "--all") == f"Ended sessions: {ended}\n"
        assert "--last" in _refused(capsys, command=("revoke", _reference("demo-b")))
        _run(capsys, "revoke", _reference("demo-b"), "--last")

        assert [tuple(row) for row in execute(schema_query)] == tables
        assert execute("PRAGMA user_version").fetchone()[0] == number
        assert execute("SELECT COUNT(*) FROM broker_passkeys").fetchone()[0] == 0
        assert execute("SELECT state FROM broker_bootstrap_state").fetchone()[0] == "consumed"
        events = [row["event"] for row in execute("SELECT event FROM broker_audit_events ORDER BY event_id")]
        assert events == ["passkey_revoked", *["all_sessions_ended"] * ended, "passkey_revoked"]
        if "broker_event_totals" in names:
            assert dict(execute("SELECT event, total FROM broker_event_totals").fetchall())["passkey_revoked"] == 2
    # The next start of this release migrates the database, and the bootstrap stays closed.
    with closing(BrokerStore(path, BOOTSTRAP)) as store:
        migrate(store)
        assert event_totals(store)["passkey_revoked"] == 2
        assert not store.consume_bootstrap(BOOTSTRAP)

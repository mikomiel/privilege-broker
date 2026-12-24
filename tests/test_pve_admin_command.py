"""The host command shows the admins and passkeys of a database, and does not change it."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import subprocess
import sys
from contextlib import closing

import cbor2
import pytest
from test_core_admins import _add_admin, _sign_in, broker, enrolled  # noqa: F401
from test_core_migrations import LAST, SCHEMAS, _create

from privilege_broker.core.canonical import b64encode
from privilege_broker.pve import admin_command
from privilege_broker.pve.admin_command import algorithm_name, main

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


def _refused(capsys, code: int = 1) -> str:
    assert main(["list"]) == code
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
    monkeypatch.setattr(admin_command, "Store", lambda path: pytest.fail("the database was opened"))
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
    assert "the database cannot be read" in _refused(capsys)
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

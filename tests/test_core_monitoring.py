"""Readiness: each failure has its own code, and only the token shows that the path exists."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from privilege_broker.core import monitoring
from privilege_broker.core.migrations import migrate
from privilege_broker.core.store import Store
from privilege_broker.pve.authorization import CertificateCommandBuilder, CertificatePolicy, LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore, CaCertificateSigner, create_broker_app

TOKEN = "synthetic-monitoring-token-000000"
AUTHORIZED = {"Authorization": f"Bearer {TOKEN}"}
GRANTS = Policy({"ct.start": frozenset({101})}, 7)
NO_GRANTS = Policy({"ct.start": frozenset()}, 7)


def _keygen(*arguments: str) -> None:
    subprocess.run(["ssh-keygen", "-q", *arguments], check=True, capture_output=True, stdin=subprocess.DEVNULL)


@pytest.fixture()
def ca_key(tmp_path):
    path = tmp_path / "ca"
    _keygen("-t", "ed25519", "-N", "", "-f", str(path))
    return path


@pytest.fixture()
def store(tmp_path):
    store = BrokerStore(tmp_path / "state" / "broker.sqlite")
    migrate(store)
    yield store
    store.close()


def _signer(path) -> CaCertificateSigner:
    return CaCertificateSigner(str(path), CertificateCommandBuilder(CertificatePolicy(source="192.0.2.0/24")))


def _client(store, cert_signer=None, policy=GRANTS, token=TOKEN) -> TestClient:
    app = create_broker_app(
        store, LeaseSigner.generate(), cert_signer=cert_signer, policy=policy, monitoring_token=token
    )
    return TestClient(app, base_url="https://broker.example.test", follow_redirects=False)


def test_ready_broker_signs_and_records_nothing(store, ca_key, monkeypatch) -> None:
    signer = _signer(ca_key)
    monkeypatch.setattr(signer, "sign", lambda *_: pytest.fail("the check issued a certificate"))
    before = store.connection.execute("SELECT COUNT(*) FROM broker_audit_events").fetchone()[0]
    reply = _client(store, signer).get("/ready", headers=AUTHORIZED)
    assert reply.status_code == 200
    assert reply.json() == {
        "status": "ready",
        "checks": {
            "database": "ok",
            "storage": "ok",
            "certificate_authority": "ok",
            "temporary_directory": "ok",
        },
    }
    assert reply.headers["cache-control"] == "no-store"
    assert store.connection.execute("SELECT COUNT(*) FROM broker_audit_events").fetchone()[0] == before
    assert store.connection.execute("SELECT COUNT(*) FROM broker_readiness").fetchone()[0] == 1


def test_failed_check_gives_503_without_a_path_or_error_text(store, tmp_path) -> None:
    reply = _client(store, _signer(tmp_path / "secret-name")).get("/ready", headers=AUTHORIZED)
    assert reply.status_code == 503
    assert reply.json()["status"] == "not_ready"
    assert reply.json()["checks"]["certificate_authority"] == "missing"
    assert "secret-name" not in reply.text
    assert str(tmp_path) not in reply.text


def test_health_does_not_depend_on_readiness(store) -> None:
    client = _client(store)
    assert client.get("/ready", headers=AUTHORIZED).status_code == 503
    assert client.get("/health").json() == {"status": "ok"}


# -- Access ------------------------------------------------------------------


def _visible(reply) -> tuple:
    return reply.status_code, reply.content, sorted(reply.headers.items())


@pytest.mark.parametrize("path", ["/ready", "/metrics"])
@pytest.mark.parametrize("token", [TOKEN, ""])
@pytest.mark.parametrize(
    "headers",
    [
        [],
        [("Authorization", "Bearer " + "x" * len(TOKEN))],
        [("Authorization", f"Basic {TOKEN}")],
        [("Authorization", f"Bearer {TOKEN[:-1]}")],
        [("Authorization", b"Bearer \xff\xfe")],
        [("Authorization", f"Bearer {TOKEN}"), ("Authorization", f"Bearer {TOKEN}")],
    ],
)
def test_caller_without_the_token_gets_the_reply_of_an_unknown_path(store, token, headers, path) -> None:
    client = _client(store, token=token)
    for method in ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"):
        for suffix in ("", "/", "/x"):
            unknown = client.request(method, "/nowhere" + suffix, headers=headers)
            assert unknown.status_code == 404
            assert _visible(client.request(method, path + suffix, headers=headers)) == _visible(unknown)


def test_correct_token_does_not_open_another_method_or_path(store) -> None:
    client = _client(store)
    for page in ("/ready", "/metrics"):
        for method, path in (("POST", page), ("HEAD", page), ("GET", page + "/")):
            assert client.request(method, path, headers=AUTHORIZED).status_code == 404
        assert page not in client.get("/openapi.json").json()["paths"]


def test_monitoring_token_has_no_effect_on_other_routes(store) -> None:
    client = _client(store)
    for path in ("/v1/operator/requests", "/v1/broker/requests/demo"):
        with_token = client.get(path, headers=AUTHORIZED)
        assert with_token.status_code == client.get(path).status_code
        assert with_token.status_code in (401, 403)


def test_without_a_configured_token_no_token_is_correct(store) -> None:
    client = _client(store, token="")
    for value in ("Bearer ", "Bearer", ""):
        assert client.get("/ready", headers={"Authorization": value}).status_code == 404


@pytest.mark.parametrize("content", [b"", b"x" * 31, b"x" * 20 + b" " + b"x" * 20, b"\xff" * 40, "ż".encode() * 40])
def test_token_file_that_cannot_be_used_is_refused_without_its_content(tmp_path, content) -> None:
    path = tmp_path / "token"
    path.write_bytes(content)
    with pytest.raises(ValueError) as error:
        monitoring.load_token(path)
    assert str(path) not in str(error.value)
    assert "x" * 20 not in str(error.value)


def test_token_file_is_read_without_its_line_end(tmp_path) -> None:
    path = tmp_path / "token"
    path.write_text(TOKEN + "\n")
    assert monitoring.load_token(path) == TOKEN
    with pytest.raises(ValueError):
        monitoring.load_token(tmp_path / "none")


# -- Database and storage ----------------------------------------------------


def _wait_of(store) -> int:
    return store.connection.execute("PRAGMA busy_timeout").fetchone()[0]


def test_read_only_database_is_found_and_recovers(store) -> None:
    store.connection.execute("PRAGMA query_only = 1")
    assert monitoring.check_database(store) == "read_only"
    store.connection.execute("PRAGMA query_only = 0")
    assert monitoring.check_database(store) == "ok"


def _fill_database(store, trigger: str = "") -> None:
    store.connection.execute("CREATE TABLE filler (data BLOB)")
    # Before the limit, because the trigger itself can need a new page.
    store.connection.execute(trigger)
    pages = store.connection.execute("PRAGMA page_count").fetchone()[0]
    store.connection.execute(f"PRAGMA max_page_count = {pages}")


def test_full_database_is_found(store) -> None:
    # The trigger makes the write of the check need new pages, so that SQLite itself reports the error.
    _fill_database(
        store,
        "CREATE TRIGGER grow AFTER INSERT ON broker_readiness BEGIN INSERT INTO filler VALUES (zeroblob(100000)); END",
    )
    assert monitoring.check_database(store) == "full"
    assert store.connection.execute("SELECT COUNT(*) FROM broker_readiness").fetchone()[0] == 0


def test_small_commit_does_not_find_a_full_database(store) -> None:
    # This is why the storage check exists.
    _fill_database(store)
    with pytest.raises(sqlite3.OperationalError, match="full"):
        store.connection.execute("INSERT INTO filler VALUES (zeroblob(100000))")
    assert monitoring.check_database(store) == "ok"


def test_other_database_errors_have_a_code(store) -> None:
    store.connection.execute("DROP TABLE broker_readiness")
    assert monitoring.check_database(store) == "error"
    store.close()
    assert monitoring.check_database(store) == "error"


def test_second_writer_makes_the_check_busy_for_a_limited_time(store) -> None:
    wait = _wait_of(store)
    with closing(sqlite3.connect(store.directory / "broker.sqlite", isolation_level=None)) as other:
        other.execute("BEGIN IMMEDIATE")
        start = time.monotonic()
        assert monitoring.check_database(store) == "busy"
        assert time.monotonic() - start < 3
        other.execute("ROLLBACK")
    assert _wait_of(store) == wait
    assert monitoring.check_database(store) == "ok"


def test_store_lock_that_is_held_makes_the_check_busy(store, monkeypatch) -> None:
    monkeypatch.setattr(monitoring, "LOCK_WAIT_SECONDS", 0.05)
    held, release = threading.Event(), threading.Event()

    def hold() -> None:
        with store.lock:
            held.set()
            release.wait(10)

    thread = threading.Thread(target=hold)
    thread.start()
    held.wait(10)
    try:
        assert monitoring.check_database(store) == "busy"
    finally:
        release.set()
        thread.join()
    assert monitoring.check_database(store) == "ok"


def test_storage_limit(tmp_path, monkeypatch) -> None:
    assert monitoring.check_storage(tmp_path / "none") == "error"
    for free, code in ((monitoring.MIN_FREE_BYTES, "ok"), (monitoring.MIN_FREE_BYTES - 4096, "low")):
        status = SimpleNamespace(f_bavail=free // 4096, f_frsize=4096)
        monkeypatch.setattr(os, "statvfs", lambda _, status=status: status)
        assert monitoring.check_storage(tmp_path) == code


def test_store_knows_its_directory(tmp_path) -> None:
    with closing(Store(tmp_path / "broker.sqlite")) as store:
        assert store.directory == tmp_path


# -- Certificate key and temporary directory ----------------------------------


def _remove(path) -> None:
    path.unlink()


def _open_mode(path) -> None:
    path.chmod(0o644)


def _damage(path) -> None:
    path.write_text(path.read_text()[:120])


def _encrypt(path) -> None:
    _keygen("-p", "-P", "", "-N", "synthetic phrase", "-f", str(path))


@pytest.mark.parametrize(
    ("change", "code"),
    [(_remove, "missing"), (_open_mode, "unusable"), (_damage, "unusable"), (_encrypt, "unusable")],
)
def test_key_that_cannot_sign_is_found(ca_key, tmp_path, change, code) -> None:
    signer = _signer(ca_key)
    user = tmp_path / "user"
    _keygen("-t", "ed25519", "-N", "", "-f", str(user))
    public_key = user.with_suffix(".pub").read_text().strip()
    assert signer.check_key() == "ok"
    assert signer.sign(public_key, "1")
    change(ca_key)
    assert signer.check_key() == code
    with pytest.raises(RuntimeError):
        signer.sign(public_key, "1")


@pytest.mark.parametrize("error", [FileNotFoundError(), subprocess.TimeoutExpired("ssh-keygen", 3)])
def test_key_program_that_fails_is_found(ca_key, monkeypatch, error) -> None:
    def run(*_, **options):
        assert options["timeout"] <= 3
        raise error

    monkeypatch.setattr(subprocess, "run", run)
    assert _signer(ca_key).check_key() == "unusable"


def test_unusable_temporary_directory_is_found(store, ca_key, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "none"))
    reply = _client(store, _signer(ca_key)).get("/ready", headers=AUTHORIZED)
    assert reply.status_code == 503
    assert reply.json()["checks"]["temporary_directory"] == "unusable"


def test_policy_without_an_operation_needs_no_key(store, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "none"))
    reply = _client(store, policy=NO_GRANTS).get("/ready", headers=AUTHORIZED)
    assert reply.status_code == 200
    assert reply.json()["checks"]["certificate_authority"] == "not_required"
    assert reply.json()["checks"]["temporary_directory"] == "not_required"


# -- One check at a time -------------------------------------------------------


def test_calls_at_the_same_time_share_one_check(monkeypatch) -> None:
    runs = []

    def check() -> str:
        runs.append(1)
        time.sleep(0.1)
        return "ok"

    readiness = monitoring.Readiness({"demo": check})
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: readiness.codes(), range(8)))
    assert results == [{"demo": "ok"}] * 8
    assert len(runs) == 1


def test_result_is_checked_again_after_its_time(monkeypatch) -> None:
    now = [100.0]
    monkeypatch.setattr(monitoring, "time", SimpleNamespace(monotonic=lambda: now[0]))
    code = ["busy"]
    readiness = monitoring.Readiness({"demo": lambda: code[0]})
    assert readiness.codes() == {"demo": "busy"}
    code[0] = "ok"
    now[0] += monitoring.RESULT_SECONDS - 0.1
    assert readiness.codes() == {"demo": "busy"}
    now[0] += 0.1
    assert readiness.codes() == {"demo": "ok"}

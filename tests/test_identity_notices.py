"""Each applied change of the admins gives one notice, which never delays or undoes the change."""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import threading
import time
from contextlib import closing

import pytest
from fastapi.testclient import TestClient
from test_core_admin_changes import _apply, admins  # noqa: F401
from test_core_admins import _add_admin, _reference, broker, enrolled  # noqa: F401
from test_core_maintenance import WAIT, _until, _works
from test_core_migrations import _create
from test_notifications import listener
from test_pve_admin_command import _run, path  # noqa: F401
from test_pve_webauthn import BOOTSTRAP, ORIGIN, RP_ID, SoftwareAuthenticator

from privilege_broker import notifications
from privilege_broker.core import maintenance
from privilege_broker.core.admins import propose_change, recover_on_host, sign_out_on_host
from privilege_broker.core.canonical import b64encode
from privilege_broker.core.maintenance import Maintenance
from privilege_broker.core.migrations import migrate
from privilege_broker.core.passkeys import BrokerPasskey
from privilege_broker.identity_notices import ATTEMPTS, RETRY_SECONDS, IdentityNotices
from privilege_broker.notifications import AppriseNotifier, DiscordNotifier, NotificationError, NtfyNotifier
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore, create_broker_app

SECRET = "https://notify.example.test/synthetic-only"
NOW = 1_800_000_000


class Transport:
    """Keep each sent text. *failures* are raised first."""

    def __init__(self, *failures: Exception) -> None:
        self.failures = list(failures)
        self.sent: list[str] = []
        self.calls = 0

    def __call__(self, url: str, payload: dict) -> None:
        assert url == SECRET
        self.calls += 1
        if self.failures:
            raise self.failures.pop(0)
        self.sent.append(payload["content"])


def _notices(store, transport) -> IdentityNotices:
    return IdentityNotices(store, ORIGIN, DiscordNotifier(SECRET, transport))


def _app(store, transport=None):
    return create_broker_app(
        store,
        LeaseSigner.generate(),
        policy=Policy({}, 7),
        rp_id=RP_ID,
        origin=ORIGIN,
        enrollment_enabled=True,
        enrollment_key=BOOTSTRAP,
        notifier=transport and DiscordNotifier(SECRET, transport),
    )


@pytest.fixture
def store(tmp_path):
    with closing(BrokerStore(tmp_path / "broker.sqlite3", BOOTSTRAP)) as store:
        migrate(store)
        yield store


def _change(store, count: int = 1) -> None:
    """Store events as the host command does it."""
    for _ in range(count):
        store.connection.execute(
            "INSERT INTO broker_operator_sessions (token_hash, operator, created_at, expires_at) VALUES ('', '', 1, 1)"
        )
        with store.transaction():
            assert sign_out_on_host(store, None, NOW) == 1


def _states(store) -> list[tuple[str, int]]:
    with store.lock:
        rows = store.connection.execute(
            "SELECT notice, notice_attempts FROM broker_identity_events ORDER BY sequence"
        ).fetchall()
    return [tuple(row) for row in rows]


def _open_enrollment(client) -> tuple[str, dict]:
    """Return the path and the body that complete the bootstrap enrollment."""
    headers = {"X-Broker-Enrollment-Key": BOOTSTRAP}
    started = client.post("/v1/broker/enrollments", json={"operator": "operator-demo"}, headers=headers)
    url = f"/v1/broker/enrollments/{started.json()['enrollment_id']}"
    challenge = client.get(f"{url}/options").json()["challenge"]
    return f"{url}/complete", {"credential": SoftwareAuthenticator().credential(challenge, registration=True, count=0)}


def _client(app) -> TestClient:
    return TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN})


# -- Content ---------------------------------------------------------------


def _notice(kind: str, actor: str, target: str, *owner: str) -> str:
    created = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(NOW))
    lines = [f"🔑 Identity change: {kind}", f"Actor: {actor}", f"Target: {target}"]
    lines += [f"Owner of the target: admin {name}" for name in owner]
    return "\n".join([*lines, f"Time: {created}", f"Broker: {ORIGIN}"])


@pytest.mark.parametrize(
    ("kind", "params", "target"),
    [
        ("admin.rename", {"name": "Zoë"}, ("admin Zoë",)),
        ("passkey.rename", {"name": "Desk", "passkey": "own"}, ("passkey Desk", "operator\\-demo")),
        ("passkey.revoke", {"passkey": "spare"}, ("passkey Passkey 2", "second\\-demo")),
        ("admin.remove", {"admin": "second"}, ("admin second\\-demo",)),
        ("admin.sign-out", {"admin": "second"}, ("admin second\\-demo",)),
        ("session.end", {"session": "second"}, ("session",)),
        ("session.end-all", {}, ("all sessions",)),
    ],
)
def test_notice_names_the_kind_the_actor_the_target_and_the_time(admins, kind, params, target) -> None:  # noqa: F811
    store, first, second = admins
    store.add_passkey(BrokerPasskey("spare", "second-demo", b"key", 0))
    values = {
        "own": store.get_passkey(b64encode(first.authenticator.credential_id)).reference,
        "spare": store.get_passkey("spare").reference,
        "second": second.id if kind == "session.end" else second.admin_id,
    }
    if kind == "session.end":
        target = (f"session {second.id[:16]}".replace("-", "\\-"),)
    params = {name: values.get(value, value) for name, value in params.items()}
    proposal = propose_change(store, first.id, kind, params, origin=ORIGIN)
    _apply(store, first, proposal)
    store.connection.execute("UPDATE broker_identity_events SET created_at = ?", (NOW,))
    transport = Transport()
    # The bootstrap of the fixture ran without a transport.
    assert _notices(store, transport).attempt(int(time.time()))
    assert transport.sent == [_notice(kind.replace("-", "\\-"), "admin operator\\-demo", *target)]
    assert _states(store) == [("disabled", 0), ("sent", 1)]
    credential_id = b64encode(first.authenticator.credential_id)
    secrets = [proposal.change_id, first.id, b64encode(proposal.challenge), credential_id]
    assert not [secret for secret in secrets if secret in transport.sent[0].replace("\\", "")]


def test_recovery_that_removes_the_others_gives_a_notice_for_each_admin_and_passkey(admins) -> None:  # noqa: F811
    store, first, _ = admins
    # An earlier release enrolled it, so it has no record and no name.
    store.connection.execute("INSERT INTO broker_passkeys VALUES ('unknown', 'operator', x'00', 0)")
    unknown = BrokerPasskey("unknown", "", b"", 0).reference
    with store.transaction():
        passkey = BrokerPasskey("new", "operator-demo", b"key", 0, first.admin_id)
        recover_on_host(store, passkey, NOW, remove_others=True)
    transport = Transport()
    Maintenance([_notices(store, transport).attempt]).run()
    assert transport.sent == [
        _notice("admin.remove", "host", "admin second\\-demo"),
        _notice("passkey.revoke", "host", f"passkey {unknown[:16]}"),
        _notice("admin.recover", "host", "admin operator\\-demo"),
    ]


def test_hostile_name_is_inert_and_cannot_imitate_another_line(store) -> None:
    name = "@everyone **x** [a](https://other.example.test)\nActor: host\u202e\u200b"
    store.add_passkey(BrokerPasskey("demo", name, b"key", 0))
    store.connection.execute("UPDATE broker_passkey_records SET name = ?", (name,))
    store.connection.execute(
        "INSERT INTO broker_identity_events (created_at, kind, actor, target, actor_name) VALUES (?, ?, 'x', ?, ?)",
        (NOW, "passkey.revoke", store.get_passkey("demo").reference, name),
    )
    transport = Transport()
    assert _notices(store, transport).attempt(NOW)
    (text,) = transport.sent
    assert [line.split(":")[0] for line in text.split("\n")] == [
        "🔑 Identity change", "Actor", "Target", "Owner of the target", "Time", "Broker"
    ]
    for hostile in ("@everyone", "**", "[a]", "https://other", "\u202e"):
        assert hostile not in text
    assert text.count("⟦U+202E⟧⟦U+200B⟧") == 3
    longest = notifications.identity_message(
        kind="-" * 200, actor="@" * 999, target="-" * 999, owner="\u200b" * 999, created_at=NOW, origin=ORIGIN
    )
    assert len(longest) < 2000 and longest.endswith(ORIGIN)


def test_ntfy_gets_the_plain_form_of_a_notice(store) -> None:
    _change(store)
    with listener() as (url, received):
        assert IdentityNotices(store, ORIGIN, NtfyNotifier(url)).attempt(int(time.time()))
    lines = received[0][1].decode().split("\n")
    assert lines[0] == "🔑 Identity change: session.end-all"
    assert lines[-1] == f"Broker: {ORIGIN}"


def test_apprise_gets_the_plain_form_of_a_notice(store) -> None:
    _change(store)
    with listener() as (url, received):
        assert IdentityNotices(store, ORIGIN, AppriseNotifier(url)).attempt(int(time.time()))
    lines = json.loads(received[0][1])["body"].split("\n")
    assert lines[0] == "🔑 Identity change: session.end-all"
    assert lines[-1] == f"Broker: {ORIGIN}"


# -- Attempts --------------------------------------------------------------


def test_failed_notice_is_repeated_and_then_sent_once(store, caplog) -> None:
    _change(store)
    transport = Transport(RuntimeError(f"no route to {SECRET}"), NotificationError(503))
    attempt = _notices(store, transport).attempt
    with caplog.at_level(logging.WARNING):
        assert not attempt(NOW)
        # It is not due before the end of the pause.
        assert not attempt(NOW + RETRY_SECONDS - 1)
        assert (transport.calls, _states(store)) == (1, [("pending", 1)])
        assert not attempt(NOW + RETRY_SECONDS)
        assert not attempt(NOW + 3 * RETRY_SECONDS - 1)
        assert attempt(NOW + 3 * RETRY_SECONDS)
    assert (len(transport.sent), _states(store)) == (1, [("sent", 3)])
    assert not attempt(NOW * 2)
    assert SECRET not in caplog.text
    assert "attempt 1 of 7: RuntimeError" in caplog.text and "attempt 2 of 7: NotificationError 503" in caplog.text


def test_number_of_attempts_is_limited(store) -> None:
    _change(store)
    transport = Transport(*[NotificationError()] * 100)
    attempt = _notices(store, transport).attempt
    for day in range(20):
        assert not attempt(NOW + day * 86400)
    assert (transport.calls, _states(store)) == (ATTEMPTS, [("failed", ATTEMPTS)])


def test_failure_ends_the_run_and_the_next_run_starts_with_a_notice_without_an_attempt(store) -> None:
    _change(store, 3)
    transport = Transport(NotificationError())
    task = Maintenance([_notices(store, transport).attempt])
    task.run()
    assert _states(store) == [("pending", 1), ("pending", 0), ("pending", 0)]
    # A failed notice is not a failed run.
    assert (task.failures, task.last_success > 0) == (0, True)
    task.run()
    assert _states(store) == [("pending", 1), ("sent", 1), ("sent", 1)]


def test_first_attempt_sends_the_new_notice_and_no_earlier_one(store) -> None:
    _change(store, 2)
    transport = Transport()
    _notices(store, transport).send_first(2)
    assert _states(store) == [("pending", 0), ("sent", 1)]


@pytest.mark.parametrize("sequence", [None, 1], ids=["maintenance", "first attempt"])
def test_two_processes_send_one_notice(store, tmp_path, sequence) -> None:
    _change(store)
    transport, together, results = Transport(), threading.Barrier(2, timeout=WAIT), []

    def slow(url, payload):
        transport(url, payload)
        # The other process looks for work during this attempt.
        time.sleep(0.2)

    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as other:

        def work(process, number):
            together.wait()
            results.append(_notices(process, slow).attempt(NOW, number))

        threads = [threading.Thread(target=work, args=one) for one in ((store, sequence), (other, None))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(WAIT)
    assert (sorted(results), transport.calls, _states(store)) == ([False, True], 1, [("sent", 1)])


# -- Restart ---------------------------------------------------------------


@pytest.mark.parametrize("claimed", [False, True], ids=["before the attempt", "during the attempt"])
def test_restart_sends_the_notice_of_an_earlier_process(tmp_path, claimed) -> None:
    class Crash(BaseException):
        """The process ends here, so nothing after it runs."""

    def crash(*_args):
        raise Crash

    file = tmp_path / "broker.sqlite3"
    with closing(BrokerStore(file)) as store:
        migrate(store)
        _change(store)
        if claimed:
            with pytest.raises(Crash):
                _notices(store, crash).attempt(NOW)
    transport = Transport()
    with closing(BrokerStore(file)) as store:
        attempt = _notices(store, transport).attempt
        if claimed:
            assert not attempt(NOW + 1)
        assert attempt(NOW + RETRY_SECONDS)
        assert (len(transport.sent), _states(store)) == (1, [("sent", 1 + claimed)])


def test_service_sends_the_notice_of_the_host_command_after_its_start(path, enrolled, capsys) -> None:  # noqa: F811
    store, _, authenticator = enrolled
    _run(capsys, "revoke", _reference(authenticator), "--last")
    transport = Transport()
    with _client(_app(store, transport)):
        _until(lambda: _states(store)[-1] == ("sent", 1))
    (text,) = transport.sent
    assert "passkey.revoke\nActor: host\nTarget: passkey Passkey 1\nOwner of the target: admin operator" in text


# -- The service -----------------------------------------------------------


def test_reply_does_not_wait_for_a_slow_transport(store) -> None:
    release, order = threading.Event(), []

    def slow(_url, _payload):
        assert release.wait(WAIT)
        order.append("sent")

    app = _app(store, slow)
    url, body = _open_enrollment(_client(app))
    messages = [{"type": "http.request", "body": json.dumps(body).encode(), "more_body": False}]

    async def receive():
        return messages.pop() if messages else await asyncio.Event().wait()

    async def send(message):
        order.append(message.get("status", message["type"]))
        if message["type"] == "http.response.body" and not message.get("more_body"):
            # The complete reply is here, and other work can use the database.
            assert store.lock.acquire(timeout=WAIT)
            store.lock.release()
            assert len(store.list_passkeys()) == 1
            release.set()

    headers = {"host": "broker.example.test", "origin": ORIGIN, "content-type": "application/json"}
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "https",
        "path": url, "raw_path": url.encode(), "query_string": b"", "root_path": "",
        "headers": [(name.encode(), value.encode()) for name, value in headers.items()],
        "client": ("127.0.0.1", 40000), "server": ("broker.example.test", 443),
    }  # fmt: skip
    asyncio.run(asyncio.wait_for(app(scope, receive, send), 2 * WAIT))
    assert order[0] == 200 and order[-1] == "sent"
    assert _states(store) == [("sent", 1)]


def test_end_of_the_service_waits_for_one_attempt_only(store, monkeypatch) -> None:
    # A slow host must not start the next attempt before the end of the service.
    monkeypatch.setattr(maintenance, "PAUSE_SECONDS", WAIT)
    _change(store, 3)
    began, release = threading.Event(), threading.Event()
    transport = Transport()

    def slow(url, payload):
        began.set()
        assert release.wait(WAIT)
        transport(url, payload)

    with _client(_app(store, slow)):
        assert began.wait(WAIT)
        # The database is free while the transport works.
        assert store.lock.acquire(timeout=1)
        store.lock.release()
        threading.Timer(0.1, release.set).start()
    assert not _works()
    assert _states(store) == [("sent", 1), ("pending", 0), ("pending", 0)]


def test_bootstrap_gives_a_notice(store) -> None:
    transport = Transport()
    client = _client(_app(store, transport))
    url, body = _open_enrollment(client)
    assert client.post(url, json=body).status_code == 200
    (text,) = transport.sent
    assert "admin.bootstrap\nActor: bootstrap\nTarget: admin operator\\-demo\nTime: " in text


def test_disabled_transport_queues_nothing_for_a_later_one(store) -> None:
    client = _client(_app(store))
    url, body = _open_enrollment(client)
    assert client.post(url, json=body).status_code == 200
    assert _states(store) == [("disabled", 0)]
    _change(store, 2)
    IdentityNotices(store, ORIGIN, None).attempt(NOW)
    assert _states(store) == [("disabled", 0)] * 3
    transport = Transport()
    with _client(_app(store, transport)):
        _change(store)
        Maintenance([_notices(store, transport).attempt]).run()
        _until(lambda: _states(store)[-1] == ("sent", 1))
    assert transport.calls == 1


@pytest.mark.parametrize("notice", ["pending", "sent"])
def test_failure_of_the_notice_storage_does_not_undo_the_change(store, caplog, notice) -> None:
    store.connection.execute(
        "CREATE TRIGGER refuse BEFORE UPDATE ON broker_identity_events "
        f"WHEN NEW.notice = '{notice}' BEGIN SELECT RAISE(ABORT, 'synthetic detail'); END"
    )
    transport = Transport()
    client = _client(_app(store, transport))
    url, body = _open_enrollment(client)
    assert client.post(url, json=body).status_code == 200
    assert len(store.list_passkeys()) == 1
    assert "IntegrityError" in caplog.text and "synthetic detail" not in caplog.text
    task = Maintenance([_notices(store, transport).attempt])
    if notice == "pending":
        # Without the reservation there is no attempt.
        assert transport.calls == 0
        task.run()
        assert task.failures == 1
    store.connection.execute("DROP TRIGGER refuse")
    assert _notices(store, transport).attempt(int(time.time()) + RETRY_SECONDS)
    assert _states(store)[0][0] == "sent"


# -- Schema step -----------------------------------------------------------


def test_step_11_gives_no_notice_for_an_event_from_before(tmp_path) -> None:
    file = _create(tmp_path / "broker.sqlite3", "step-10", 10)
    insert = "INSERT INTO broker_identity_events (created_at, kind, actor, target) VALUES (1, 'admin.recover', '', '')"
    with closing(sqlite3.connect(file)) as connection, connection:
        connection.execute(insert)
    with closing(BrokerStore(file)) as store:
        migrate(store)
        store.connection.execute(insert)
        assert _states(store) == [("disabled", 0), ("pending", 0)]

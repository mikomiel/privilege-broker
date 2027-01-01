"""The calls of a pull executor against a server with mutual TLS on loopback."""

from __future__ import annotations

import json
import socket
import ssl
import threading
import time
import traceback
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from test_mcp_server import _certificate
from test_pve_executor import PROPOSAL, REQUEST, _accept
from test_pve_pull_routes import NODE_A, NOW, _add, _row, broker, clock  # noqa: F401

from privilege_broker.core.version import package_version
from privilege_broker.pve.executor_client import (
    BrokerRefusedError,
    ClaimOutcomeUnknownError,
    ExecutorCallError,
    ExecutorClient,
    NotSentError,
    OutcomeUnknownError,
    broker_address,
)
from privilege_broker.pve.results import CONFLICTING_REPORTS

MARK = "FORBIDDEN-VALUE"
OK = b"HTTP/1.1 200 OK\r\n"
EMPTY = b'{"candidates": [], "recover_ids": []}'
ROW = {"request_id": REQUEST, "action": "ct.reboot", "target_kind": "ct", "target_id": 7001,
       "arguments_digest": "a" * 64, "expires_at": NOW}  # fmt: skip


def _reply(body: bytes, status: int = 200) -> bytes:
    return b"HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n%s" % (status, len(body), body)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"] or 0))
        self.server.seen.append((self.command, self.path))
        self.server.headers = dict(self.headers)
        raw = self.server.raw(self, body) if callable(self.server.raw) else self.server.raw
        try:
            for part in [raw] if isinstance(raw, bytes) else raw:
                self.wfile.write(part)
        except OSError:
            pass  # The client closed the connection.
        self.close_connection = True

    do_POST = do_GET

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def server(tmp_path):
    authority = _certificate(tmp_path, "ca")
    for name in ("server", "client"):
        _certificate(tmp_path, name, authority)
    _certificate(tmp_path, "other")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(tmp_path / "ca.pem")
    context.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")
    with ThreadingHTTPServer(("127.0.0.1", 0), _Handler) as found:
        found.socket = context.wrap_socket(found.socket, server_side=True, do_handshake_on_connect=False)
        found.handle_error = lambda *args: None
        found.raw, found.seen, found.folder = _reply(EMPTY), [], tmp_path
        thread = threading.Thread(target=found.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        yield found
        found.shutdown()
        thread.join()


def _client(server, *, ca: str = "ca", pair: str = "client", **options) -> ExecutorClient:
    paths = {"ca_path": ca + ".pem", "cert_path": pair + ".pem", "key_path": pair + ".key"}
    paths = {name: str(server.folder / file) for name, file in paths.items()}
    return ExecutorClient(broker_address(f"https://127.0.0.1:{server.server_port}"), **paths, **options)


def _fails(kind: type[ExecutorCallError], call, *arguments) -> ExecutorCallError:
    with pytest.raises(ExecutorCallError) as caught:
        call(*arguments)
    assert type(caught.value) is kind
    text = "".join(traceback.format_exception(caught.value))
    assert MARK not in text and ".pem" not in text and ".key" not in text
    return caught.value


@pytest.mark.parametrize("name", ["ca.pem", "client.pem", "client.key"])
def test_an_unusable_file_gives_an_error_without_its_path(server, name: str) -> None:
    (server.folder / name).unlink()
    with pytest.raises(ValueError, match="of the executor cannot be used: No such file") as caught:
        _client(server)
    assert str(server.folder) not in "".join(traceback.format_exception(caught.value))


@pytest.mark.parametrize("capabilities", [(), ("ct.lifecycle\r\nX: y",), ("",), ("a,b",)])
def test_an_invalid_capability_is_refused_before_a_call(server, capabilities: tuple[str, ...]) -> None:
    with pytest.raises(ValueError, match="capability"):
        _client(server, capabilities=capabilities)


@pytest.mark.parametrize(
    "timeout",
    [0, 0.0, -0.0, -1, -0.5, True, False, float("nan"), float("inf"), float("-inf"), "1", None],
)
def test_an_invalid_timeout_is_refused_before_a_call(server, timeout: object) -> None:
    with pytest.raises(ValueError, match="timeout"):
        _client(server, timeout=timeout)
    assert server.seen == []


def test_the_client_and_the_broker_agree_on_each_call(server, broker, clock) -> None:  # noqa: F811
    store, app = broker

    def forward(handler, body: bytes) -> bytes:
        reply = app.request(handler.command, handler.path, content=body, headers=dict(handler.headers) | NODE_A)
        return _reply(reply.content, reply.status_code)

    server.raw, request_id = forward, _add(store)
    client = _client(server, capabilities=("ct.lifecycle", "vm.lifecycle"))
    (candidate,) = client.work().candidates
    assert (candidate.request_id, candidate.action, candidate.target_id) == (request_id, "ct.reboot", 7001)
    assert server.headers["X-PVE-Executor-Capabilities"] == "ct.lifecycle,vm.lifecycle"
    assert server.headers["Component-Version"] == f"pve-executor/{package_version()}"
    accepted = _accept(client.claim(request_id), request_id=request_id)
    assert (accepted.action, accepted.target_id) == ("ct.reboot", 7001)
    # Another object is like a new process: the broker refuses the second claim.
    error = _fails(BrokerRefusedError, _client(server).claim, request_id)
    assert (error.status, error.code) == (409, "request_state_conflict")
    clock[0] = NOW + 90
    assert client.work().recover_ids == (request_id,)
    assert client.recovery(request_id) == (PROPOSAL, True)
    for _ in range(2):
        client.result(request_id, "UNCERTAIN", "NO_UPID_AFTER_CLAIM")
    assert (_row(store, request_id)["result_state"], client.work().recover_ids) == ("uncertain", ())
    assert _fails(BrokerRefusedError, client.result, request_id, "FAILED", "OTHER").code == "result_conflict"


def test_only_the_pinned_authority_and_the_own_certificate_are_accepted(server, monkeypatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    _client(server).work()
    server.seen.clear()
    client = _client(server, ca="other")
    for _ in range(2):  # The broker did not get the claim, so a second attempt is permitted.
        _fails(NotSentError, client.claim, REQUEST)
    _fails(OutcomeUnknownError, _client(server, pair="other").work)
    assert server.seen == []


@pytest.mark.parametrize(
    "url", ["http://a", "https://", "https://a/x", "https://u:p@a", "https://a?x", "https://a:0", "https://a b",
            "https://a..b", "https://" + "a" * 70]
)
def test_another_address_is_refused(url: str) -> None:
    assert broker_address("https://[2001:db8::1]/") == ("2001:db8::1", 443)
    with pytest.raises(ValueError):
        broker_address(url)


LOST = {
    "closed": b"",
    "redirect": b"HTTP/1.1 307 X\r\nLocation: /v1/pve/work\r\nContent-Length: 0\r\n\r\n",
    "short": OK + b"Content-Length: 100\r\n\r\n{}",
    "declared": OK + b"Content-Length: 1048577\r\n\r\n",
    "large": OK + b"\r\n" + b" " * 1048577,
    "broker-error": _reply(b'{"detail": "%s", "code": "internal_error"}' % MARK.encode(), 500),
    "frontend": _reply(b"<html>%s</html>" % MARK.encode(), 400),
    "duplicate-code": _reply(b'{"code": "request_state_conflict", "code": "rate_limited"}', 429),
    "unavailable": _reply(b'{"code": "service_closed"}', 503),
}


@pytest.mark.parametrize("raw", LOST.values(), ids=LOST)
def test_a_claim_without_its_reply_is_unknown_and_never_sent_again(server, raw: bytes) -> None:
    server.raw, client = raw, _client(server)
    for _ in range(2):
        _fails(ClaimOutcomeUnknownError, client.claim, REQUEST)
    assert server.seen == [("POST", f"/v1/pve/requests/{REQUEST}/claim")]
    _fails(OutcomeUnknownError, client.work)
    _fails(OutcomeUnknownError, client.result, REQUEST, "FAILED", "TASK_FAILED")


def test_a_claim_with_a_reply_is_not_sent_again_and_a_refused_one_can_be(server) -> None:
    server.raw, client = _reply(b'{"detail": "%s", "code": "rate_limited"}' % MARK.encode(), 429), _client(server)
    error = _fails(BrokerRefusedError, client.claim, REQUEST)
    assert (error.status, error.code) == (429, "rate_limited")
    server.raw = _reply(b"not a grant")
    assert client.claim(REQUEST) == b"not a grant"
    _fails(ClaimOutcomeUnknownError, client.claim, REQUEST)
    assert len(server.seen) == 2


def test_the_time_limit_is_for_the_complete_reply(server) -> None:
    server.raw = lambda *_: (time.sleep(0.05) or part for part in [OK] + [b"X-Slow: 1\r\n"] * 90)
    start = time.monotonic()
    _fails(ClaimOutcomeUnknownError, _client(server, timeout=0.5).claim, REQUEST)
    assert time.monotonic() - start < 2


def test_the_time_limit_is_for_the_complete_handshake(server) -> None:
    def slow(listener: socket.socket) -> None:
        with suppress(OSError), listener.accept()[0] as peer:
            peer.sendall(b"\x16\x03\x03\x40\x00")  # The start of a TLS record with 16384 bytes.
            for _ in range(90):
                time.sleep(0.05)
                peer.sendall(b"\x02")

    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=slow, args=(listener,))
        thread.start()
        server.server_port = listener.getsockname()[1]
        start = time.monotonic()
        _fails(NotSentError, _client(server, timeout=0.5).claim, REQUEST)
        assert 0.4 < time.monotonic() - start < 2
        thread.join()


def test_a_reply_of_another_form_is_refused(server) -> None:
    client = _client(server)
    server.raw = _reply(json.dumps({"candidates": [ROW] * 20, "recover_ids": []}).encode())
    assert len(client.work().candidates) == 20
    rows = [ROW | change for change in (
        {"more": 1}, {"request_id": "../x"}, {"request_id": REQUEST.replace("-", "")}, {"action": "ct.exec"},
        {"action": "vm.start"}, {"action": []}, {"target_kind": []}, {"target_id": True}, {"target_id": 0},
        {"arguments_digest": "A" * 64}, {"arguments_digest": None}, {"expires_at": "1"},
    )]  # fmt: skip
    works = [{"candidates": [row], "recover_ids": []} for row in [*rows, None]]
    works += [{"candidates": [ROW] * 21, "recover_ids": []}, {"candidates": [], "recover_ids": ["x"]}]
    works += [{"candidates": {}, "recover_ids": []}, {"candidates": []}, []]
    raw = [json.dumps(work).encode() for work in works]
    raw += [MARK.encode(), b"\xff", b"[" * 200_000, EMPTY[:-1] + b', "recover_ids": []}']
    for body in raw:
        server.raw = _reply(body)
        _fails(OutcomeUnknownError, client.work)
    good = {"proposal": PROPOSAL, "read_back_permitted": True}
    proposals = ({"params": {"x": 1}}, {"action": "ct.exec"}, {"action": "vm.start"}, {"target_kind": "node"})
    for change in ({"more": 1}, {"read_back_permitted": 1}, *({"proposal": PROPOSAL | wrong} for wrong in proposals)):
        server.raw = _reply(json.dumps(good | change).encode())
        _fails(OutcomeUnknownError, client.recovery, REQUEST)
    good = {"request_id": REQUEST, "state": "failed", "code": "X", "reported_at": NOW}
    for change in ({"state": "succeeded"}, {"code": "Y"}, {"request_id": "x"}, {"reported_at": None}, {"more": 1}):
        server.raw = _reply(json.dumps(good | change).encode())
        _fails(OutcomeUnknownError, client.result, REQUEST, "FAILED", "X")


def test_a_wrong_argument_sends_nothing(server) -> None:
    client = _client(server)
    for call in (client.claim, client.recovery, lambda value: client.result(value, "FAILED", "X")):
        with pytest.raises(ValueError):
            call("../work")
    for state, code in (
        ("failed", "X"),
        ("FAILED", "x y"),
        ("UNCERTAIN", CONFLICTING_REPORTS),
        ("FAILED", CONFLICTING_REPORTS),
    ):
        with pytest.raises(ValueError):
            client.result(REQUEST, state, code)
    assert server.seen == []

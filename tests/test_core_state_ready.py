"""``privilege-broker-state ready`` asks the running service, and never shows the token."""

from __future__ import annotations

import json
import re
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import uvicorn
from test_core_maintenance import TOKEN, _app
from test_server_extra import BLOCK

from privilege_broker.core import state_command
from privilege_broker.core.migrations import migrate
from privilege_broker.core.state_command import main
from privilege_broker.pve.service import BrokerStore

ROOT = Path(__file__).parents[1]
SETTING = "PVE_BROKER_MONITORING_TOKEN_FILE"
REFUSAL = json.dumps({"detail": "the service is closed", "code": "service_closed"}).encode()


@pytest.fixture(autouse=True)
def token_file(tmp_path, monkeypatch) -> Path:
    path = tmp_path / "token"
    path.write_text(TOKEN + "\n")
    monkeypatch.setenv(SETTING, str(path))
    return path


def _run(capfd, *options: str) -> tuple[int, str]:
    status = main(["ready", *options])
    out, err = capfd.readouterr()
    assert out == ""
    assert TOKEN not in err
    return status, err


def _reply(status: int, body: bytes = b"", **headers: str):
    def send(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(status)
        for name, value in headers.items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    return send


@contextmanager
def _server(replies: dict):
    """A real HTTP server on loopback. ``calls`` lists the target of each request."""
    calls: list[str] = []
    stop = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            calls.append(self.path)
            self.server.stop = stop
            replies.get(self.path, _reply(200))(self)

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, args=(0.02,))
    thread.start()
    try:
        yield server.server_address[1], calls
    finally:
        stop.set()
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.fixture
def service(monkeypatch):
    """Start a server and let the command call it in place of the fixed address."""
    servers = []

    def start(replies: dict) -> list[str]:
        server = _server(replies)
        port, calls = server.__enter__()
        servers.append(server)
        monkeypatch.setattr(state_command, "_SERVICE", ("127.0.0.1", port))
        return calls

    yield start
    for server in servers:
        server.__exit__(None, None, None)


def test_address_is_the_one_of_the_image() -> None:
    (line,) = re.findall(r"^ENTRYPOINT (.+)$", (ROOT / "Containerfile").read_text(), re.MULTILINE)
    command = json.loads(line)
    address = (command[command.index("--host") + 1], int(command[command.index("--port") + 1]))
    assert state_command._SERVICE == address


@pytest.fixture
def real_service(tmp_path, monkeypatch):
    """The application with its closed state and monitoring pages, served by uvicorn."""
    store = BrokerStore(tmp_path / "broker.sqlite")
    migrate(store)
    listener = socket.create_server(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(_app(store), log_config=None))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]})
    thread.start()
    monkeypatch.setattr(state_command, "_SERVICE", listener.getsockname())
    yield tmp_path
    server.should_exit = True
    thread.join(30)
    listener.close()
    store.close()


def test_open_service_is_ready_but_not_closed(real_service, capfd) -> None:
    assert _run(capfd) == (0, "")
    assert _run(capfd, "--closed") == (1, "privilege-broker-state: the service is not closed\n")


@pytest.mark.parametrize("name", ["closed", "closed-by-updater"])
def test_closed_service_is_ready_and_closed(real_service, capfd, name) -> None:
    (real_service / name).touch()
    assert _run(capfd) == (0, "")
    assert _run(capfd, "--closed") == (0, "")


def test_wrong_token_is_a_failure(real_service, token_file, capfd) -> None:
    token_file.write_text("another-synthetic-monitoring-token-1")
    assert _run(capfd) == (1, "privilege-broker-state: /ready replied with status 404, not 200\n")


@pytest.mark.parametrize("status", [204, 401, 503])
def test_each_other_status_is_a_failure(service, capfd, status) -> None:
    calls = service({"/ready": _reply(status)})
    for options in ((), ("--closed",)):
        assert _run(capfd, *options) == (1, f"privilege-broker-state: /ready replied with status {status}, not 200\n")
    assert calls == ["/ready", "/ready"]


def test_redirect_is_not_followed(service, capfd) -> None:
    calls = service({"/ready": _reply(302, Location="/elsewhere")})
    assert _run(capfd)[0] == 1
    assert calls == ["/ready"]


def test_proxy_of_the_environment_is_not_used(service, monkeypatch, capfd) -> None:
    with _server({}) as (proxy_port, proxy_calls):
        for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
            monkeypatch.setenv(name, f"http://127.0.0.1:{proxy_port}")
        for name in ("no_proxy", "NO_PROXY"):
            monkeypatch.delenv(name, raising=False)
        calls = service({"/ready": _reply(503)})
        assert _run(capfd)[0] == 1
    assert (calls, proxy_calls) == (["/ready"], [])


@pytest.mark.parametrize(
    "health",
    [
        _reply(200, REFUSAL),
        _reply(503),
        _reply(503, b'{"code": "internal_error"}'),
        _reply(503, b'["service_closed"]'),
        _reply(503, b"[" * 100_000),
        # A reply that is longer than the limit is not read to its end.
        _reply(503, REFUSAL[:-1] + b" " * 2000 + b"}"),
    ],
    ids=["status", "empty", "code", "list", "nested", "long"],
)
def test_health_reply_that_is_not_the_closed_refusal(service, capfd, health) -> None:
    calls = service({"/health": health})
    assert _run(capfd, "--closed") == (1, "privilege-broker-state: the service is not closed\n")
    assert calls == ["/ready", "/health"]


def _silent(handler) -> None:
    handler.server.stop.wait(30)


def _trickle(handler) -> None:
    """Send a header line byte by byte, so that no single read waits long."""
    handler.wfile.write(b"HTTP/1.1 200 OK\r\n")
    end = time.monotonic() + 30
    try:
        while time.monotonic() < end and not handler.server.stop.wait(0.05):
            handler.wfile.write(b"x")
    except OSError:
        pass


@pytest.mark.parametrize("page", ["/ready", "/health"])
@pytest.mark.parametrize("slow", [_silent, _trickle])
def test_whole_check_has_a_time_limit(service, monkeypatch, capfd, page, slow) -> None:
    monkeypatch.setattr(state_command, "_READY_SECONDS", 0.5)
    service({page: slow})
    started = time.monotonic()
    assert _run(capfd, "--closed") == (1, "privilege-broker-state: the service did not answer in time\n")
    assert time.monotonic() - started < 3


def test_service_that_does_not_listen_is_a_failure(monkeypatch, capfd) -> None:
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        monkeypatch.setattr(state_command, "_SERVICE", unused.getsockname())
        assert _run(capfd) == (1, "privilege-broker-state: the service did not give a usable reply\n")


def test_text_of_the_service_is_not_shown(service, capfd) -> None:
    def echo(handler) -> None:
        handler.wfile.write(f"no HTTP {handler.headers['Authorization']}\r\n\r\n".encode())

    service({"/ready": echo})
    assert _run(capfd) == (1, "privilege-broker-state: the service did not give a usable reply\n")


def test_missing_setting_is_a_failure(service, monkeypatch, capfd) -> None:
    calls = service({})
    for value in (None, ""):
        if value is None:
            monkeypatch.delenv(SETTING)
        else:
            monkeypatch.setenv(SETTING, value)
        assert _run(capfd) == (1, f"privilege-broker-state: {SETTING} is not set\n")
    assert calls == []


@pytest.mark.parametrize("content", [None, "short", f"{TOKEN}\n{TOKEN}"], ids=["missing", "short", "two-lines"])
def test_unusable_token_file_is_a_failure(service, token_file, capfd, content) -> None:
    calls = service({})
    if content is None:
        token_file.unlink()
    else:
        token_file.write_text(content)
    status, err = _run(capfd)
    assert status == 1
    assert err.startswith(f"privilege-broker-state: {SETTING} is invalid: ")
    assert str(token_file) not in err
    assert calls == []


@pytest.mark.parametrize("line", [["ready", "--database", "x"], ["ready", "--token", "x"], ["ready", "extra"]])
def test_wrong_command_line_is_status_2(line) -> None:
    with pytest.raises(SystemExit) as error:
        main(line)
    assert error.value.code == 2


def test_command_needs_no_server_package(token_file) -> None:
    with _server({"/health": _reply(503, REFUSAL)}) as (port, calls):
        code = (
            "from privilege_broker.core import state_command\n"
            f"state_command._SERVICE = ('127.0.0.1', {port})\n"
            "sys.exit(state_command.main(['ready', '--closed']))"
        )
        result = subprocess.run(
            [sys.executable, "-c", BLOCK + code], capture_output=True, text=True, timeout=30, cwd=ROOT
        )
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")
    assert calls == ["/ready", "/health"]

"""The notice of ``check`` about a newer public release. No test uses the network."""

from __future__ import annotations

import io
import json
import os
import shlex
import socket
import stat
import subprocess
import threading
import urllib.error
import urllib.request
import urllib.response
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

pytest.importorskip("fcntl")

from test_updater import host  # noqa: E402, F401
from test_updater_apply import apply, prepare_host  # noqa: E402
from test_updater_steps import Host  # noqa: E402

from privilege_broker import updater, updater_files  # noqa: E402

# Before the fixture of conftest replaces them.
OPEN, NOTICE = updater._open_release, updater._release_notice
FAILED = "The lookup of a newer release failed.\n"


def release(tag: object) -> bytes:
    return json.dumps({"tag_name": tag, "body": "text of the reply"}).encode()


@pytest.fixture(autouse=True)
def notice(_no_release_lookup, monkeypatch) -> None:
    monkeypatch.setattr(updater, "_release_notice", NOTICE)


def answer(monkeypatch, body: bytes | Exception) -> list:
    calls = []

    def open_release(*, github_token=None):
        calls.append(1)
        if isinstance(body, Exception):
            raise body
        return io.BytesIO(body)

    monkeypatch.setattr(updater, "_open_release", open_release)
    return calls


def checked(host, capsys, status: int) -> str:  # noqa: F811
    """Run ``check`` and return what follows its own line."""
    assert host.check() == status
    output = capsys.readouterr()
    assert output.err == ""
    return output.out.split("\n", 1)[1]


@pytest.mark.parametrize(("approved", "status"), [("0.7.0", 0), ("0.8.0", 3)])
def test_a_newer_release_is_named_with_its_command(host, capsys, monkeypatch, approved, status) -> None:  # noqa: F811
    host.approve(host.pin.read_text().replace("0.8.0", approved))
    answer(monkeypatch, release("v0.20.1"))
    before = host.pin.read_bytes()
    assert checked(host, capsys, status) == (
        "Newer release: 0.20.1. Notes: https://github.com/mikomiel/privilege-broker/releases/tag/v0.20.1 "
        "Add the other options of this host. "
        "Approve it with: privilege-broker-updater approve 0.20.1 "
        f"--pin {shlex.quote(str(host.pin))} --container broker\n"
    )
    assert host.pin.read_bytes() == before


PIN = "/etc/privilege-broker/approved-image"
CONTAINER = "privilege-broker"


def named_command(capsys, monkeypatch, program: str) -> str:
    """Return the command of the notice when argv[0] is *program*."""
    monkeypatch.setattr("sys.argv", [program])
    answer(monkeypatch, release("v0.20.1"))
    updater._release_notice("0.8.0", PIN, CONTAINER)
    return capsys.readouterr().out.removesuffix("\n").partition("Approve it with: ")[2]


def installed(path) -> str:
    path.parent.mkdir(exist_ok=True)
    path.write_text('#!/bin/sh\necho "$@"\n')
    path.chmod(0o755)
    return str(path)


@pytest.mark.parametrize("called", ["absolute", "relative", "link"])
def test_the_command_names_the_installed_program(tmp_path, capsys, monkeypatch, called) -> None:
    program = installed(tmp_path / "a directory" / "privilege-broker-updater")
    monkeypatch.chdir(tmp_path)
    if called == "relative":
        program = "a directory/privilege-broker-updater"
    elif called == "link":
        (tmp_path / "other name").symlink_to(program)
        program = str(tmp_path / "other name")
    command = named_command(capsys, monkeypatch, program)
    assert shlex.split(command) == [str(tmp_path / program), "approve", "0.20.1"]
    monkeypatch.chdir("/")
    result = subprocess.run(command, shell=True, capture_output=True, text=True, check=True)
    assert result.stdout == "approve 0.20.1\n"


@pytest.mark.parametrize("name", ["updater.py", "pytest", "missing/privilege-broker-updater"])
def test_the_command_keeps_the_bare_name_without_a_program_path(tmp_path, capsys, monkeypatch, name) -> None:
    if name == "pytest":
        installed(tmp_path / name)
    elif name == "updater.py":
        (tmp_path / name).touch()
    command = named_command(capsys, monkeypatch, str(tmp_path / name))
    assert command == "privilege-broker-updater approve 0.20.1"


@pytest.mark.parametrize(("pin", "container", "options"), [
    ("/etc/other place/image", "other broker", ["--pin", "/etc/other place/image", "--container", "other broker"]),
    ("/etc/other place/image", CONTAINER, ["--pin", "/etc/other place/image"]),
    (PIN, "other broker", ["--container", "other broker"]),
    ("pin file", CONTAINER, ["--pin", "{}/pin file"]),
    (PIN, CONTAINER, []),
])
def test_the_command_keeps_the_options_of_check(tmp_path, capsys, monkeypatch, pin, container, options) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.argv", ["pytest"])
    answer(monkeypatch, release("v0.20.1"))
    updater._release_notice("0.8.0", pin, container)
    before, _, command = capsys.readouterr().out.removesuffix("\n").partition(" Approve it with: ")
    expected = [option.format(tmp_path) for option in options]
    assert shlex.split(command) == ["privilege-broker-updater", "approve", "0.20.1", *expected]
    assert before.endswith(" Add the other options of this host.") == bool(options)


@pytest.mark.parametrize(("approved", "status", "tag"), [
    ("0.7.0", 0, "v0.7.0"),  # Equal to the running version.
    ("0.7.0", 0, "v0.6.9"),
    ("0.8.0", 3, "v0.8.0"),  # Approved already.
    ("0.9.0", 3, "v0.8.0"),  # Older than the approved one.
])  # fmt: skip
def test_no_release_after_the_consent_adds_nothing(host, capsys, monkeypatch, approved, status, tag) -> None:  # noqa: F811
    host.approve(host.pin.read_text().replace("0.8.0", approved))
    answer(monkeypatch, release(tag))
    assert checked(host, capsys, status) == ""


@pytest.mark.parametrize("body", [
    release("0.9.0"), release("v0.9"), release("v0.9.0-rc.1"), release("v0.9.0\n"), release("v00.9.0"),
    release(None), b"[]", b"{}", b"not json", b"[" * 100_000,
    release("v0.9.0") + b" " * updater._LATEST_LIMIT,
    OSError("proxy http://user:secret@192.0.2.1 failed"),
])  # fmt: skip
def test_a_reply_that_cannot_be_used_is_one_fixed_line(host, capsys, monkeypatch, body) -> None:  # noqa: F811
    answer(monkeypatch, body)
    assert checked(host, capsys, 3) == FAILED


def test_a_slow_reply_ends_at_the_deadline(host, capsys, monkeypatch) -> None:  # noqa: F811
    answer(monkeypatch, release("v0.9.0"))
    monkeypatch.setattr(updater, "_LATEST_SECONDS", -1)
    assert checked(host, capsys, 3) == FAILED


def test_the_option_turns_the_lookup_off(host, capsys, monkeypatch) -> None:  # noqa: F811
    calls = answer(monkeypatch, release("v0.9.0"))
    command = ["check", "--pin", str(host.pin), "--container", "broker", "--no-release-notice"]
    assert updater.main(command) == 3
    assert capsys.readouterr().out.count("\n") == 1 and calls == []


def test_a_failed_check_stays_as_it_is(host, capsys, monkeypatch) -> None:  # noqa: F811
    calls = answer(monkeypatch, release("v0.9.0"))
    host.container(running=False)
    assert host.check() == 1
    assert capsys.readouterr().out == "" and calls == []


def test_apply_makes_no_lookup(tmp_path, monkeypatch) -> None:
    calls = answer(monkeypatch, release("v99.0.0"))
    world = Host(tmp_path.resolve(), monkeypatch)
    prepare_host(world, monkeypatch)
    assert apply(world) == 0
    assert calls == []


@pytest.fixture
def server(monkeypatch):
    """A local server in place of GitHub: it records each request and redirects ``/moved`` to another host name."""
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.path, dict(self.headers)))
            if self.path == "/moved":
                self.send_response(302)
                self.send_header("Location", f"http://localhost:{self.server.server_port}/latest")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(release("v0.9.0"))

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as served:
        thread = threading.Thread(target=served.serve_forever, daemon=True)
        thread.start()
        monkeypatch.setattr(urllib.request, "getproxies", dict)
        monkeypatch.setattr(updater, "_open_release", OPEN)
        yield f"http://127.0.0.1:{served.server_port}", requests
        served.shutdown()


def test_the_request_has_no_host_data(host, capsys, monkeypatch, server) -> None:  # noqa: F811
    url, requests = server
    assert updater._LATEST == "https://api.github.com/repos/mikomiel/privilege-broker/releases/latest"
    monkeypatch.setattr(updater, "_LATEST", f"{url}/latest")
    assert checked(host, capsys, 3).startswith("Newer release: 0.9.0.")
    ((_, headers),) = requests
    assert headers["User-Agent"] == "privilege-broker-updater"
    assert not {"Authorization", "Cookie"} & headers.keys()


def test_a_redirect_is_not_followed(host, capsys, monkeypatch, server) -> None:  # noqa: F811
    url, requests = server
    monkeypatch.setattr(updater, "_LATEST", f"{url}/moved")
    assert checked(host, capsys, 3) == FAILED
    assert [path for path, _ in requests] == ["/moved"]


def test_check_github_token_file_sends_header_only_to_api_github(host, tmp_path, capsys, monkeypatch) -> None:  # noqa: F811
    token, token_file = "ghp_synthNoticeToken", tmp_path / "github-token"
    token_file.write_text(f"{token}\n")
    token_file.chmod(0o600)
    above = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=os.getuid())
    monkeypatch.setattr(updater_files, "_ROOT_UID", os.getuid())
    monkeypatch.setattr(updater_files, "_status", lambda p: above if p in tmp_path.parents else os.lstat(p))
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    monkeypatch.setattr(updater, "_open_release", OPEN)
    seen = []

    def https_open(_self, req):
        seen.append(req)
        body = io.BytesIO(release("v0.9.0"))
        reply = urllib.response.addinfourl(body, {}, req.full_url, 200)
        reply.read1, reply.msg = body.read1, "OK"
        return reply

    monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", https_open)
    cmd = ["check", "--pin", str(host.pin), "--container", "broker"]
    assert updater.main([*cmd, "--github-token-file", str(token_file)]) == 3
    assert "Newer release: 0.9.0." in capsys.readouterr().out
    assert seen.pop().get_header("Authorization") == f"Bearer {token}"
    assert updater.main(cmd) == 3
    capsys.readouterr()
    assert not seen.pop().has_header("Authorization")
    monkeypatch.setattr(updater, "_LATEST", "https://other.example/releases/latest")
    assert updater.main([*cmd, "--github-token-file", str(token_file)]) == 3
    capsys.readouterr()
    assert not seen.pop().has_header("Authorization")


def test_check_refuses_token_file_with_no_release_notice_or_bad_file(host, capsys) -> None:  # noqa: F811
    base = ["check", "--pin", str(host.pin), "--container", "broker"]
    assert updater.main([*base, "--no-release-notice", "--github-token-file", "/nonexistent"]) == 1
    assert "--no-release-notice" in capsys.readouterr().err
    assert updater.main([*base, "--github-token-file", "relative-token"]) == 1
    assert "github token:" in capsys.readouterr().err


@pytest.mark.parametrize("with_token", [True, False])
def test_a_refused_token_adds_one_line_and_keeps_the_status(host, tmp_path, capsys, monkeypatch, with_token) -> None:  # noqa: F811
    token, token_file = "ghp_synthRefusedToken", tmp_path / "github-token"
    token_file.write_text(f"{token}\n")
    token_file.chmod(0o600)
    above = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=os.getuid())
    monkeypatch.setattr(updater_files, "_ROOT_UID", os.getuid())
    monkeypatch.setattr(updater_files, "_status", lambda p: above if p in tmp_path.parents else os.lstat(p))

    def open_release(*, github_token=None):
        raise urllib.error.HTTPError(updater._LATEST, 401, f"bad {github_token}", {}, None)

    monkeypatch.setattr(updater, "_open_release", open_release)
    options = ["--github-token-file", str(token_file)] if with_token else []
    assert updater.main(["check", "--pin", str(host.pin), "--container", "broker", *options]) == 3
    output = capsys.readouterr()
    refusal = "GitHub refused the token. Check the file of --github-token-file.\n" if with_token else ""
    assert output.out.split("\n", 1)[1] == FAILED + refusal
    assert output.err == "" and token not in output.out


@pytest.mark.parametrize("scheme", ["http://", "https://", ""])
@pytest.mark.parametrize("call", ["release", "attestation"])
def test_a_proxy_gets_a_tunnel_request_without_the_token(tmp_path, monkeypatch, scheme, call) -> None:
    for name in [name for name in os.environ if name.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)
    token, received = "ghp_synthProxyToken", bytearray()
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(10)

        def serve() -> None:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(10)
                while not received.endswith(b"\r\n\r\n"):
                    received.extend(connection.recv(65536))
                connection.sendall(b"HTTP/1.1 200 ok\r\n\r\n")
                received.extend(connection.recv(65536))  # The start of TLS with the server behind the tunnel.

        proxy = threading.Thread(target=serve)
        proxy.start()
        monkeypatch.setenv("HTTPS_PROXY", f"{scheme}127.0.0.1:{listener.getsockname()[1]}")
        with pytest.raises((OSError, updater.UpdaterError)):
            if call == "release":
                OPEN(token)
            else:
                updater_files._download("https://api.github.com/x", tmp_path / "out", 1024, 5, github_token=token)
        proxy.join()
    request, _, tunnel = bytes(received).partition(b"\r\n\r\n")
    assert request.startswith(b"CONNECT api.github.com:443 ") and tunnel.startswith(b"\x16\x03")
    assert token.encode() not in received and b"authorization: bearer" not in received.lower()

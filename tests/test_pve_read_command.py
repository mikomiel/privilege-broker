"""The command and the HTTP service of the read lane, against the synthetic PVE API of the metadata tests."""

from __future__ import annotations

import fcntl
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from contextlib import closing, contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest
import test_pve_read_metadata as metadata
from free_ports import free_ports

from privilege_broker.core.identity import extractor_from_json
from privilege_broker.pve import read_audit, read_command, read_service
from privilege_broker.pve.environment import ConfigurationError
from privilege_broker.pve.read_audit import ReadAudit, ReadOutcome
from privilege_broker.pve.read_policy import ReadError, ReadRequest
from privilege_broker.pve.read_service import MAX_CALLS_PER_MINUTE, MAX_READS, ReadServer, ReadService

NODE, POLICY = metadata.NODE, metadata.POLICY
pve = metadata.server
IDENTITY = "CN=reader.example.test"
OTHER = "CN=other.example.test"
CLIENTS = json.dumps({IDENTITY: "192.0.2.10", OTHER: ["192.0.2.11"]})
HEADERS = [("X-Pve-Broker-Mtls-Identity", IDENTITY), ("X-Pve-Broker-Mtls-Source-Ip", "192.0.2.10")]
OTHER_HEADERS = [("X-Pve-Broker-Mtls-Identity", OTHER), ("X-Pve-Broker-Mtls-Source-Ip", "192.0.2.11")]
MONITORING = "0" * 40
EXAMPLE_POLICY = Path(__file__).parents[1] / "examples" / "pve-policy-v3.json"


def _call(port, body=b"", headers=HEADERS, path="/v1/pve/reads", method="POST", host="127.0.0.1"):
    """Send one request. The headers are a list, so that a test can repeat a name."""
    if isinstance(body, dict):
        body = json.dumps(body).encode()
    with closing(http.client.HTTPConnection(host, port, timeout=20)) as connection:
        connection.putrequest(method, path)
        for name, value in [*headers, ("Content-Length", str(len(body)))]:
            connection.putheader(name, value)
        connection.endheaders(body)
        reply = connection.getresponse()
        text = reply.read()
        assert "Python" not in reply.headers["Server"] and reply.headers["Cache-Control"] == "no-store"
        return reply.status, json.loads(text) if reply.headers["Content-Type"] == "application/json" else text.decode()


def _body(action="node.status", kind="node", target=NODE):
    return {"action": action, "target_kind": kind, "target_id": target}


def _refusal(code):
    return {"detail": "the read returned no data", "code": code}


@contextmanager
def _lane(pve, directory, policy=POLICY, token=MONITORING):
    audit = directory / "audit.jsonl"
    service = ReadService(policy, pve.client, ReadAudit(audit))
    with ReadServer(("127.0.0.1", 0), service, extractor_from_json(CLIENTS), token) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()

        def records():
            return [json.loads(line) for line in audit.read_text().splitlines()] if audit.exists() else []

        try:
            yield SimpleNamespace(port=server.server_address[1], audit=audit, records=records, service=service)
        finally:
            server.shutdown()
            thread.join()


@pytest.fixture
def lane(pve, tmp_path):
    with _lane(pve, tmp_path) as found:
        yield found


def _total(lane, action, outcome):
    line = f'privilege_broker_pve_read_requests_total{{action="{action}",outcome="{outcome}"}} '
    return next(int(row.removeprefix(line)) for row in lane.service.metrics().decode().splitlines() if line in row)


@pytest.mark.parametrize(
    ("action", "kind", "target", "member"),
    [
        ("node.status", "node", NODE, "uptime"),
        ("guest.list", "node", NODE, "guests"),
        ("guest.status", "ct", 7001, "status"),
        ("guest.status", "vm", 8001, "status"),
        ("storage.list", "node", NODE, "storages"),
        ("backup.list", "node", NODE, "backups"),
        ("guest.config", "ct", 7001, "cores"),
        ("guest.snapshots", "vm", 8001, "snapshots"),
        ("task.list", "node", NODE, "tasks"),
    ],
)
def test_each_action_returns_the_envelope_and_writes_one_record(lane, action, kind, target, member) -> None:
    status, reply = _call(lane.port, _body(action, kind, target))
    assert status == 200 and member in reply["data"]
    assert (reply["schema"], reply["action"], reply["target_id"]) == ("pve-read.v1", action, target)
    assert reply["risk_tier"] == "R0" and reply["untrusted_output"] is True
    assert metadata.MARK not in str(reply)
    (record,) = lane.records()
    assert record.pop("timestamp") > 0 and record.pop("duration_ms") >= 0
    assert record == {
        "requester": IDENTITY, "action": action, "target_kind": kind, "target_id": target, "risk_tier": "R0",
        "outcome": "completed", "truncated": False, "omitted_bytes": 0,
    }  # fmt: skip
    assert _total(lane, action, "ok") == 1


@pytest.mark.parametrize(
    ("body", "label"),
    [
        (_body("ct.logs", "ct", 7001), "ct.logs"),  # The policy permits this R1 read, but it has no collector.
        (_body("ct.logs", "ct", 7099), "ct.logs"),
        (_body("host.logs", "host_unit", "pveproxy.service"), "host.logs"),
        (_body("ct.exec", "ct", 7001), "other"),
        (_body("no.such", "ct", 7001), "other"),
        (_body(target=True), "node.status"),
        (_body("node.status", "node", "../x"), "node.status"),
    ],
)
def test_a_refused_read_sends_nothing_to_pve(lane, pve, body, label) -> None:
    assert POLICY.allows_read("ct", "ct.logs", 7001) and POLICY.allows_host_unit("pveproxy.service")
    assert _call(lane.port, body) == (403, _refusal("PVE_READ_REFUSED"))
    assert [record["outcome"] for record in lane.records()] == ["refused"]
    assert pve.seen == [] and _total(lane, label, "refused") == 1


def test_a_denied_guest_and_an_unknown_guest_have_the_same_reply(lane) -> None:
    replies = [_call(lane.port, _body("guest.status", "ct", guest)) for guest in (7099, 7098)]
    assert replies == [(403, _refusal("PVE_READ_REFUSED"))] * 2


@pytest.mark.parametrize(
    ("guests", "status", "outcome"),
    [
        ([{"vmid": 7001, "status": "running", "name": "password=synthetic"}], 409, "sensitive_blocked"),
        ([{"vmid": 7001, "status": "running", "name": "x" * 1000}] * 300, 422, "truncated"),
        ("wrong", 503, "unavailable"),
    ],
)
def test_each_failure_has_its_code_and_a_record(lane, pve, guests, status, outcome) -> None:
    pve.replies[f"{metadata.BASE}/lxc"] = guests
    assert _call(lane.port, _body("guest.list")) == (status, _refusal(f"PVE_READ_{outcome.upper()}"))
    assert [record["outcome"] for record in lane.records()] == [outcome]
    assert "synthetic" not in lane.audit.read_text()
    assert _total(lane, "guest.list", outcome) == 1


def test_an_unexpected_error_is_recorded_and_shows_only_its_type(lane, monkeypatch, caplog) -> None:
    def fail(*args):
        raise RuntimeError(metadata.MARK)

    monkeypatch.setattr(read_service, "read_metadata", fail)
    assert _call(lane.port, _body()) == (503, _refusal("PVE_READ_UNAVAILABLE"))
    assert [record["outcome"] for record in lane.records()] == ["unavailable"]
    assert "RuntimeError" in caplog.text and metadata.MARK not in caplog.text


@pytest.mark.parametrize(
    "body",
    [
        b"", b"{", b"[]", b"\xff", b"[" * 1000, b'{"action": "node.status"}',
        json.dumps({**_body(), "requester": "CN=admin.example.test"}).encode(),
        json.dumps(_body()).encode().replace(b"{", b'{"action": "guest.list", '),
        json.dumps(_body()).encode() + b" " * 1024,
        b" " * 200_000,
    ],
)  # fmt: skip
def test_a_malformed_body_is_refused_with_a_record_without_names(lane, pve, body) -> None:
    assert _call(lane.port, body) == (403, _refusal("PVE_READ_REFUSED"))
    (record,) = lane.records()
    assert (record["requester"], record["action"], record["target_id"]) == (IDENTITY, "", "")
    assert pve.seen == []


@pytest.mark.parametrize(
    "framing", [b"", b"Content-Length: 1\r\nContent-Length: 1\r\n", b"Content-Length: -1\r\n",
                b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n"],
)  # fmt: skip
def test_a_body_without_one_length_is_refused(lane, framing) -> None:
    head = b"".join(f"{name}: {value}\r\n".encode() for name, value in HEADERS)
    with socket.create_connection(("127.0.0.1", lane.port), 10) as client:
        client.sendall(b"POST /v1/pve/reads HTTP/1.1\r\n" + head + framing + b"\r\n")
        assert client.makefile("rb").readline().split()[1] == b"403"
    assert [record["action"] for record in lane.records()] == [""]


@pytest.mark.parametrize(
    "headers",
    [
        [],
        HEADERS[:1],
        HEADERS[1:],
        [HEADERS[0], ("X-Pve-Broker-Mtls-Source-Ip", "192.0.2.11")],
        [("X-Pve-Broker-Mtls-Identity", "CN=unknown.example.test"), HEADERS[1]],
        [HEADERS[0], *HEADERS],
        [*HEADERS, HEADERS[1]],
    ],
)
def test_a_call_without_a_verified_identity_leaves_no_record(lane, pve, headers) -> None:
    assert _call(lane.port, _body(), headers) == (403, _refusal("PVE_READ_REFUSED"))
    assert lane.records() == [] and pve.seen == []
    assert _total(lane, "other", "unverified") == 1


def test_a_malformed_header_line_cannot_hide_a_repeated_identity(lane) -> None:
    head = "".join(f"{name}: {value}\r\n" for name, value in HEADERS) + "no separator\r\n"
    text = json.dumps(_body())
    with socket.create_connection(("127.0.0.1", lane.port), 10) as client:
        client.sendall(f"POST /v1/pve/reads HTTP/1.1\r\n{head}Content-Length: {len(text)}\r\n\r\n{text}".encode())
        assert client.makefile("rb").readline().split()[1] == b"403"
    assert lane.records() == []


@pytest.mark.parametrize(
    "lines",
    [
        # Two CR end the headers for the parser of the standard library, so it does not see the second identity.
        [*HEADERS, ("X", "a\r\r"), *OTHER_HEADERS],
        # One CR ends a line for that parser. Thus one header of the caller can contain a complete identity.
        [("X", "a\r" + "\r".join(f"{name}: {value}" for name, value in OTHER_HEADERS) + "\r\r"), *HEADERS],
        [("X", "a\r" + "\r".join(f"{name}: {value}" for name, value in HEADERS))],
        [*HEADERS, ("X", "a\r")],
    ],
)
def test_a_bare_cr_cannot_hide_or_add_an_identity(lane, pve, lines) -> None:
    text = json.dumps(_body())
    head = "".join(f"{name}: {value}\r\n" for name, value in [("Content-Length", len(text)), *lines])
    with socket.create_connection(("127.0.0.1", lane.port), 10) as client:
        client.sendall(f"POST /v1/pve/reads HTTP/1.1\r\n{head}\r\n{text}".encode())
        assert client.makefile("rb").readline().split()[1] == b"403"
    assert lane.records() == [] and pve.seen == []
    assert _total(lane, "other", "unverified") == 1


def test_the_identity_counts_only_from_a_loopback_peer(lane, monkeypatch) -> None:
    setup = read_service._Handler.setup

    def from_elsewhere(self):
        setup(self)
        self.client_address = ("192.0.2.10", 1)

    monkeypatch.setattr(read_service._Handler, "setup", from_elsewhere)
    assert _call(lane.port, _body())[0] == 403
    assert lane.records() == []


def test_without_a_durable_record_the_caller_gets_no_data(lane, caplog) -> None:
    lane.audit.touch(0o644)
    lane.audit.chmod(0o644)
    assert _call(lane.port, _body()) == (503, _refusal("PVE_READ_UNAVAILABLE"))
    assert lane.audit.read_text() == "" and "audit log cannot be written" in caplog.text
    assert _total(lane, "node.status", "unavailable") == 1 and _total(lane, "node.status", "ok") == 0


def test_a_lock_of_another_process_does_not_keep_the_connections(lane, monkeypatch) -> None:
    monkeypatch.setattr(read_audit, "_LOCK_SECONDS", 0.2)
    lane.audit.touch(0o600)
    with lane.audit.open() as other:
        fcntl.flock(other, fcntl.LOCK_SH)
        assert _call(lane.port, _body()) == (503, _refusal("PVE_READ_UNAVAILABLE"))
    assert lane.records() == [] and _total(lane, "node.status", "unavailable") == 1
    assert _call(lane.port, _body())[0] == 200


def test_the_record_is_written_before_the_reply(lane, monkeypatch) -> None:
    seen = []
    reply = read_service._Handler._reply
    monkeypatch.setattr(
        read_service._Handler, "_reply", lambda self, *args: (seen.append(len(lane.records())), reply(self, *args))
    )
    assert _call(lane.port, _body())[0] == 200
    assert seen == [1]


def test_each_identity_has_its_own_limit_and_the_records_have_one_too(lane, pve, monkeypatch) -> None:
    now = time.monotonic()
    clock = SimpleNamespace(monotonic=lambda: now, time=time.time)
    monkeypatch.setattr(read_service, "time", clock)
    body = _body("ct.logs", "ct", 7001)
    for _ in range(MAX_CALLS_PER_MINUTE):
        assert _call(lane.port, body)[0] == 403
    for _ in range(3):
        assert _call(lane.port, _body()) == (503, _refusal("PVE_READ_UNAVAILABLE"))
    assert pve.seen == [] and _total(lane, "node.status", "limited") == 3
    # The first call above the limit has a record. The next ones have only the counter.
    assert [record["outcome"] for record in lane.records()] == ["refused"] * MAX_CALLS_PER_MINUTE + ["unavailable"]
    assert _call(lane.port, _body(), OTHER_HEADERS)[0] == 200
    now += 60
    assert _call(lane.port, _body())[0] == 200


def test_a_hanging_pve_blocks_neither_the_health_check_nor_the_next_call(lane, pve) -> None:
    release = threading.Event()

    class Hanging:
        def __iter__(self):
            release.wait(20)
            yield b""

    pve.raw = Hanging()
    results = []
    threads = [
        threading.Thread(target=lambda: results.append(_call(lane.port, _body())[0])) for _ in range(MAX_READS)
    ]
    try:
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 10
        while len(pve.seen) < MAX_READS and time.monotonic() < deadline:
            time.sleep(0.01)
        start = time.monotonic()
        assert _call(lane.port, path="/health", method="GET") == (200, {"status": "ok"})
        assert _call(lane.port, _body(), OTHER_HEADERS) == (503, _refusal("PVE_READ_UNAVAILABLE"))
        assert time.monotonic() - start < 5 and not results
        assert len(pve.seen) == MAX_READS and len(lane.records()) == 1
    finally:
        release.set()
        for thread in threads:
            thread.join()
    assert results == [503] * MAX_READS and len(lane.records()) == MAX_READS + 1
    pve.raw = None
    assert _call(lane.port, _body())[0] == 200


def test_a_slow_request_ends_and_too_many_connections_are_closed(lane, monkeypatch) -> None:
    monkeypatch.setattr(read_service, "_TRANSFER_SECONDS", 1.0)
    clients = [socket.create_connection(("127.0.0.1", lane.port), 10) for _ in range(read_service.MAX_CONNECTIONS)]
    try:
        with socket.create_connection(("127.0.0.1", lane.port), 10) as extra:
            assert extra.recv(1) == b""
        start = time.monotonic()
        # Each byte would start a usual timeout again.
        with pytest.raises(OSError):
            while time.monotonic() - start < 8:
                clients[0].send(b"G")
                time.sleep(0.1)
        assert time.monotonic() - start < 5
        assert all(client.recv(1) == b"" for client in clients[1:])
    finally:
        for client in clients:
            client.close()
    deadline = time.monotonic() + 5
    while True:  # The threads end shortly after the close.
        try:
            assert _call(lane.port, path="/health", method="GET")[0] == 200
            break
        except OSError:
            assert time.monotonic() < deadline
    assert lane.records() == []


def test_an_incomplete_or_invalid_request_has_no_record_and_no_count(lane, pve, monkeypatch) -> None:
    before = lane.service.metrics()
    many = [(f"X-{number}", "a") for number in range(120)]
    assert _call(lane.port, _body(), [*HEADERS, *many]) == (431, {"detail": "the request is not valid"})
    monkeypatch.setattr(read_service, "_TRANSFER_SECONDS", 0.5)
    head = "".join(f"{name}: {value}\r\n" for name, value in HEADERS)
    with socket.create_connection(("127.0.0.1", lane.port), 10) as client:
        client.sendall(f"POST /v1/pve/reads HTTP/1.1\r\n{head}Content-Length: 50\r\n\r\n{{".encode())
        assert client.recv(1) == b""
    assert lane.records() == [] and lane.service.metrics() == before and pve.seen == []


@pytest.mark.parametrize(
    ("method", "path", "status"),
    [
        ("GET", "/", 404), ("GET", "/v1/pve/reads", 404), ("POST", "/v1/pve/reads/", 404),
        ("POST", "/v1/broker/requests", 404), ("POST", "/health", 404), ("PUT", "/v1/pve/reads", 501),
        ("GET", "/metrics", 404),
    ],
)  # fmt: skip
def test_nothing_else_is_served(lane, method, path, status) -> None:
    assert _call(lane.port, method=method, path=path) == (status, {"detail": "the request is not valid"})
    assert lane.records() == []


def test_the_metrics_need_the_token(pve, lane, tmp_path) -> None:
    correct = [("Authorization", f"Bearer {MONITORING}")]
    status, text = _call(lane.port, headers=correct, path="/metrics", method="GET")
    assert status == 200 and "# TYPE privilege_broker_pve_read_requests_total counter" in text
    assert text.count("\n") == 2 + 15 * 7 and IDENTITY not in text
    for headers in ([("Authorization", "Bearer " + "1" * 40)], correct * 2):
        assert _call(lane.port, headers=headers, path="/metrics", method="GET")[0] == 404
    with _lane(pve, tmp_path, token="") as closed:
        for headers in (correct, [("Authorization", "Bearer ")]):
            assert _call(closed.port, headers=headers, path="/metrics", method="GET")[0] == 404


@pytest.fixture
def environment(pve, tmp_path):
    (tmp_path / "monitoring").write_text(MONITORING)
    (tmp_path / "policy").write_text(EXAMPLE_POLICY.read_text())
    return {
        "PVE_READ_CLIENTS_JSON": CLIENTS,
        "PVE_READ_POLICY_FILE": str(tmp_path / "policy"),
        "PVE_READ_PVE_HOST": "127.0.0.1",
        "PVE_READ_PVE_PORT": str(pve.server_port),
        "PVE_READ_PVE_CA_FILE": pve.client.ca_path,
        "PVE_READ_PVE_TOKEN_FILE": pve.client.token_path,
        "PVE_READ_AUDIT_FILE": str(tmp_path / "audit.jsonl"),
        "PVE_READ_LISTEN_PORT": str(free_ports(1)[0]),
        "PVE_READ_MONITORING_TOKEN_FILE": str(tmp_path / "monitoring"),
    }


def _main(monkeypatch, environment, *arguments):
    for name in [name for name in os.environ if name.startswith(("PVE_", "UNIFI_"))]:
        monkeypatch.delenv(name)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    return read_command.main(list(arguments))


def test_the_check_reads_from_pve_and_changes_nothing(environment, pve, tmp_path, monkeypatch, capsys) -> None:
    before = sorted(tmp_path.iterdir())
    assert _main(monkeypatch, environment, "--check") == 0
    assert capsys.readouterr().out == "privilege-broker-pve-read: check passed\n"
    assert [path for path, _ in pve.seen] == ["/api2/json/cluster/resources?type=vm"]
    assert sorted(tmp_path.iterdir()) == before
    pve.raw = b"HTTP/1.1 401 no\r\nContent-Length: 0\r\n\r\n"
    assert _main(monkeypatch, environment, "--check") == 1
    assert "the PVE API gave no usable reply" in capsys.readouterr().err


def test_an_empty_environment_names_every_required_setting() -> None:
    with pytest.raises(ConfigurationError) as caught:
        read_command.load_configuration({})
    assert str(caught.value).split("; ") == [
        f"PVE_READ_{name} is not set"
        for name in ("CLIENTS_JSON", "POLICY_FILE", "PVE_HOST", "PVE_CA_FILE", "PVE_TOKEN_FILE", "AUDIT_FILE")
    ]


def test_the_listener_is_on_loopback_by_default(environment) -> None:
    del environment["PVE_READ_LISTEN_PORT"]
    settings = read_command.load_configuration(environment)
    assert (settings["address"], settings["listen_port"]) == ("127.0.0.1", 8942)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        *(("LISTEN_ADDRESS", value) for value in ("0.0.0.0", "::", "192.0.2.10", "localhost")),
        ("LISTEN_PORT", "0"),
        ("PVE_HOST", "pve-a.example.test:8006"),
        ("PVE_HOST", "https://pve-a.example.test"),
        ("AUDIT_FILE", "audit.jsonl"),
        *(("CLIENTS_JSON", value) for value in ("{}", "[]", '{"a": []}', '{"a": "all"}', '{"": "192.0.2.10"}')),
        ("CLIENTS_JSON", '{"a": "192.0.2.10", "a": "192.0.2.11"}'),
    ],
)
def test_a_wrong_setting_stops_the_start(environment, monkeypatch, capsys, name, value) -> None:
    assert _main(monkeypatch, environment | {f"PVE_READ_{name}": value}) == 2
    error = capsys.readouterr().err
    assert f"PVE_READ_{name} must be " in error and value not in error.replace("127.0.0.1 or ::1", "")


@pytest.mark.parametrize(
    "name",
    ["PVE_BROKER_LEASE_KEY_PATH", "PVE_BROKER_CA_KEY_PATH", "PVE_BROKER_DATABASE", "PVE_BROKER_MTLS_KEY_PATH",
     "PVE_WORKER_SSH_TARGETS", "PVE_EXECUTOR_TOKEN_FILE", "UNIFI_BROKER_POLICY_FILE"],
)  # fmt: skip
@pytest.mark.parametrize("value", ["/synthetic", ""])
def test_a_setting_of_another_component_stops_the_start(environment, monkeypatch, capsys, name, value) -> None:
    assert _main(monkeypatch, environment | {name: value}) == 2
    error = capsys.readouterr().err
    assert error.endswith(f": {name}\n") and "/synthetic" not in error


@pytest.mark.parametrize("name", ["POLICY", "PVE_CA", "PVE_TOKEN", "AUDIT", "MONITORING_TOKEN"])
@pytest.mark.parametrize("kind", ["missing", "content", "mode"])
def test_an_unusable_file_stops_the_start(environment, tmp_path, monkeypatch, capsys, name, kind) -> None:
    path = tmp_path / "secret-name" / "file"
    if kind != "missing":
        path.parent.mkdir()
        path.write_bytes(b"\xff\xfe synthetic")
        path.chmod(0o644 if kind == "mode" else 0o600)
    if name == "AUDIT" and kind == "content":
        pytest.skip("the log can have any content")
    assert _main(monkeypatch, environment | {f"PVE_READ_{name}_FILE": str(path)}, "--check") == 1
    error = capsys.readouterr().err
    assert f"PVE_READ_{name}_FILE cannot be used: " in error
    if name != "MONITORING_TOKEN":  # Its message is the one of the broker.
        assert ("No such file" in error) == (kind == "missing")
    assert "secret-name" not in error and "synthetic" not in error and "0xff" not in error


def test_the_process_serves_a_read_and_stops_on_sigterm(environment, tmp_path) -> None:
    # A version 2 policy is permitted and gives only R0.
    policy = EXAMPLE_POLICY.with_name("pve-policy.json")
    environment |= {"PVE_READ_POLICY_FILE": str(policy), "PATH": os.environ["PATH"]}
    port = int(environment["PVE_READ_LISTEN_PORT"])
    command = [sys.executable, "-m", "privilege_broker.pve.read_command"]
    root = Path(__file__).parents[1]
    with subprocess.Popen(command, env=environment, cwd=root, stderr=subprocess.PIPE, text=True) as process:
        try:
            assert f"listens on 127.0.0.1 port {port}" in process.stderr.readline()
            assert _call(port, path="/health", method="GET") == (200, {"status": "ok"})
            assert _call(port, _body())[0] == 200
            assert _call(port, _body("ct.logs", "ct", 7001))[0] == 403
            second = subprocess.run(command, env=environment, cwd=root, capture_output=True, text=True, timeout=20)
            assert second.returncode == 1 and "PVE_READ_LISTEN_PORT cannot be used" in second.stderr
        finally:
            process.send_signal(signal.SIGTERM)
        assert process.wait(10) == 0
        assert process.stderr.read() == ""
    log = tmp_path / "audit.jsonl"
    assert [json.loads(line)["outcome"] for line in log.read_text().splitlines()] == ["completed", "refused"]
    assert log.stat().st_mode & 0o777 == 0o600


def test_a_stop_during_a_read_does_not_wait_and_leaves_no_record(environment, pve, tmp_path) -> None:
    release = threading.Event()

    class Hanging:
        def __iter__(self):
            release.wait(20)
            yield b""

    pve.raw = Hanging()
    command = [sys.executable, "-m", "privilege_broker.pve.read_command"]
    root, text = Path(__file__).parents[1], json.dumps(_body())
    head = "".join(f"{name}: {value}\r\n" for name, value in [*HEADERS, ("Content-Length", len(text))])
    with subprocess.Popen(command, env=environment, cwd=root, stderr=subprocess.PIPE, text=True) as process:
        try:
            assert "listens on" in process.stderr.readline()
            address = ("127.0.0.1", int(environment["PVE_READ_LISTEN_PORT"]))
            with socket.create_connection(address, 10) as client:
                client.sendall(f"POST /v1/pve/reads HTTP/1.1\r\n{head}\r\n{text}".encode())
                deadline = time.monotonic() + 10
                while not pve.seen and time.monotonic() < deadline:
                    time.sleep(0.01)
                process.send_signal(signal.SIGTERM)
                assert process.wait(5) == 0
                assert client.recv(1) == b""
        finally:
            release.set()
            process.kill()
    assert len(pve.seen) == 1 and not (tmp_path / "audit.jsonl").exists()


def test_the_ipv6_loopback_address_works(pve, tmp_path) -> None:
    service = ReadService(POLICY, pve.client, ReadAudit(tmp_path / "audit.jsonl"))
    try:
        server = ReadServer(("::1", 0), service, extractor_from_json(CLIENTS))
    except OSError:
        pytest.skip("this host has no IPv6 loopback address")
    with server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            assert _call(server.server_address[1], _body(), host="::1")[0] == 200
        finally:
            server.shutdown()
            thread.join()


def test_the_audit_file_does_not_use_the_last_space_of_the_disk(tmp_path, monkeypatch):
    path = tmp_path / "reads.jsonl"
    audit, request = ReadAudit(path), ReadRequest("guest.status", "ct", 7001)
    record = {"timestamp": 1, "requester": "agent", "outcome": ReadOutcome.COMPLETED, "duration_ms": 1}
    for free, lines in ((read_audit.MIN_FREE_BYTES - 1, 0), (read_audit.MIN_FREE_BYTES, 1)):
        space = SimpleNamespace(f_bavail=free, f_frsize=1)
        monkeypatch.setattr(os, "fstatvfs", lambda _, space=space: space)
        with nullcontext() if lines else pytest.raises(ReadError):
            audit.record(request, **record)
        assert len(path.read_text().splitlines()) == lines

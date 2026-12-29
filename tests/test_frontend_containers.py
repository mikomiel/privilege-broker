"""Run each sample TLS frontend in its real server and look at what reaches the service.

The samples run in containers of pinned images, on free loopback ports and in front
of a recording server. Without podman these tests are skipped.
"""

import http.client
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from test_first_installation import ROOT, TRUSTED, _guide_blocks, _ports, host  # noqa: F401

from privilege_broker.pve.service import create_broker_app_from_env

pytestmark = pytest.mark.skipif(shutil.which("podman") is None, reason="needs podman")

NAME = "broker.example.test"
# The documentation names the same Caddy image.
CADDY = "docker.io/library/caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7"
NGINX = "docker.io/library/nginx:1.30.9@sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652"
# The file, its place in the container, the image, how it names a port and the other run options.
PROXIES = {
    "nginx": ("nginx.conf", "/etc/nginx", NGINX, "listen {} ssl", "listen 127.0.0.1:{} ssl",
              ["--tmpfs", "/run", "--tmpfs", "/var/cache/nginx"]),
    "caddy": ("Caddyfile", "/etc/caddy", CADDY, "\n:{} {{", "\n:{} {{",
              ["--tmpfs", "/data", "--tmpfs", "/config"]),
}
# Only the agent port passes these. A placeholder or a variable in a value stays text.
VERSIONS = [("Component-Version", "worker/1.2.3"), ("Mcp-Server-Version", "$host{env.HOME}")]
# Each trusted header twice, but Authorization once: nginx refuses a request that has two.
SPOOFED = [(name, "spoofed") for name in TRUSTED]
SPOOFED += [(name.upper(), "spoofed-again") for name in TRUSTED if name != "authorization"]
SPOOFED += [("X-Forwarded-For", "192.0.2.9"), ("X_Unifi_Broker_Operator", "spoofed"), ("User-Agent", "test"),
            ("Accept-Encoding", "gzip"), ("Connection", "X-Extra"), ("X-Extra", "spoofed")]


class Recorder(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        headers = sorted((name.lower(), value) for name, value in self.headers.items()
                         if name.lower() not in {"connection", "content-length"})
        self.server.seen.append(SimpleNamespace(path=self.path, headers=headers, body=len(body)))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    do_POST = do_GET

    def log_message(self, *args: object) -> None:
        pass


def _certificates(folder: Path) -> Path:
    """Make the certificates with the commands of step 4 of the guide."""
    folder.mkdir()
    for block in _guide_blocks(4)[:3]:
        block = block.replace("/root/privilege-broker-ca", str(folder))
        subprocess.run(["bash", "-euc", block], cwd=folder, check=True, capture_output=True, timeout=60)
    return folder


def _free_ports(count: int) -> tuple[int, ...]:
    with ExitStack() as stack:
        ports = []
        for _ in range(count):
            listener = stack.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            ports.append(listener.getsockname()[1])
        return tuple(ports)


@pytest.fixture(scope="module")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    folder = tmp_path_factory.mktemp("frontend")
    return _certificates(folder / "own"), _certificates(folder / "foreign")


@pytest.fixture(scope="module", params=PROXIES)
def proxy(request, certificates, tmp_path_factory: pytest.TempPathFactory) -> Iterator[SimpleNamespace]:
    file, config, image, listen, local, options = PROXIES[request.param]
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    upstream.seen = []
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    browser_port, agent_port = _free_ports(2)
    ports = {"443": browser_port, "8443": agent_port}
    text = (ROOT / "examples/frontend" / file).read_text()
    changes = [(listen.format(old), local.format(new)) for old, new in ports.items()]
    changes.append(("127.0.0.1:8940", f"127.0.0.1:{upstream.server_port}"))
    if request.param == "caddy":
        changes.append(("tcp4/0.0.0.0", "tcp4/127.0.0.1"))
    for old, new in changes:
        assert old in text
        text = text.replace(old, new)
    sample = tmp_path_factory.mktemp(request.param) / file
    sample.write_text(text)

    name = f"privilege-broker-test-{request.param}-{os.getpid()}"
    try:
        subprocess.run(
            ["podman", "run", "--detach", "--name", name, "--http-proxy=false", "--network", "host",
             "--read-only", *options, "--volume", f"{certificates[0]}:{config}/broker:ro,Z",
             "--volume", f"{sample}:{config}/{file}:ro,Z", image],
            check=True, capture_output=True, timeout=300,
        )
        deadline = time.monotonic() + 30
        for port in ports.values():
            while True:
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        logs = subprocess.run(["podman", "logs", name], capture_output=True, text=True)
                        pytest.fail(f"{request.param} did not start: {logs.stderr[-2000:]}")
                    time.sleep(0.2)
        yield SimpleNamespace(kind=request.param, ports=ports, seen=upstream.seen, certificates=certificates)
    finally:
        subprocess.run(["podman", "rm", "--force", "--time", "1", name], capture_output=True, timeout=60)
        upstream.shutdown()
        upstream.server_close()


def _send(proxy, port: str, path: str, headers=(), method="GET", body=b"", client: Path | None = None,
          chunked=b"") -> int:
    """Send one request. The agent port gets the certificate of the agent, unless *client* says otherwise."""
    proxy.seen.clear()
    own = proxy.certificates[0]
    context = ssl.create_default_context(cafile=own / "broker-ca.pem")
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if port == "8443" and client != Path():
        folder = client or own
        context.load_cert_chain(folder / "agent-cert.pem", folder / "agent-key.pem")
    connection = http.client.HTTPSConnection(NAME, context=context, timeout=10)
    raw = socket.create_connection(("127.0.0.1", proxy.ports[port]), timeout=10)
    try:
        connection.sock = context.wrap_socket(raw, server_hostname=NAME)
        connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for name, value in [("Host", NAME), *headers]:
            connection.putheader(name, value)
        if body:
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body or None)
        if chunked:
            connection.send(chunked)
        return connection.getresponse().status
    finally:
        connection.close()


def test_the_guide_starts_the_tested_image() -> None:
    assert CADDY in (ROOT / "docs/first-installation.md").read_text()


def test_the_browser_port_passes_only_what_the_sample_permits(proxy) -> None:
    # A placeholder of Caddy or a variable of nginx in a value stays text.
    permitted = [("Origin", "https://{env.HOME}.example.test"), ("Cookie", "session=$host"),
                 ("Content-Type", "application/json")]
    assert _send(proxy, "443", "/v1/operator/session", SPOOFED + VERSIONS + permitted, "POST", b"{}") == 200
    [seen] = proxy.seen
    assert seen.headers == sorted(
        [("host", NAME), ("x-broker-client-address", "127.0.0.1")]
        + [(name.lower(), value) for name, value in permitted]
    )


def test_the_agent_port_sets_the_identity_from_the_certificate(proxy) -> None:
    permitted = [("Content-Type", "application/json"), ("Idempotency-Key", "key-1"), ("Execution-Report", "expected")]
    permitted += VERSIONS
    others = [("Origin", "https://broker.example.test"), ("Cookie", "session=1")]
    assert _send(proxy, "8443", "/v1/broker/requests", SPOOFED + permitted + others, "POST", b"{}") == 200
    [seen] = proxy.seen
    assert seen.headers == sorted(
        [("host", NAME), ("x-broker-client-address", "127.0.0.1"),
         ("x-pve-broker-mtls-identity", "CN=agent-demo"), ("x-pve-broker-mtls-source-ip", "127.0.0.1")]
        + [(name.lower(), value) for name, value in permitted]
    )


@pytest.mark.parametrize(
    "sent",
    [[], [("Origin", ""), ("Idempotency-Key", ""), ("Cookie", ""), *((name, "") for name, _ in VERSIONS)]],
    ids=["no", "empty"],
)
def test_a_header_that_the_client_did_not_send_stays_absent(proxy, sent: list) -> None:
    assert _send(proxy, "443", "/", sent) == 200
    assert [name for name, _ in proxy.seen[0].headers] == ["host", "x-broker-client-address"]
    assert _send(proxy, "8443", "/v1/broker/requests", sent, "POST", b"{}") == 200
    assert [name for name, _ in proxy.seen[0].headers] == [
        "host", "x-broker-client-address", "x-pve-broker-mtls-identity", "x-pve-broker-mtls-source-ip"
    ]


def test_two_authorization_headers_do_not_reach_the_service(proxy) -> None:
    status = _send(proxy, "443", "/", [("Authorization", "one"), ("Authorization", "two")])
    assert status == (400 if proxy.kind == "nginx" else 200)
    assert "authorization" not in [name for seen in proxy.seen for name, _ in seen.headers]


def test_the_identity_is_the_complete_subject(proxy, tmp_path: Path) -> None:
    ca = proxy.certificates[0]
    subprocess.run(
        ["bash", "-euc", f'openssl req -new -config {ca}/ca.cnf -key {ca}/agent-key.pem -out agent.csr '
         '-subj "/O=Example, Inc/OU=agents/CN=agent-demo"\n'
         f"openssl x509 -req -in agent.csr -CA {ca}/broker-ca.pem -CAkey {ca}/broker-ca-key.pem "
         f"-set_serial 7 -extfile {ca}/ca.cnf -extensions agent -days 1 -out agent-cert.pem\n"
         f"cp {ca}/agent-key.pem ."],
        cwd=tmp_path, check=True, capture_output=True, timeout=60,
    )
    assert _send(proxy, "8443", "/v1/broker/lease-public-key", client=tmp_path) == 200
    subject = x509.load_pem_x509_certificate((tmp_path / "agent-cert.pem").read_bytes()).subject
    assert dict(proxy.seen[0].headers)["x-pve-broker-mtls-identity"] == subject.rfc4514_string()


@pytest.mark.parametrize("client", ["none", "foreign"])
def test_the_agent_port_needs_a_certificate_of_the_broker_ca(proxy, client: str) -> None:
    folder = Path() if client == "none" else proxy.certificates[1]
    send = lambda: _send(proxy, "8443", "/v1/broker/lease-public-key", SPOOFED, client=folder)  # noqa: E731
    if proxy.kind == "nginx":
        assert send() == 400
    else:
        with pytest.raises((ssl.SSLError, ConnectionError, http.client.RemoteDisconnected)):
            send()
    assert proxy.seen == []


def test_each_path_reaches_the_service_only_on_its_port(proxy, host: Path, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setenv("PVE_BROKER_ADMIN_MANAGEMENT_ENABLED", "true")
    paths = [re.sub(r"\{\w+\}", "0f0e", route.path) for route in create_broker_app_from_env().routes]
    paths += ["/ready", "/metrics", "/health", "/v1/broker/enrollments", "/unknown", "/Security", "/v1/OPERATOR/x",
              "/v1/broker/requests/a/b"]
    # The proxy matches the resolved path, so these are /ready and /metrics.
    hidden = ["//ready", "/v1/operator/../../ready", "/v1/operator/%2e%2e/%2e%2e/metrics"]
    for path in paths + hidden:
        for port in proxy.ports:
            status = _send(proxy, port, path)
            expected = path not in hidden and port in _ports(path)
            assert (status, [seen.path for seen in proxy.seen]) == ((200, [path]) if expected else (404, [])), path


def test_a_trailer_of_the_client_does_not_reach_the_service(proxy) -> None:
    # nginx sends a chunked body on with its length. The Caddy sample refuses it.
    chunk = b"2\r\n{}\r\n0\r\nX-Pve-Broker-Mtls-Identity: spoofed\r\n\r\n"
    headers = [("Transfer-Encoding", "chunked"), ("Trailer", "X-Pve-Broker-Mtls-Identity")]
    for port, path in (("443", "/v1/operator/session"), ("8443", "/v1/broker/requests")):
        status = _send(proxy, port, path, headers, "POST", chunked=chunk)
        assert status == (200 if proxy.kind == "nginx" else 411)
        names = [name for seen in proxy.seen for name, _ in seen.headers]
        assert "trailer" not in names and "transfer-encoding" not in names
        assert len(proxy.seen) == (1 if proxy.kind == "nginx" else 0)


def test_neither_port_speaks_http_2_or_http_3(proxy) -> None:
    context = ssl.create_default_context(cafile=proxy.certificates[0] / "broker-ca.pem")
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(proxy.certificates[0] / "agent-cert.pem", proxy.certificates[0] / "agent-key.pem")
    context.set_alpn_protocols(["h2", "http/1.1"])
    for port in proxy.ports.values():
        raw = socket.create_connection(("127.0.0.1", port), timeout=10)
        with context.wrap_socket(raw, server_hostname=NAME) as connection:
            assert connection.selected_alpn_protocol() == "http/1.1"
        # HTTP/3 would use the same port with UDP, so it must be free.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as free:
            free.bind(("127.0.0.1", port))


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3], ids=["1.2", "1.3"])
def test_the_agent_port_does_not_resume_a_tls_session(proxy, version: ssl.TLSVersion) -> None:
    context = ssl.create_default_context(cafile=proxy.certificates[0] / "broker-ca.pem")
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = version
    context.load_cert_chain(proxy.certificates[0] / "agent-cert.pem", proxy.certificates[0] / "agent-key.pem")
    # The browser port of Caddy resumes, which shows that this test can see it.
    for port, resumes in (("443", proxy.kind == "caddy"), ("8443", False)):
        session = None
        for expected in (False, resumes):
            raw = socket.create_connection(("127.0.0.1", proxy.ports[port]), timeout=10)
            with context.wrap_socket(raw, server_hostname=NAME, session=session) as connection:
                connection.sendall(f"GET / HTTP/1.1\r\nHost: {NAME}\r\nConnection: close\r\n\r\n".encode())
                while connection.recv(4096):  # A ticket of TLS 1.3 arrives after the handshake.
                    pass
                assert connection.session_reused is expected, (port, connection.version())
                session = connection.session


def test_a_body_above_256_kib_does_not_reach_the_service(proxy) -> None:
    for port, path in (("443", "/v1/operator/session"), ("8443", "/v1/broker/requests")):
        assert _send(proxy, port, path, method="POST", body=b"x" * 262144) == 200
        assert proxy.seen[0].body == 262144
        assert _send(proxy, port, path, method="POST", body=b"x" * 262145) == 413
        assert proxy.seen == []
        chunk = b"40001\r\n" + b"x" * 0x40001 + b"\r\n0\r\n\r\n"
        status = _send(proxy, port, path, [("Transfer-Encoding", "chunked")], "POST", chunked=chunk)
        assert status == (413 if proxy.kind == "nginx" else 411)
        assert proxy.seen == []


def test_free_ports_keeps_sockets_open_until_all_are_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    open_ports: set[int] = set()

    class ReusingSocket:
        def __init__(self) -> None:
            self.port: int | None = None

        def __enter__(self) -> "ReusingSocket":
            return self

        def __exit__(self, *args: object) -> None:
            if self.port is not None:
                open_ports.discard(self.port)
                self.port = None

        def bind(self, address: tuple[str, int]) -> None:
            assert address == ("127.0.0.1", 0)
            port = 40000
            while port in open_ports:
                port += 1
            open_ports.add(port)
            self.port = port

        def getsockname(self) -> tuple[str, int]:
            assert self.port is not None
            return ("127.0.0.1", self.port)

    with monkeypatch.context() as mp:
        mp.setattr(socket, "socket", ReusingSocket)
        assert _free_ports(2) == (40000, 40001)
        assert open_ports == set()

    real_ports = _free_ports(8)
    assert len(real_ports) == 8
    assert len(set(real_ports)) == 8
    assert all(isinstance(port, int) and port > 0 for port in real_ports)

"""The MCP server, the installed bridge command and a synthetic mTLS broker.

Set PRIVILEGE_BROKER_MCP to the built server program; without it the tests are
skipped. Real parts: both programs, the client certificate check and the worker
poll. The broker is synthetic, and no operation runs.
"""

import datetime
import http.server
import ipaddress
import json
import os
import ssl
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import NameOID

from privilege_broker.core.version import package_version
from privilege_broker.pve.authorization import _public_key_fingerprint
from privilege_broker.pve.client import BrokerClient, BrokerClientConfig
from privilege_broker.pve.worker import WorkerConfig, process_pending_once

SERVER = os.environ.get("PRIVILEGE_BROKER_MCP")
pytestmark = pytest.mark.skipif(not SERVER, reason="PRIVILEGE_BROKER_MCP names no server program")

REQUEST_ID = "123e4567-e89b-42d3-a456-426614174000"
EXPIRES = int(datetime.datetime(2100, 1, 1, tzinfo=datetime.UTC).timestamp())
CREATE = {"action": "ct.start", "ct_id": 7001, "reason": "Start after maintenance"}


def _certificate(folder: Path, name: str, issuer: tuple | None = None) -> tuple:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    signer_name, signer_key = issuer or (subject, key)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(signer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_key.public_key()), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=issuer is None,
                crl_sign=issuer is None,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(signer_key, hashes.SHA256())
    )
    (folder / f"{name}.pem").write_bytes(certificate.public_bytes(Encoding.PEM))
    (folder / f"{name}.key").write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    return subject, key


class Broker(http.server.ThreadingHTTPServer):
    """It answers each POST with ``answer`` and each GET with ``denied``.

    A created request names the fingerprint of the key that the bridge sent.
    """

    daemon_threads = True

    def __init__(self, folder: Path) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        authority = _certificate(folder, "ca")
        _certificate(folder, "server", authority)
        _certificate(folder, "client", authority)
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=folder / "ca.pem")
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(folder / "server.pem", folder / "server.key")
        self.socket = context.wrap_socket(self.socket, server_side=True)
        self.answer: tuple[int, dict] | None = None
        self.posts: list[dict] = []
        self.keys: list[str] = []
        self.versions: list[tuple] = []


class _Handler(http.server.BaseHTTPRequestHandler):
    def _reply(self, status: int, document: dict) -> None:
        body = json.dumps(document).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        self.server.keys.append(self.headers["Idempotency-Key"])
        self.server.versions.append((self.headers["Component-Version"], self.headers["Mcp-Server-Version"]))
        self.server.posts.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        if self.server.answer:
            status, document = self.server.answer
            if status == 200:
                fingerprint = _public_key_fingerprint(self.server.posts[-1]["ssh_public_key"])
                document = {**document, "ssh_fingerprint": fingerprint}
            self._reply(status, document)

    def do_GET(self) -> None:
        self._reply(200, {"status": "denied"})

    def log_message(self, *_arguments: object) -> None:
        pass


class Setup:
    def __init__(self, folder: Path) -> None:
        self.state = folder / "state"
        self.broker = Broker(folder)
        self.connection = BrokerClientConfig(
            broker_url=f"https://127.0.0.1:{self.broker.server_port}",
            cert_path=str(folder / "client.pem"),
            key_path=str(folder / "client.key"),
            ca_path=str(folder / "ca.pem"),
        )
        self.environ = {
            "PVE_MCP_COMMAND": json.dumps([str(Path(sys.executable).with_name("privilege-broker-bridge"))]),
            "PVE_BROKER_URL": self.connection.broker_url,
            "PVE_BROKER_MTLS_CERT_PATH": self.connection.cert_path,
            "PVE_BROKER_MTLS_KEY_PATH": self.connection.key_path,
            "PVE_BROKER_TLS_CA_PATH": self.connection.ca_path,
            "PVE_BROKER_STATE_DIR": str(self.state),
            "PVE_BROKER_PUBLIC_URL": "https://broker.example.test/",
            "PVE_BRIDGE_REQUESTER": "example-agent",
        }

    def call(self, tool: str, arguments: dict) -> tuple[bool, str]:
        return call_tool(SERVER, self.environ, tool, arguments)


def call_tool(program: str, environ: dict, tool: str, arguments: dict) -> tuple[bool, str]:
    """Start one server, make one tool call and end the server."""
    messages = [
        {
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "synthetic-client", "version": "1"},
            },
        },
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/call", "params": {"name": tool, "arguments": arguments}},
    ]
    with subprocess.Popen(
        [program], env=environ, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as server:
        timer = threading.Timer(60, server.kill)
        timer.start()
        for message in messages:
            server.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
            server.stdin.flush()
        replies = [json.loads(server.stdout.readline()) for _ in range(2)]
        server.stdin.close()
        assert server.wait() == 0
        timer.cancel()
    result = replies[1]["result"]
    return result.get("isError", False), result["content"][0]["text"]


@pytest.fixture
def setup(tmp_path: Path):
    setup = Setup(tmp_path)
    threading.Thread(target=setup.broker.serve_forever, daemon=True).start()
    yield setup
    setup.broker.shutdown()
    setup.broker.server_close()


def test_a_request_is_created_and_its_status_follows_the_worker(setup: Setup) -> None:
    created = {"request_id": REQUEST_ID, "status": "pending", "expires_at": EXPIRES}
    setup.broker.answer = (200, created)
    failed, text = setup.call("pve_mutation_request", CREATE)
    page = f"https://broker.example.test/v1/broker/requests/{REQUEST_ID}/approval"
    assert (failed, json.loads(text)) == (False, {**created, "approval_url": page})
    (sent,) = setup.broker.posts
    assert (sent["action"], sent["ct_id"], sent["reason"]) == tuple(CREATE.values())
    assert sent["requester"] == "example-agent"
    ((bridge, server),) = setup.broker.versions
    assert bridge == f"bridge/{package_version()}"
    assert server and server != "unknown"

    status = ("pve_mutation_status", {"request_id": REQUEST_ID})
    assert json.loads(setup.call(*status)[1]) == {"status": "pending"}
    worker = WorkerConfig(setup.state, ("ops@node-a.example.test",), 22, str(setup.state / "known_hosts"))
    process_pending_once(BrokerClient(setup.connection), worker)
    assert json.loads(setup.call(*status)[1])["status"] == "denied"


@pytest.mark.parametrize(
    ("answer", "certain", "calls"),
    [
        ((403, {"detail": "no grant for this container"}), True, 1),
        ((500, {"detail": "error"}), False, 1),
        (None, False, 2),
    ],
    ids=["refusal", "server error", "lost connection"],
)
def test_only_a_refusal_is_certain_and_only_a_lost_call_is_repeated(setup: Setup, answer, certain, calls) -> None:
    setup.broker.answer = answer
    failed, text = setup.call("pve_mutation_request", CREATE)
    assert failed
    assert ("this call created no request" in text) == certain
    assert ("no grant for this container" in text) == certain
    assert ("outcome of this call is unknown" in text) != certain
    assert len(setup.broker.posts) == calls
    # The repeated call has the same key and the same input.
    assert len(set(setup.broker.keys)) == 1 and setup.broker.keys[0]
    assert all(sent == setup.broker.posts[0] for sent in setup.broker.posts)
    assert not list((setup.state / "input").glob("*"))

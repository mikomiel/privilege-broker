"""The bridge command answers one frame from a sender that it does not trust."""

import io
import json
import os
import pty
import shlex
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_ssh_private_key

from privilege_broker.core.text import visible_text
from privilege_broker.pve import bridge_command
from privilege_broker.pve.authorization import _public_key_fingerprint
from privilege_broker.pve.bridge_command import FrameError, answer, load_configuration, main, parse_frame
from privilege_broker.pve.client import BrokerHTTPError, BrokerUnavailable

ROOT = Path(__file__).parents[1]
VECTORS = json.loads((ROOT / "tests/vectors/bridge_frames.json").read_text())
FRAMES = {row["name"]: row["frame"] for row in VECTORS["requests"]}
FRAME_ID = "0123456789abcdef0123456789abcdef"
REQUEST_ID = "123e4567-e89b-42d3-a456-426614174000"
CREATE = {"action": "ct.start", "ct_id": 7001, "reason": "Start after maintenance"}
CREATED = {"request_id": REQUEST_ID, "status": "pending", "expires_at": 1_800_000_000}


class FakeBroker:
    def __init__(self, reply: object = None) -> None:
        self.reply = dict(CREATED) if reply is None else reply
        self.calls: list[tuple] = []

    def request(self, *call: object, **options: object) -> object:
        self.calls.append(call)
        if isinstance(self.reply, Exception):
            raise self.reply
        if len(call) == 2:
            return {"status": "cancelled"}
        return {"ssh_fingerprint": _public_key_fingerprint(call[2]["ssh_public_key"]), **self.reply}


@pytest.fixture
def environ(tmp_path: Path) -> dict[str, str]:
    return {
        "PVE_BROKER_URL": "https://broker.example.test",
        "PVE_BROKER_MTLS_CERT_PATH": str(tmp_path / "missing-cert.pem"),
        "PVE_BROKER_MTLS_KEY_PATH": str(tmp_path / "missing-key.pem"),
        "PVE_BROKER_STATE_DIR": str(tmp_path / "state"),
        "PVE_BROKER_PUBLIC_URL": "https://broker.example.test",
        "PVE_BRIDGE_REQUESTER": "example-agent",
    }


def _files(environ: dict[str, str], folder: str) -> list[Path]:
    return sorted((Path(environ["PVE_BROKER_STATE_DIR"]) / folder).glob("*"))


@pytest.mark.parametrize("row", VECTORS["requests"], ids=lambda row: row["name"])
def test_frame_vectors(row: dict[str, str], monkeypatch) -> None:
    def reached(*_arguments: object) -> dict[str, str]:
        reached.called = True
        return {"outcome": "unknown"}

    reached.called = False
    monkeypatch.setattr(bridge_command, "answer", reached)
    out = io.StringIO()
    exit_code = main([], stdin=io.StringIO(row["frame"]), stdout=out)

    assert reached.called == (row["decision"] == "accept")
    if row["decision"] == "no reply":
        assert (exit_code, out.getvalue()) == (1, "")
        return
    reply = json.loads(out.getvalue())
    assert exit_code == 0
    assert (reply["version"], reply["id"]) == (1, FRAME_ID)
    assert reply["outcome"] == ("unknown" if row["decision"] == "accept" else "refused")


@pytest.mark.parametrize("row", VECTORS["texts"], ids=lambda row: row["name"])
def test_text_vectors(row: dict[str, str]) -> None:
    assert visible_text(row["text"]) == row["visible"]


def test_a_deeply_nested_frame_is_refused() -> None:
    with pytest.raises(FrameError):
        parse_frame("[" * 60_000)


def test_a_request_is_created_once_with_the_configured_name(environ) -> None:
    broker = FakeBroker()
    reply = answer("request", CREATE, environ, lambda _config: broker)

    url = f"https://broker.example.test/v1/broker/requests/{REQUEST_ID}/approval"
    assert reply == {"outcome": "ok", "result": {**CREATED, "approval_url": url}}
    ((method, path, payload),) = broker.calls
    assert (method, path, payload["requester"]) == ("POST", "/v1/broker/requests", "example-agent")

    # The contract with the worker: one private key and one input that names it.
    (input_file,), (key_file,) = _files(environ, "input"), _files(environ, "keys")
    document = json.loads(input_file.read_text())
    assert input_file.name == f"{REQUEST_ID}.json"
    assert key_file.name == f"{document.pop('key_id')}.key"
    public_key = payload["ssh_public_key"]
    assert document == {**CREATE, "request_id": REQUEST_ID, "public_key": public_key, "expires_at": 1_800_000_000}
    private_key = load_ssh_private_key(key_file.read_bytes(), password=None)
    assert private_key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode() == public_key
    assert {stat.S_IMODE(file.stat().st_mode) for file in (input_file, key_file)} == {0o600}


@pytest.mark.parametrize(
    ("broker_reply", "outcome", "calls"),
    [
        (BrokerHTTPError(403, "broker HTTP 403: no grant"), "refused", 1),
        (BrokerUnavailable("broker HTTP 429: too many", 429), "refused", 1),
        (BrokerHTTPError(500, "broker HTTP 500: synthetic-detail"), "unknown", 1),
        (BrokerHTTPError(302, "broker HTTP 302: synthetic-detail"), "unknown", 1),
        (BrokerUnavailable("broker HTTP 503: synthetic-detail", 503), "unknown", 2),
        (BrokerUnavailable("broker unavailable: synthetic-detail"), "unknown", 2),
        (RuntimeError("synthetic-detail"), "unknown", 1),
        ({**CREATED, "request_id": "synthetic-detail"}, "unknown", 1),
    ],
)
def test_only_a_clear_refusal_is_certain(broker_reply, outcome, calls, environ) -> None:
    broker = FakeBroker(broker_reply)
    reply = answer("request", CREATE, environ, lambda _config: broker)

    assert reply["outcome"] == outcome
    assert len(broker.calls) == calls
    assert reply.keys() == ({"outcome", "message"} if outcome == "refused" else {"outcome"})
    assert _files(environ, "keys") == _files(environ, "input") == []


@pytest.mark.parametrize(
    "second", [BrokerHTTPError(403, "no grant"), BrokerUnavailable("too many", 429)], ids=["403", "429"]
)
def test_a_refusal_after_a_lost_reply_is_not_certain(second, environ, monkeypatch) -> None:
    broker = FakeBroker()
    answers = [BrokerUnavailable("broker unavailable: TimeoutError"), second]

    def request(*_call: object, **_options: object) -> object:
        raise answers.pop(0)

    monkeypatch.setattr(broker, "request", request)
    assert answer("request", CREATE, environ, lambda _config: broker) == {"outcome": "unknown"}
    assert answers == []


def test_a_request_with_another_key_has_no_link_and_an_unknown_outcome(environ, capsys) -> None:
    broker = FakeBroker({**CREATED, "ssh_fingerprint": "SHA256:synthetic"})
    assert answer("request", CREATE, environ, lambda _config: broker) == {"outcome": "unknown"}
    assert [call[1] for call in broker.calls[1:]] == [f"/v1/broker/requests/{REQUEST_ID}/cancel"]
    assert "was cancelled" in capsys.readouterr().err
    assert _files(environ, "keys") == _files(environ, "input") == []


@pytest.mark.parametrize("changed", [{}, {"PVE_BRIDGE_REQUESTER": ""}])
def test_a_wrong_configuration_is_refused_without_a_local_path(changed, environ, tmp_path, capsys) -> None:
    reply = answer("request", CREATE, {**environ, **changed})
    assert reply["outcome"] == "refused"
    assert str(tmp_path) not in reply["message"]
    assert "PVE_BRIDGE_REQUESTER" in capsys.readouterr().err or not changed
    assert not Path(environ["PVE_BROKER_STATE_DIR"]).exists()


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (None, {"outcome": "ok", "result": {"status": "unknown", "error": "request not found or expired"}}),
        ('{"status": "succeeded"}', {"outcome": "ok", "result": {"status": "succeeded"}}),
        ("synthetic-content", {"outcome": "failed"}),
        ("[]", {"outcome": "failed"}),
    ],
)
def test_status_needs_no_broker_credential(content, expected, environ) -> None:
    results = Path(environ["PVE_BROKER_STATE_DIR"]) / "results"
    results.mkdir(parents=True)
    if content is not None:
        (results / f"{REQUEST_ID}.json").write_text(content)
    assert answer("status", {"request_id": REQUEST_ID}, environ) == expected


def test_the_command_reads_a_pipe_and_refuses_invalid_text(environ) -> None:
    def run(document: bytes) -> subprocess.CompletedProcess:
        argv = [sys.executable, "-m", "privilege_broker.pve.bridge_command"]
        return subprocess.run(argv, input=document, capture_output=True, env=environ, cwd=ROOT, timeout=60)

    answered = run(FRAMES["status request"].encode())
    assert json.loads(answered.stdout)["result"]["status"] == "unknown"
    refused = run(FRAMES["create request"].encode().replace(b"Start", b"\xff"))
    assert (refused.returncode, refused.stdout) == (1, b"")


def test_the_command_refuses_a_terminal_that_holds_a_valid_frame(environ) -> None:
    controller, terminal = pty.openpty()
    try:
        os.write(controller, FRAMES["status request"].encode() + b"\n\x04")
        argv = [sys.executable, "-m", "privilege_broker.pve.bridge_command"]
        result = subprocess.run(argv, stdin=terminal, capture_output=True, env=environ, cwd=ROOT, timeout=60)
    finally:
        os.close(terminal)
        os.close(controller)
    assert (result.returncode, result.stdout) == (1, b"")


def test_the_examples_agree() -> None:
    examples = ROOT / "examples/bridge"
    installed = "/usr/local/libexec/privilege-broker-bridge"
    script = (examples / "privilege-broker-bridge").read_text()
    assert "$" not in script
    argv = shlex.split(script.replace("\\\n", ""), comments=True)
    assert argv[:3] == ["exec", "/usr/bin/env", "-i"]
    assert argv[-1] == "/usr/local/lib/privilege-broker/bin/privilege-broker-bridge"
    variables = dict(item.split("=", 1) for item in argv[3:-1])
    load_configuration(variables)

    # The worker must find the files of the bridge, under the same account.
    worker = (ROOT / "examples/worker/worker.env").read_text()
    shared = [name for name in variables if name.startswith("PVE_BROKER_") and name != "PVE_BROKER_PUBLIC_URL"]
    assert all(f"\n{name}={variables[name]}\n" in worker for name in shared)
    unit = (ROOT / "examples/worker/privilege-broker-worker.service").read_text()
    assert "\nUser=privilege-broker-agent\n" in unit

    def rules(name: str) -> list[str]:
        return [line for line in (examples / name).read_text().splitlines() if line and not line.startswith("# ")]

    account = "coding-agent"
    assert rules("sudoers") == [
        f"Defaults:{account} !requiretty",
        f'{account} ALL=(privilege-broker-agent) NOPASSWD: {installed} ""',
    ]
    (key,) = rules("authorized_keys")
    assert key.startswith(f'restrict,from="198.51.100.20",command="{installed}" ssh-ed25519 ')
    assert os.access(examples / "privilege-broker-bridge", os.X_OK) == os.access(
        ROOT / "examples/node/pve-typed-dispatcher", os.X_OK
    )


@pytest.mark.parametrize(
    ("member", "sent"),
    [
        ({}, None),
        ({"mcp_server_version": "1.2.3"}, "1.2.3"),
        ({"mcp_server_version": "1\r\nX: <b>"}, "unknown"),
        ({"mcp_server_version": ["1"] * 100}, "unknown"),
    ],
    ids=["absent", "plain", "text", "list"],
)
def test_the_version_of_the_mcp_server_refuses_nothing(environ, monkeypatch, member, sent) -> None:
    configs = []

    def connect(config: object) -> FakeBroker:
        configs.append(config)
        return FakeBroker()

    monkeypatch.setattr(bridge_command, "BrokerClient", connect)
    monkeypatch.setattr(os, "environ", environ)
    out = io.StringIO()
    frame = json.dumps(json.loads(FRAMES["create request"]) | member)
    assert main([], stdin=io.StringIO(frame), stdout=out) == 0
    assert json.loads(out.getvalue())["outcome"] == "ok"
    ((config),) = configs
    assert (config.component, config.mcp_server_version) == ("bridge", sent)

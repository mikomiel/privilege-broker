"""The bridge command answers one frame from a sender that it does not trust."""

import io
import json
import os
import pty
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_ssh_private_key

from privilege_broker.pve import bridge_command
from privilege_broker.pve.bridge_command import FrameError, answer, main, parse_frame
from privilege_broker.pve.client import BrokerHTTPError, BrokerUnavailable
from privilege_broker.text import visible_text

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

    def request(self, *call: object) -> object:
        self.calls.append(call)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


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
    ("broker_reply", "outcome"),
    [
        (BrokerHTTPError(403, "broker HTTP 403: no grant"), "refused"),
        (BrokerUnavailable("broker HTTP 429: too many", 429), "refused"),
        (BrokerHTTPError(500, "broker HTTP 500: synthetic-detail"), "unknown"),
        (BrokerHTTPError(302, "broker HTTP 302: synthetic-detail"), "unknown"),
        (BrokerUnavailable("broker HTTP 503: synthetic-detail", 503), "unknown"),
        (BrokerUnavailable("broker unavailable: synthetic-detail"), "unknown"),
        (RuntimeError("synthetic-detail"), "unknown"),
        ({**CREATED, "request_id": "synthetic-detail"}, "unknown"),
    ],
)
def test_only_a_clear_refusal_is_certain(broker_reply, outcome, environ) -> None:
    broker = FakeBroker(broker_reply)
    reply = answer("request", CREATE, environ, lambda _config: broker)

    assert reply["outcome"] == outcome
    assert len(broker.calls) == 1
    assert reply.keys() == ({"outcome", "message"} if outcome == "refused" else {"outcome"})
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

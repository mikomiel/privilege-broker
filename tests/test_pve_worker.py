"""Tests for the poll-and-dispatch worker.

Broker/network effects are fakes; local synthetic child processes exercise
bounded SSH capture. The tests for an offline node use loopback sockets. No
test contacts PVE or touches a real host. State lives in a temporary directory.
"""

from __future__ import annotations

import http.client
import io
import json
import logging
import os
import socket
import ssl
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace

import pytest

from privilege_broker.pve import worker
from privilege_broker.pve._ssh_capture import SshCaptureError
from privilege_broker.pve.bridge import ApprovalBridge, BridgeConfig
from privilege_broker.pve.client import BrokerClient, BrokerClientConfig, BrokerHTTPError, BrokerUnavailable
from privilege_broker.pve.worker import WorkerConfig, process_pending_once

NOW = 1_800_000_000
PUB_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakePublicKeyMaterialForTestsOnly"
FAKE_CERT = "FAKE-CERT-MATERIAL"
FAKE_KEY_CONTENT = "fake-key-content"
KEY_ID = "1" * 32
OTHER_KEY_ID = "2" * 32
_NOT_HERE = json.dumps({"error": "not_on_this_node", "exit_code": 3})

LEASE = {
    "lease_id": "lease-1",
    "signature": "AAAA",
    "audience": "pve-privileged-executor",
    "policy_version": "pve-operate-v1",
    "issued_at": 0,
    "expires_at": 9_999_999_999,
    "max_dispatches": 1,
    "approval_id": "approval-001",
    "approval_binding": {"canonicalization": "pve-approval-v1", "request_digest": "aa" * 32},
    "execution_binding": {"canonicalization": "pve-execution-v1", "arguments_digest": "bb" * 32},
}
VALID = {"exit_code": 0, "stdout": "", "stderr": "", "lease_id": LEASE["lease_id"]}


def _reply(**changed: object) -> str:
    return json.dumps({name: value for name, value in {**VALID, **changed}.items() if value is not None})


class FakeBroker:
    def __init__(
        self,
        status: str,
        *,
        lease_error: Exception | None = None,
        cert_error: Exception | None = None,
        status_response: dict | None = None,
        status_error: Exception | None = None,
    ) -> None:
        self._status = status
        self._lease_error = lease_error
        self._cert_error = cert_error
        self._status_response = status_response
        self._status_error = status_error
        self.calls = 0
        self.fetched_lease = 0
        self.fetched_cert = 0
        self.cert_payloads: list[dict | None] = []
        self.cert_options: list[dict] = []

    def request(self, method: str, path: str, payload: dict | None = None, **options: object) -> dict:
        if path.endswith("/result"):
            # The report files then stay for the tests; test_pve_report_delivery.py tests the calls.
            raise BrokerUnavailable("broker unavailable: URLError")
        self.calls += 1
        if method == "GET" and path.endswith("/lease"):
            self.fetched_lease += 1
            if self._lease_error is not None:
                raise self._lease_error
            return dict(LEASE)
        if method == "POST" and path.endswith("/certificate"):
            self.fetched_cert += 1
            self.cert_payloads.append(payload)
            self.cert_options.append(options)
            if self._cert_error is not None:
                raise self._cert_error
            return {"status": "issued", "certificate": FAKE_CERT}
        if method == "GET":
            if self._status_error is not None:
                raise self._status_error
            return self._status_response if self._status_response is not None else {"status": self._status}
        raise AssertionError(f"unexpected {method} {path}")


class UnavailableBroker:
    """Every call is a transient failure."""

    def __init__(self) -> None:
        self.calls = 0

    def request(self, method: str, path: str, payload: dict | None = None, **options: object) -> dict:
        self.calls += 1
        raise BrokerUnavailable("broker unavailable: URLError")


class ScriptedSsh:
    """Answers successive SSH calls from scripted (returncode, stdout) pairs."""

    def __init__(self, outcomes: list[tuple[int, str] | subprocess.TimeoutExpired]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, argv: list[str], **kwargs: object) -> CompletedProcess[str]:
        self.calls.append((argv, kwargs))
        if not self._outcomes:
            raise AssertionError("no scripted SSH outcome left")
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, subprocess.TimeoutExpired):
            raise outcome
        code, stdout = outcome
        return CompletedProcess(argv, code, stdout, "")


@pytest.fixture(autouse=True)
def no_name_service(monkeypatch):
    """Resolve only literal addresses, so that no test asks a name server."""
    resolve = socket.getaddrinfo

    def literal_only(*args, **options):
        return resolve(*args, **{**options, "flags": socket.AI_NUMERICHOST})

    monkeypatch.setattr(socket, "getaddrinfo", literal_only)


@pytest.fixture
def config(tmp_path: Path) -> WorkerConfig:
    return WorkerConfig(
        state_dir=tmp_path,
        targets=("ops@node-a", "ops@node-b"),
        ssh_port=8922,
        known_hosts_path=str(tmp_path / "known_hosts"),
        poll_interval=5,
        ssh_timeout=240,
        expiry_grace=60,
    )


def _write_input(config: WorkerConfig, request_id: str = "req-1", *, expires_at: int = NOW + 300) -> Path:
    input_dir = config.state_dir / "input"
    input_dir.mkdir(parents=True, exist_ok=True)
    input_file = input_dir / f"{request_id}.json"
    input_file.write_text(
        json.dumps(
            {
                "action": "ct.start",
                "ct_id": 9001,
                "reason": "synthetic",
                "public_key": PUB_KEY,
                "key_id": KEY_ID,
                "expires_at": expires_at,
            }
        ),
        encoding="utf-8",
    )
    keys = config.state_dir / "keys"
    keys.mkdir(exist_ok=True)
    key_path = keys / f"{KEY_ID}.key"
    key_path.write_text(FAKE_KEY_CONTENT)
    key_path.chmod(0o600)
    return input_file


def _result(config: WorkerConfig, request_id: str = "req-1") -> dict:
    return json.loads((config.state_dir / "results" / f"{request_id}.json").read_text(encoding="utf-8"))


def _key_and_cert_exist(config: WorkerConfig) -> bool:
    keys = config.state_dir / "keys"
    return (keys / f"{KEY_ID}.key").exists() or (keys / f"{KEY_ID}-cert.pub").exists()


# ---------------------------------------------------------------------------
# Dispatch classification
# ---------------------------------------------------------------------------


def test_approved_request_dispatches_and_succeeds(config: WorkerConfig) -> None:
    input_file = _write_input(config)
    ssh = ScriptedSsh([(0, _reply(replayed=False))])
    broker = FakeBroker("approved")

    process_pending_once(broker, config, now=NOW, ssh_runner=ssh)

    result = _result(config)
    assert result["status"] == "succeeded"
    assert result["node"] == "ops@node-a"
    assert result["exit_code"] == 0
    assert result["dispatcher_lease_id"] == "lease-1"
    assert not input_file.exists()
    assert not _key_and_cert_exist(config)

    # The dispatcher wire contract on stdin is unchanged: action, ct_id, the
    # lease claims without the signature, and the signature separately.
    ((argv, kwargs),) = ssh.calls
    payload = json.loads(kwargs["input"])
    assert payload["action"] == "ct.start"
    assert payload["ct_id"] == 9001
    assert payload["signature"] == "AAAA"
    assert "signature" not in payload["lease"]
    assert payload["lease"]["lease_id"] == "lease-1"
    assert kwargs["timeout"] == 240

    # The certificate request carries only the public key; the broker picks the serial.
    assert broker.cert_payloads == [{"ssh_public_key": PUB_KEY}]

    # Fixed, non-interactive SSH options with the configured trust material.
    assert argv[0] == "ssh"
    assert "-F" in argv and "/dev/null" in argv
    assert f"CertificateFile={config.state_dir / 'keys' / f'{KEY_ID}-cert.pub'}" in argv
    fixed_options = (
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "RequestTTY=no",
        "ConnectTimeout=10",
        "StrictHostKeyChecking=yes",
        "GlobalKnownHostsFile=/dev/null",
    )
    for option in fixed_options:
        assert option in argv
    assert f"UserKnownHostsFile={config.known_hosts_path}" in argv
    assert argv[argv.index("-p") + 1] == "8922"
    assert argv[-1] == "ops@node-a"


@pytest.mark.parametrize(
    ("code", "stdout", "status"),
    [
        (255, _reply(exit_code=255), "failed"),
        (255, json.dumps({"exit_code": 255, "lease_id": "lease-1"}), "unknown"),  # incomplete
        (255, "", "unknown"),  # the connection was lost
        (1, '{"exit_code": 1, "lea', "unknown"),
    ],
)
def test_only_a_dispatcher_answer_makes_a_nonzero_exit_a_failure(config: WorkerConfig, code, stdout, status) -> None:
    _write_input(config)
    ssh = ScriptedSsh([(code, stdout)])
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    result = _result(config)
    assert result["status"] == status
    assert result["exit_code"] == code
    assert len(ssh.calls) == 1


def test_ssh_timeout_is_unknown_and_never_retried(config: WorkerConfig) -> None:
    _write_input(config)
    ssh = ScriptedSsh([subprocess.TimeoutExpired(cmd="ssh", timeout=240)])
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    result = _result(config)
    assert result["status"] == "unknown"
    assert result["node"] == "ops@node-a"
    assert "240" in result["error"]
    # A lost reply is not a reason to dispatch again: exactly one attempt.
    assert len(ssh.calls) == 1


def test_wrong_node_moves_to_the_next_target_with_the_same_certificate(config: WorkerConfig) -> None:
    _write_input(config)
    ssh = ScriptedSsh([(3, _NOT_HERE), (0, _reply())])
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)

    result = _result(config)
    assert result["status"] == "succeeded"
    assert result["node"] == "ops@node-b"
    assert [call[0][-1] for call in ssh.calls] == ["ops@node-a", "ops@node-b"]
    # Same key, certificate, payload and options; only the target differs.
    assert ssh.calls[0][0][:-1] == ssh.calls[1][0][:-1]
    assert ssh.calls[0][1]["input"] == ssh.calls[1][1]["input"]


def test_exit_3_without_the_dispatcher_marker_is_final(config: WorkerConfig) -> None:
    """pct exit codes pass through the dispatcher; only its JSON says wrong node."""
    _write_input(config)
    ssh = ScriptedSsh([(3, _reply(exit_code=3, stderr="x"))])
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    result = _result(config)
    assert result["status"] == "failed"
    assert result["node"] == "ops@node-a"
    assert len(ssh.calls) == 1


def test_no_hosting_node_is_an_error(config: WorkerConfig) -> None:
    _write_input(config)
    ssh = ScriptedSsh([(3, _NOT_HERE), (3, _NOT_HERE)])
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    report = {"state": "refused", "code": "TARGET_NOT_FOUND"}
    error = "container not found on any configured node"
    assert _result(config) == {"status": "error", "error": error, "report": report}
    assert not _key_and_cert_exist(config)


# ---------------------------------------------------------------------------
# Terminal broker decisions and transient failures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["denied", "cancelled", "expired"])
def test_terminal_broker_status_never_dispatches(config: WorkerConfig, status: str) -> None:
    input_file = _write_input(config)
    ssh = ScriptedSsh([])
    process_pending_once(FakeBroker(status), config, now=NOW, ssh_runner=ssh)
    assert _result(config) == {"status": status}
    assert ssh.calls == []
    assert not input_file.exists()


def test_unavailable_status_poll_preserves_the_request(config: WorkerConfig) -> None:
    input_file = _write_input(config)
    ssh = ScriptedSsh([])
    broker = UnavailableBroker()
    process_pending_once(broker, config, now=NOW, ssh_runner=ssh)
    assert not (config.state_dir / "results" / "req-1.json").exists()
    assert input_file.exists()
    assert ssh.calls == []


@pytest.mark.parametrize("status", [401, 403, 404, 409, 500])
def test_final_status_poll_refusal_is_terminal(config, status, caplog) -> None:
    input_file = _write_input(config)
    broker = FakeBroker("approved", status_error=BrokerHTTPError(status, "untrusted response detail"))
    ssh = ScriptedSsh([])
    with caplog.at_level(logging.WARNING, logger="privilege_broker.pve.worker"):
        process_pending_once(broker, config, now=NOW, ssh_runner=ssh)
    result = _result(config)
    assert result == {"status": "error", "error": f"broker status HTTP {status}"}
    assert not input_file.exists()
    assert not _key_and_cert_exist(config)
    assert ssh.calls == []
    assert broker.fetched_lease == 0 and broker.fetched_cert == 0
    assert "untrusted response detail" not in caplog.text
    # A second poll must not retry a final refusal.
    process_pending_once(broker, config, now=NOW + 1, ssh_runner=ssh)
    assert broker.calls == 1


@pytest.mark.parametrize("error", [RuntimeError("untrusted body"), OSError("untrusted stream detail")])
def test_unusable_status_reply_is_terminal(config, error, caplog) -> None:
    _write_input(config)
    broker = FakeBroker("approved", status_error=error)
    ssh = ScriptedSsh([])
    with caplog.at_level(logging.WARNING, logger="privilege_broker.pve.worker"):
        process_pending_once(broker, config, now=NOW, ssh_runner=ssh)
    assert _result(config) == {"status": "error", "error": "broker status response unusable"}
    assert not _key_and_cert_exist(config)
    assert ssh.calls == []
    assert str(error) not in caplog.text


def test_transient_status_retries_remain_bounded_by_expiry(config) -> None:
    input_file = _write_input(config)
    broker = UnavailableBroker()
    ssh = ScriptedSsh([])
    process_pending_once(broker, config, now=NOW, ssh_runner=ssh)
    process_pending_once(broker, config, now=NOW + 1, ssh_runner=ssh)
    assert input_file.exists() and _key_and_cert_exist(config)
    assert broker.calls == 2
    process_pending_once(broker, config, now=NOW + 361, ssh_runner=ssh)
    assert _result(config) == {"status": "expired"}
    assert not _key_and_cert_exist(config)
    # The third call is the report of the expiry.
    assert broker.calls == 3
    assert ssh.calls == []


def test_broker_unavailable_before_dispatch_is_retried_on_the_next_poll(config: WorkerConfig) -> None:
    """A transient lease/certificate failure keeps the request; nothing ran yet."""
    input_file = _write_input(config)
    broker = FakeBroker("approved", lease_error=BrokerUnavailable("broker unavailable: URLError"))
    process_pending_once(broker, config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert not (config.state_dir / "results" / "req-1.json").exists()
    assert input_file.exists()

    # Second poll: the broker answers, dispatch proceeds.
    broker2 = FakeBroker("approved")
    ssh = ScriptedSsh([(0, _reply())])
    process_pending_once(broker2, config, now=NOW, ssh_runner=ssh)
    assert _result(config)["status"] == "succeeded"
    assert broker.fetched_lease == 1 and broker2.fetched_lease == 1


def test_a_repeated_certificate_fetch_is_a_terminal_error(config: WorkerConfig) -> None:
    """HTTP 409 after a lost certificate reply is terminal: no re-mint, no replay."""
    _write_input(config)
    ssh = ScriptedSsh([])
    broker = FakeBroker(
        "approved",
        cert_error=BrokerHTTPError(409, "broker HTTP 409: certificate has already been fetched"),
    )
    process_pending_once(broker, config, now=NOW, ssh_runner=ssh)
    result = _result(config)
    assert result["status"] == "error"
    assert result["error"] == "broker dispatch HTTP 409"
    assert broker.fetched_cert == 1
    assert ssh.calls == []


# ---------------------------------------------------------------------------
# Local expiry bounds polling without asking the broker
# ---------------------------------------------------------------------------


def test_past_deadline_plus_grace_expires_locally_without_a_broker_call(config: WorkerConfig) -> None:
    _write_input(config, expires_at=NOW - 61)
    broker = FakeBroker("approved")
    process_pending_once(broker, config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert _result(config) == {"status": "expired"}
    assert broker.calls == 0


def test_within_grace_period_still_asks_the_broker(config: WorkerConfig) -> None:
    _write_input(config, expires_at=NOW - 50)
    broker = FakeBroker("pending")
    process_pending_once(broker, config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert broker.calls == 1
    assert not (config.state_dir / "results" / "req-1.json").exists()


# ---------------------------------------------------------------------------
# Malformed or completed input
# ---------------------------------------------------------------------------


def _write_bad_input(config: WorkerConfig, content: bytes, *, age: int) -> Path:
    bad = config.state_dir / "input" / "bad.json"
    bad.parent.mkdir(parents=True)
    bad.write_bytes(content)
    os.utime(bad, (NOW - age, NOW - age))
    return bad


UNREADABLE = pytest.mark.parametrize(
    "content",
    [b"", b"{not json", b"[]", b"\xff", b"[" * 200_000],
    ids=["empty", "syntax", "not-an-object", "not-utf-8", "nested"],
)


@UNREADABLE
def test_a_recent_unreadable_input_is_kept(config: WorkerConfig, content: bytes) -> None:
    bad = _write_bad_input(config, content, age=60)
    broker = FakeBroker("approved")
    process_pending_once(broker, config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert bad.exists()
    assert broker.calls == 0
    assert not (config.state_dir / "results" / "bad.json").exists()


@UNREADABLE
def test_an_old_unreadable_input_ends_as_an_error(config: WorkerConfig, content: bytes) -> None:
    bad = _write_bad_input(config, content, age=61)
    broker = FakeBroker("approved")
    process_pending_once(broker, config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert not bad.exists()
    assert broker.calls == 0
    assert _result(config, "bad") == {"status": "error", "error": "request input is unreadable"}


def test_an_old_unreadable_input_never_replaces_a_result(config: WorkerConfig) -> None:
    bad = _write_bad_input(config, b"{not json", age=61)
    results = config.state_dir / "results"
    results.mkdir()
    (results / "bad.json").write_text('{"status": "succeeded"}', encoding="utf-8")
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert not bad.exists()
    assert _result(config, "bad") == {"status": "succeeded"}


def test_existing_result_is_kept_and_its_cleanup_finished(config: WorkerConfig) -> None:
    input_file = _write_input(config)
    results = config.state_dir / "results"
    results.mkdir(parents=True)
    (results / "req-1.json").write_text(json.dumps({"status": "succeeded"}))
    broker = FakeBroker("approved")
    process_pending_once(broker, config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert broker.calls == 0
    assert _result(config) == {"status": "succeeded"}
    assert not input_file.exists()
    assert not _key_and_cert_exist(config)


@pytest.mark.parametrize("later", [0, 1000], ids=["before-expiry", "after-expiry"])
def test_a_stop_during_dispatch_is_unknown_and_never_repeated(config: WorkerConfig, later: int) -> None:
    input_file = _write_input(config)

    def stopped(argv, **kwargs):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=stopped)
    broker = FakeBroker("approved")
    process_pending_once(broker, config, now=NOW + later, ssh_runner=ScriptedSsh([]))

    assert _result(config)["status"] == "unknown"
    assert broker.calls == 0
    assert not input_file.exists()
    assert not _key_and_cert_exist(config)


def test_a_failed_key_cleanup_keeps_the_input_that_names_the_key(config: WorkerConfig, monkeypatch) -> None:
    input_file = _write_input(config)
    unlink = Path.unlink

    def fail_key(path, *args, **kwargs):
        if path.suffix == ".key":
            raise OSError("synthetic unlink failure")
        unlink(path, *args, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(Path, "unlink", fail_key)
        process_pending_once(FakeBroker("denied"), config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert input_file.exists()

    process_pending_once(FakeBroker("denied"), config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert not input_file.exists()
    assert not _key_and_cert_exist(config)


def test_missing_input_dir_is_a_noop(config: WorkerConfig) -> None:
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ScriptedSsh([]))


def test_status_response_without_status_field_is_preserved(config: WorkerConfig) -> None:
    _write_input(config)
    broker = FakeBroker("approved", status_response={})
    process_pending_once(broker, config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert not (config.state_dir / "results" / "req-1.json").exists()


# ---------------------------------------------------------------------------
# Secrets never reach results or logs
# ---------------------------------------------------------------------------


def test_result_and_logs_carry_no_key_or_certificate_material(
    config: WorkerConfig, caplog: pytest.LogCaptureFixture
) -> None:
    _write_input(config)
    ssh = ScriptedSsh([(0, _reply(stdout="ok"))])
    with caplog.at_level(logging.INFO, logger="privilege_broker.pve.worker"):
        process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    result_text = json.dumps(_result(config))
    assert FAKE_KEY_CONTENT not in result_text
    assert FAKE_CERT not in result_text
    assert PUB_KEY not in result_text
    assert FAKE_KEY_CONTENT not in caplog.text
    assert FAKE_CERT not in caplog.text


# ---------------------------------------------------------------------------
# Configuration validation
# ---------------------------------------------------------------------------


def test_config_requires_targets_and_trust(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="targets"):
        WorkerConfig(state_dir=tmp_path, targets=(), ssh_port=22, known_hosts_path="kh")
    with pytest.raises(ValueError, match="ssh_port"):
        WorkerConfig(state_dir=tmp_path, targets=("ops@node-a",), ssh_port=0, known_hosts_path="kh")
    with pytest.raises(ValueError, match="ssh_port"):
        WorkerConfig(
            state_dir=tmp_path,
            targets=("ops@node-a",),
            ssh_port=True,
            known_hosts_path="kh",  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="known_hosts_path"):
        WorkerConfig(state_dir=tmp_path, targets=("ops@node-a",), ssh_port=22, known_hosts_path="")
    with pytest.raises(ValueError, match="positive"):
        WorkerConfig(state_dir=tmp_path, targets=("ops@node-a",), ssh_port=22, known_hosts_path="kh", ssh_timeout=0)


def test_config_accepts_a_list_of_targets_and_string_state_dir(tmp_path: Path) -> None:
    config = WorkerConfig(
        state_dir=str(tmp_path),  # type: ignore[arg-type]
        targets=["ops@node-a"],
        ssh_port=22,
        known_hosts_path="kh",
    )
    assert config.targets == ("ops@node-a",)
    assert config.state_dir == tmp_path


def test_terminal_result_is_atomic_for_status_readers(config, monkeypatch) -> None:
    request_id = "123e4567-e89b-42d3-a456-426614174000"
    _write_input(config, request_id)
    bridge = ApprovalBridge(BridgeConfig(config.state_dir, "https://broker.example.test", "example-agent"))
    real_open = io.open
    observed = []

    class ObservedWriter:
        def __init__(self, stream):
            self.stream = stream

        def __getattr__(self, name):
            return getattr(self.stream, name)

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def write(self, data):
            observed.append(bridge.read_status(request_id))
            return self.stream.write(data)

    def observe_open(file, mode="r", *args, **kwargs):
        stream = real_open(file, mode, *args, **kwargs)
        return ObservedWriter(stream) if mode == "w" else stream

    monkeypatch.setattr(io, "open", observe_open)
    process_pending_once(FakeBroker("denied"), config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert observed and all(row == {"status": "pending"} for row in observed)
    assert bridge.read_status(request_id) == {"status": "denied"}
    results = list((config.state_dir / "results").iterdir())
    assert len(results) == 1 and results[0].name == f"{request_id}.json"
    assert results[0].stat().st_mode & 0o777 == 0o600


def test_result_publication_failure_keeps_input_and_key(config, monkeypatch) -> None:
    input_file = _write_input(config)

    def fail_dump(data, stream, **kwargs):
        stream.write("partial")
        raise OSError("synthetic result write failure")

    monkeypatch.setattr(json, "dump", fail_dump)
    process_pending_once(FakeBroker("denied"), config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert input_file.exists()
    assert _key_and_cert_exist(config)
    assert list((config.state_dir / "results").iterdir()) == []


@pytest.mark.parametrize("failure", ["chunked", "content-length", "json-integer"])
def test_unusable_status_does_not_stop_processing_other_requests(config, failure) -> None:
    first = _write_input(config, "req-1")
    second = _write_input(config, "req-2")
    second_data = json.loads(second.read_text(encoding="utf-8"))
    second_data["key_id"] = OTHER_KEY_ID
    second.write_text(json.dumps(second_data), encoding="utf-8")
    key2 = config.state_dir / "keys" / f"{OTHER_KEY_ID}.key"
    key2.write_text(FAKE_KEY_CONTENT, encoding="utf-8")
    key2.chmod(0o600)
    payload = b'{"status":"pending"}'
    first_frames = {
        "chunked": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40\r\n" + payload,
        "content-length": b'HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n{"status":',
        "json-integer": b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + b"9" * 5000,
    }
    streams = [
        first_frames[failure],
        f"HTTP/1.1 200 OK\r\nContent-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload,
    ]
    requested = []

    class Socket:
        def __init__(self, raw):
            self.raw = raw

        def makefile(self, *args):
            return io.BytesIO(self.raw)

    class Opener:
        def open(self, request, **kwargs):
            if request.full_url.endswith("/result"):
                raise TimeoutError
            requested.append(request.full_url)
            response = http.client.HTTPResponse(Socket(streams.pop(0)))
            response.begin()
            return response

    client = BrokerClient(
        BrokerClientConfig("https://broker.example.test", "cert.pem", "key.pem"),
        ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
        opener=Opener(),
    )
    ssh = ScriptedSsh([])
    original_limit = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(4300)
        process_pending_once(client, config, now=NOW, ssh_runner=ssh)
    finally:
        sys.set_int_max_str_digits(original_limit)
    assert requested == [
        "https://broker.example.test/v1/broker/requests/req-1",
        "https://broker.example.test/v1/broker/requests/req-2",
    ]
    assert second.exists() and key2.exists()
    if failure == "json-integer":
        assert not first.exists() and not _key_and_cert_exist(config)
        assert _result(config, "req-1") == {"status": "error", "error": "broker status response unusable"}
    else:
        assert first.exists() and _key_and_cert_exist(config)
        assert not (config.state_dir / "results").exists()
    assert ssh.calls == []


@pytest.mark.parametrize("phase", ["status", "lease", "cert"])
@pytest.mark.parametrize("kind", ["unavailable", "http", "runtime"])
def test_worker_diagnostics_do_not_echo_exception_details(config, caplog, phase, kind) -> None:
    marker = "SYNTHETIC_UPSTREAM_DETAIL_DO_NOT_ECHO"
    detail = f"{marker}: {FAKE_KEY_CONTENT}; {FAKE_CERT}"
    errors = {
        "unavailable": BrokerUnavailable(detail),
        "http": BrokerHTTPError(409, detail),
        "runtime": RuntimeError(detail),
    }
    broker = FakeBroker("approved", **{f"{phase}_error": errors[kind]})
    input_file = _write_input(config)
    ssh = ScriptedSsh([])
    with caplog.at_level(logging.WARNING, logger="privilege_broker.pve.worker"):
        process_pending_once(broker, config, now=NOW, ssh_runner=ssh)
    assert marker not in caplog.text
    assert FAKE_KEY_CONTENT not in caplog.text and FAKE_CERT not in caplog.text
    assert ssh.calls == []
    if kind == "unavailable":
        assert input_file.exists() and _key_and_cert_exist(config)
        assert not (config.state_dir / "results").exists()
    else:
        result = _result(config)
        assert result["status"] == "error"
        assert marker not in json.dumps(result)
        assert FAKE_KEY_CONTENT not in json.dumps(result) and FAKE_CERT not in json.dumps(result)
        assert len(result["error"]) < 80
        if kind == "http":
            assert "409" in result["error"]
        assert not input_file.exists() and not _key_and_cert_exist(config)
        # A terminal refusal never triggers a second certificate request.
        calls = broker.calls
        process_pending_once(broker, config, now=NOW + 1, ssh_runner=ssh)
        assert broker.calls == calls


def test_local_worker_exception_details_are_not_echoed(config, caplog) -> None:
    marker = "SYNTHETIC_LOCAL_EXCEPTION_DETAIL"
    _write_input(config)

    def failing_runner(*args, **kwargs):
        raise OSError(marker)

    with caplog.at_level(logging.WARNING, logger="privilege_broker.pve.worker"):
        process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=failing_runner)
    assert marker not in caplog.text
    assert _result(config) == {"status": "error", "error": "dispatch failed"}


def test_an_old_input_with_a_read_failure_is_kept_and_diagnosed_safely(config, monkeypatch, caplog) -> None:
    input_file = _write_input(config)
    os.utime(input_file, (NOW - 3600, NOW - 3600))
    real_read = Path.read_text

    def fail_input_read(path, *args, **kwargs):
        if path == input_file:
            raise OSError("SYNTHETIC_INPUT_READ_DETAIL")
        return real_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fail_input_read)
    with caplog.at_level(logging.WARNING, logger="privilege_broker.pve.worker"):
        process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert "SYNTHETIC_INPUT_READ_DETAIL" not in caplog.text
    assert "request req-1: a state file cannot be used (OSError)" in caplog.text
    assert input_file.exists()


def _write_two_inputs(config) -> None:
    """``req-1`` comes first in each poll; both have their own key."""
    second = _write_input(config, "req-2")
    second.write_text(second.read_text().replace(KEY_ID, OTHER_KEY_ID))
    (config.state_dir / "keys" / f"{OTHER_KEY_ID}.key").write_text(FAKE_KEY_CONTENT)
    _write_input(config)


@pytest.mark.parametrize("step", ["read the result", "read the key directory", "write the report", "delete the key"])
def test_a_bad_file_of_one_request_does_not_stop_the_others(config, monkeypatch, step) -> None:
    _write_two_inputs(config)
    if step != "read the key directory":
        results = config.state_dir / "results"
        results.mkdir()
        (results / "req-1.json").write_text(json.dumps({"status": "expired"}))
    real_read, real_exists, real_unlink, real_write = Path.read_text, Path.exists, Path.unlink, worker.write_state_json

    def fail(when: bool) -> None:
        if when:
            raise PermissionError("synthetic detail")

    def read(path, *args, **kwargs):
        fail(step == "read the result" and path.match("results/req-1.json"))
        return real_read(path, *args, **kwargs)

    def exists(path, *args, **kwargs):
        fail(step == "read the key directory" and path.name == f"{KEY_ID}-cert.pub")
        return real_exists(path, *args, **kwargs)

    def unlink(path, *args, **kwargs):
        fail(step == "delete the key" and path.name == f"{KEY_ID}.key")
        return real_unlink(path, *args, **kwargs)

    def write(path, data):
        fail(step == "write the report" and path.match("reports/req-1.json"))
        return real_write(path, data)

    ssh = ScriptedSsh([(0, _reply())])
    with monkeypatch.context() as fault:
        fault.setattr(Path, "read_text", read)
        fault.setattr(Path, "exists", exists)
        fault.setattr(Path, "unlink", unlink)
        fault.setattr(worker, "write_state_json", write)
        process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    assert [path.stem for path in (config.state_dir / "input").iterdir()] == ["req-1"]
    assert _result(config, "req-2")["status"] == "succeeded"
    assert len(ssh.calls) == 1

    process_pending_once(FakeBroker("denied"), config, now=NOW, ssh_runner=ssh)
    assert list((config.state_dir / "input").iterdir()) == []


def test_a_result_that_cannot_be_written_never_causes_a_second_dispatch(config, monkeypatch) -> None:
    _write_two_inputs(config)
    real_write = worker.write_state_json

    def write(path, data):
        if path.match("results/req-1.json"):
            raise PermissionError("synthetic detail")
        real_write(path, data)

    ssh = ScriptedSsh([(0, _reply()), (0, _reply())])
    with monkeypatch.context() as fault:
        fault.setattr(worker, "write_state_json", write)
        for _ in range(2):
            process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    assert _result(config, "req-2")["status"] == "succeeded"
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    assert _result(config)["status"] == "unknown"
    assert len(ssh.calls) == 2


def test_an_input_with_an_unusable_key_name_does_not_stop_the_others(config) -> None:
    _write_two_inputs(config)
    first = config.state_dir / "input" / "req-1.json"
    first.write_text(json.dumps({**json.loads(first.read_text()), "key_id": "key\0"}))
    process_pending_once(FakeBroker("denied"), config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert _result(config, "req-2")["status"] == "denied"


@pytest.mark.parametrize(
    "key_id",
    ["../x", "{tmp}/outside", "A" * 32, "a" * 32 + "\n", "a" * 31, 5, None],
    ids=["parent", "absolute", "uppercase", "newline", "short", "number", "missing"],
)
def test_the_worker_checks_the_key_id_before_it_makes_a_path(config: WorkerConfig, key_id: object) -> None:
    if isinstance(key_id, str):
        key_id = key_id.replace("{tmp}", str(config.state_dir))
    _write_two_inputs(config)
    first = config.state_dir / "input" / "req-1.json"
    data = {**json.loads(first.read_text()), "key_id": key_id}
    if key_id is None:
        del data["key_id"]
    first.write_text(json.dumps(data))
    # The files that a path made from this value would name.
    keys = config.state_dir / "keys"
    foreign = [] if key_id is None else [keys / f"{key_id}.key", keys / f"{key_id}-cert.pub"]
    for path in foreign:
        path.write_text("foreign")
    ssh = ScriptedSsh([(0, _reply())])
    broker = FakeBroker("approved")

    process_pending_once(broker, config, now=NOW, ssh_runner=ssh)

    assert _result(config) == {"status": "error", "error": "dispatch failed"}
    assert [path.read_text() for path in foreign] == ["foreign"] * len(foreign)
    assert not first.exists()
    # Only the other request reaches the certificate and SSH.
    assert broker.fetched_cert == 1
    assert len(ssh.calls) == 1
    assert _result(config, "req-2")["status"] == "succeeded"


def test_lifted_dispatcher_fields_are_bounded_scalars(config) -> None:
    _write_input(config)
    long_text = "x" * 6000
    ssh = ScriptedSsh([(0, json.dumps({"lease_id": long_text, "error": long_text, "replayed": {"x": long_text}}))])
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    result = _result(config)
    assert len(result["dispatcher_lease_id"]) == 4096
    assert len(result["dispatcher_error"]) == 4096
    assert "dispatcher_replayed" not in result
    assert len(json.dumps(result)) < 16 * 1024


@pytest.mark.skipif(sys.platform == "win32", reason="the default SSH capture adapter uses POSIX pipes")
@pytest.mark.parametrize("streams", [(1,), (2,), (1, 2)], ids=["stdout", "stderr", "combined"])
def test_default_worker_aborts_excess_output_without_redispatch(config, monkeypatch, streams) -> None:
    config = replace(config, ssh_timeout=5)
    input_file = _write_input(config)
    marker = config.state_dir / "child-finished"
    code = (
        "import os\nfrom pathlib import Path\n"
        f"for _ in range(256):\n for fd in {streams!r}:\n  os.write(fd, b'x' * 8192)\n"
        f"Path({str(marker)!r}).write_text('finished')\n"
    )
    real_popen = subprocess.Popen
    children = []
    targets = []

    def local_child(argv, **kwargs):
        assert argv[0] == "ssh"
        targets.append(argv[-1])
        child = real_popen([sys.executable, "-c", code], **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", local_child)
    broker = FakeBroker("approved")
    process_pending_once(broker, config, now=NOW)
    result = _result(config)
    assert result["status"] == "unknown" and "capture limit" in result["error"]
    assert targets == ["ops@node-a"]
    assert not marker.exists(), "capture must abort before the large producer completes"
    assert not input_file.exists() and not _key_and_cert_exist(config)
    assert len(children) == 1 and children[0].returncode is not None
    assert all(pipe.closed for pipe in (children[0].stdin, children[0].stdout, children[0].stderr))
    calls = broker.calls
    process_pending_once(broker, config, now=NOW + 1)
    assert broker.calls == calls and len(children) == 1


@pytest.mark.parametrize("kind", ["capture", "limit"])
def test_capture_failures_are_unknown_and_do_not_echo_details(config, caplog, kind) -> None:
    from privilege_broker.pve._ssh_capture import SshCaptureError, SshOutputLimitExceeded

    marker = "SYNTHETIC_CAPTURE_EXCEPTION_DETAIL"
    calls = []
    input_file = _write_input(config)

    def failed_capture(argv, **kwargs):
        calls.append(argv)
        error_type = SshOutputLimitExceeded if kind == "limit" else SshCaptureError
        raise error_type(marker)

    with caplog.at_level(logging.WARNING, logger="privilege_broker.pve.worker"):
        process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=failed_capture)
    result = _result(config)
    assert result["status"] == "unknown" and "remote outcome unknown" in result["error"]
    assert marker not in caplog.text and marker not in json.dumps(result)
    assert len(calls) == 1
    assert not input_file.exists() and not _key_and_cert_exist(config)


# ---------------------------------------------------------------------------
# Nodes that are offline
# ---------------------------------------------------------------------------

OFF, NODE_1, NODE_2 = "ops@127.0.0.1", "ops@127.0.0.2", "ops@127.0.0.3"


@pytest.fixture
def nodes(config, tmp_path, monkeypatch):
    """Run the worker with a fake ``ssh`` program; NODE_1 and NODE_2 listen, OFF refuses."""
    log = tmp_path / "ssh.log"
    log.touch()
    program = tmp_path / "bin" / "ssh"
    program.parent.mkdir()
    program.write_text(
        f"#!{sys.executable}\nimport json, os, sys\nsys.stdin.read()\n"
        f"open({str(log)!r}, 'a').write(sys.argv[-1] + '\\n')\n"
        "code, reply = json.loads(os.environ['FAKE_SSH'])[sys.argv[-1]]\nprint(reply)\nsys.exit(code)\n"
    )
    program.chmod(0o700)
    monkeypatch.setenv("PATH", str(program.parent), prepend=os.pathsep)

    with socket.socket() as refusing, socket.socket() as first, socket.socket() as second:
        refusing.bind(("127.0.0.1", 0))  # bound without listen: the port refuses
        port = refusing.getsockname()[1]
        for listener, host in ((first, "127.0.0.2"), (second, "127.0.0.3")):
            listener.bind((host, port))
            listener.listen()

        def run(targets: tuple[str, ...], replies: dict[str, tuple[int, str]]) -> tuple[dict, list[str]]:
            monkeypatch.setenv("FAKE_SSH", json.dumps(replies))
            _write_input(config, expires_at=EXPIRES)
            process_pending_once(FakeBroker("approved"), replace(config, targets=targets, ssh_port=port), now=NOW)
            return _result(config), log.read_text().split()

        yield run


@pytest.mark.parametrize("offline", [OFF, "ops@::1"])
def test_an_offline_first_node_is_skipped(config, nodes, offline) -> None:
    result, started = nodes((offline, NODE_1), {offline: (255, ""), NODE_1: (0, _reply())})
    assert started == [NODE_1]
    assert (result["status"], result["node"]) == ("succeeded", NODE_1)
    assert _reports(config) == _report("succeeded", "OPERATION_SUCCEEDED")


@pytest.mark.parametrize("targets", [(OFF, "ops@::1"), (OFF, NODE_1), (NODE_1, OFF)])
def test_a_skipped_node_is_never_a_missing_target(config, nodes, targets) -> None:
    result, started = nodes(targets, {OFF: (255, ""), "ops@::1": (255, ""), NODE_1: (3, _NOT_HERE)})
    assert started == [target for target in targets if target == NODE_1]
    skipped = ", ".join(target for target in targets if target != NODE_1)
    error = f"no node started the operation; no connection to {skipped}"
    assert result == {"status": "error", "error": error, "report": {"state": "uncertain", "code": "WORKER_ERROR"}}
    assert _reports(config) == _report("uncertain", "WORKER_ERROR")


@pytest.mark.parametrize(
    "targets",
    [(NODE_1, NODE_2), (OFF,), ("ssh://" + OFF, NODE_1), ("ops@node.invalid", NODE_1)],
    ids=["connection-worked", "one-target", "uri", "name-does-not-resolve"],
)
def test_a_failed_ssh_is_unknown_and_ends_the_request(config, nodes, targets) -> None:
    result, started = nodes(targets, {targets[0]: (255, "")})
    assert started == [targets[0]]
    assert (result["status"], result["exit_code"]) == ("unknown", 255)
    assert _reports(config) == _report("uncertain", "NO_VALID_REPLY")


def test_a_custom_runner_is_used_without_a_connection_test(config) -> None:
    with socket.socket() as refusing:
        refusing.bind(("127.0.0.1", 0))  # bound without listen: the port refuses
        closed = replace(config, targets=(OFF, NODE_1), ssh_port=refusing.getsockname()[1])
        _write_input(closed, expires_at=EXPIRES)
        ssh = ScriptedSsh([(0, _reply())])
        process_pending_once(FakeBroker("approved"), closed, now=NOW, ssh_runner=ssh)

    assert [argv[-1] for argv, _ in ssh.calls] == [OFF]
    assert _result(config)["status"] == "succeeded"


def test_no_connection_test_starts_after_the_time_limit(nodes, monkeypatch) -> None:
    monkeypatch.setattr(worker, "_TEST_PERIOD", 0)
    result, started = nodes((OFF, NODE_1), {OFF: (255, "")})
    assert started == [OFF] and result["status"] == "unknown"


def test_each_address_of_a_name_is_tested(nodes, monkeypatch) -> None:
    resolve = socket.getaddrinfo

    def two_addresses(host, port, **options):
        assert host == "node-a"
        return [*resolve("127.0.0.1", port, **options), *resolve("127.0.0.2", port, **options)]

    monkeypatch.setattr(socket, "getaddrinfo", two_addresses)
    result, started = nodes(("ops@node-a", NODE_1), {"ops@node-a": (0, _reply())})
    assert started == ["ops@node-a"] and result["status"] == "succeeded"


# ---------------------------------------------------------------------------
# A port for each target
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "port", "destination"),
    [
        ("ops@node-a", 8922, "ops@node-a"),
        ("ops@node-a.example.test:2222", 2222, "ops@node-a.example.test"),
        ("ops@192.0.2.10:1", 1, "ops@192.0.2.10"),
        ("node-a:65535", 65535, "node-a"),
        ("ops@[2001:db8::10]:2222", 2222, "ops@2001:db8::10"),
        ("ops@[2001:db8::10]", 8922, "ops@2001:db8::10"),
        ("ops@[fe80::1%eth0]:22", 22, "ops@fe80::1%eth0"),
        # A bare IPv6 address is never split, also when its end looks like a port.
        ("ops@2001:db8::10", 8922, "ops@2001:db8::10"),
        ("ops@2001:db8::22", 8922, "ops@2001:db8::22"),
        ("ops@::1", 8922, "ops@::1"),
        ("ops@fe80::1%eth0", 8922, "ops@fe80::1%eth0"),
        # ssh reads an address of this form itself, and "-p" wins over its port.
        ("ssh://ops@node-a.example.test:2222", 8922, "ssh://ops@node-a.example.test:2222"),
        ("ssh://ops@[2001:db8::10]:2222", 8922, "ssh://ops@[2001:db8::10]:2222"),
    ],
)
def test_ssh_gets_the_port_and_destination_of_the_target(config, target, port, destination) -> None:
    _write_input(config)
    ssh = ScriptedSsh([(0, _reply())])
    process_pending_once(FakeBroker("approved"), replace(config, targets=(target,)), now=NOW, ssh_runner=ssh)

    assert ssh.calls[0][0][-3:] == ["-p", str(port), destination]
    assert _result(config)["node"] == target


@pytest.mark.parametrize(
    "target",
    [
        "ops@node-a:0",
        "ops@node-a:65536",
        "ops@node-a:",
        "ops@node-a:+22",
        "ops@node-a:-1",
        "ops@node-a:2_2",
        "ops@node-a: 22",
        "ops@node-a:ssh",
        "ops@node-a:\u0662\u0662",  # digits of another script, which int() accepts
        "-oProxyCommand=synthetic",
        "-l@node-a",
        "ops@node a",
        " ops@node-a",
        "ops@node-a\n",
        "ops@node\x00a",
        "ops@node\x7f",
        "ops@[fe80::1%\x1b]:22",
        "ssh://ops@node\x01a",
        "ops@:22",
        "ops@[2001:db8::10]:",
        "ops@[2001:db8::10]:0",
        "ops@[2001:db8::10]22",
        "ops@[2001:db8::10",
        "ops@[192.0.2.10]:22",
        "ops@[node-a]",
        "ops@[]:22",
        "ops@node-a:2222:3333",
        "ops@:::",
        "ops@",
        "@",
    ],
)
def test_config_refuses_a_bad_target(tmp_path: Path, target: str) -> None:
    with pytest.raises(ValueError):
        WorkerConfig(state_dir=tmp_path, targets=("ops@node-b", target), ssh_port=22, known_hosts_path="kh")


def test_mixed_targets_differ_only_in_port_and_destination(config) -> None:
    targets = ("ops@node-a", "ops@node-b:2222", "ops@[2001:db8::10]:22", "ops@2001:db8::11")
    _write_input(config)
    ssh = ScriptedSsh([(3, _NOT_HERE)] * len(targets))
    process_pending_once(FakeBroker("approved"), replace(config, targets=targets), now=NOW, ssh_runner=ssh)

    keys = config.state_dir / "keys"
    options = [
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "RequestTTY=no",
        "ConnectTimeout=10",
        f"UserKnownHostsFile={config.known_hosts_path}",
        "GlobalKnownHostsFile=/dev/null",
        "StrictHostKeyChecking=yes",
    ]
    common = ["ssh", "-F", "/dev/null", "-i", str(keys / f"{KEY_ID}.key")]
    common += ["-o", f"CertificateFile={keys / f'{KEY_ID}-cert.pub'}"]
    common += [part for option in options for part in ("-o", option)]
    default = str(config.ssh_port)
    assert [argv for argv, _ in ssh.calls] == [
        [*common, "-p", default, "ops@node-a"],
        [*common, "-p", "2222", "ops@node-b"],
        [*common, "-p", "22", "ops@2001:db8::10"],
        [*common, "-p", default, "ops@2001:db8::11"],
    ]


def test_each_target_is_tested_and_reached_on_its_own_port(config, tmp_path, monkeypatch, caplog) -> None:
    log = tmp_path / "ssh.log"
    program = tmp_path / "bin" / "ssh"
    program.parent.mkdir()
    program.write_text(
        f"#!{sys.executable}\nimport json, sys\nsys.stdin.read()\n"
        f"open({str(log)!r}, 'a').write(json.dumps(sys.argv[-3:]) + '\\n')\n"
        f"here = sys.argv[-1] == 'ops@127.0.0.3'\n"
        f"print({_reply()!r} if here else {_NOT_HERE!r})\nsys.exit(0 if here else 3)\n"
    )
    program.chmod(0o700)
    monkeypatch.setenv("PATH", str(program.parent), prepend=os.pathsep)

    with socket.socket() as refusing, socket.socket() as usual, socket.socket() as own:
        refusing.bind(("127.0.0.1", 0))  # bound without listen: the port refuses
        for listener, host in ((usual, "127.0.0.2"), (own, "127.0.0.3")):
            listener.bind((host, 0))
            listener.listen()
        closed, default, other = (s.getsockname()[1] for s in (refusing, usual, own))
        # A test on the default port would skip the last target and try the first.
        offline = (f"ops@127.0.0.1:{closed}", f"ops@[::1]:{closed}")
        targets = (*offline, "ops@127.0.0.2", f"ops@127.0.0.3:{other}")
        _write_input(config)
        process_pending_once(FakeBroker("approved"), replace(config, targets=targets, ssh_port=default), now=NOW)

    assert [json.loads(line) for line in log.read_text().splitlines()] == [
        ["-p", str(default), "ops@127.0.0.2"],
        ["-p", str(other), "ops@127.0.0.3"],
    ]
    assert (_result(config)["status"], _result(config)["node"]) == ("succeeded", targets[-1])
    for target in offline:
        assert f"no connection to {target}; skipped" in caplog.text


# ---------------------------------------------------------------------------
# Reports for the broker
# ---------------------------------------------------------------------------

EXPIRES = NOW + 300


def _reports(config) -> dict[str, dict]:
    stored = {path.stem: json.loads(path.read_text()) for path in (config.state_dir / "reports").glob("*")}
    return {name: {key: data[key] for key in ("state", "code", "expires_at")} for name, data in stored.items()}


def _report(state: str, code: str) -> dict[str, dict]:
    return {"req-1": {"state": state, "code": code, "expires_at": EXPIRES}}


@pytest.mark.parametrize(
    ("returncode", "stdout", "state", "code"),
    [
        (0, _reply(), "succeeded", "OPERATION_SUCCEEDED"),
        (0, _reply(replayed=True, deleted=[]), "succeeded", "OPERATION_SUCCEEDED"),
        (2, _reply(exit_code=2), "failed", "OPERATION_FAILED"),
        (247, _reply(exit_code=-9), "failed", "OPERATION_FAILED"),
        (255, _reply(exit_code=255), "failed", "OPERATION_FAILED"),
        (1, json.dumps({"error": "lease has expired", "exit_code": 1}), "refused", "DISPATCHER_REFUSED"),
        (1, json.dumps({"error": "x", "exit_code": 1, "outcome": "unknown"}), "uncertain", "DISPATCHER_UNKNOWN"),
        # No valid reply for this lease, whatever the exit status says.
        (0, "", "uncertain", "NO_VALID_REPLY"),
        (0, "[]", "uncertain", "NO_VALID_REPLY"),
        (0, "[" * 100_000, "uncertain", "NO_VALID_REPLY"),
        (0, _reply() + "more", "uncertain", "NO_VALID_REPLY"),
        (0, _reply(lease_id="lease-2"), "uncertain", "NO_VALID_REPLY"),
        (0, _reply(lease_id=None), "uncertain", "NO_VALID_REPLY"),
        (0, _reply(stdout=None), "uncertain", "NO_VALID_REPLY"),
        (0, _reply(stderr=7), "uncertain", "NO_VALID_REPLY"),
        (0, _reply(exit_code=False), "uncertain", "NO_VALID_REPLY"),
        (0, _reply(exit_code=256), "uncertain", "NO_VALID_REPLY"),
        (0, _reply(exit_code=2), "uncertain", "NO_VALID_REPLY"),
        (0, _reply(error="x"), "uncertain", "NO_VALID_REPLY"),
        (0, _reply(outcome="x"), "uncertain", "NO_VALID_REPLY"),
        (0, json.dumps({"error": "x", "exit_code": 1}), "uncertain", "NO_VALID_REPLY"),
        (255, _reply(), "uncertain", "NO_VALID_REPLY"),
        (255, "connection lost", "uncertain", "NO_VALID_REPLY"),
        (1, json.dumps({"error": "x", "exit_code": 1, "stdout": "ran"}), "uncertain", "NO_VALID_REPLY"),
        (2, _reply(exit_code=2, lease_id="lease-2"), "uncertain", "NO_VALID_REPLY"),
        (1, json.dumps({"error": 7, "exit_code": 1}), "uncertain", "NO_VALID_REPLY"),
        (2, json.dumps({"error": "x", "exit_code": 2}), "uncertain", "NO_VALID_REPLY"),
        (1, _NOT_HERE, "uncertain", "NO_VALID_REPLY"),
        # Only the exact reply for a wrong node permits a dispatch to the next one.
        (3, _reply(exit_code=3, error="not_on_this_node"), "uncertain", "NO_VALID_REPLY"),
        (3, json.dumps({"error": "not_on_this_node", "exit_code": 0}), "uncertain", "NO_VALID_REPLY"),
        (3, json.dumps({"error": "not_on_this_node", "exit_code": 3.0}), "uncertain", "NO_VALID_REPLY"),
        (3, json.dumps({"error": "not_on_this_node"}), "uncertain", "NO_VALID_REPLY"),
        (
            3,
            json.dumps({"error": "not_on_this_node", "exit_code": 3, "outcome": "unknown"}),
            "uncertain",
            "DISPATCHER_UNKNOWN",
        ),
    ],
)
def test_only_a_valid_reply_for_this_lease_is_clear(config: WorkerConfig, returncode, stdout, state, code) -> None:
    _write_input(config, expires_at=EXPIRES)
    ssh = ScriptedSsh([(returncode, stdout)])
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    assert _reports(config) == _report(state, code)
    result = _result(config)
    assert result["report"] == {"state": state, "code": code}
    local = {"succeeded": "succeeded", "failed": "failed", "refused": "failed", "uncertain": "unknown"}
    assert result["status"] == local[state]
    assert len(ssh.calls) == 1


def test_a_lease_without_an_id_proves_nothing(config) -> None:
    class NoLeaseId(FakeBroker):
        def request(self, method: str, path: str, payload: dict | None = None, **options) -> dict:
            reply = super().request(method, path, payload, **options)
            reply.pop("lease_id", None)
            return reply

    _write_input(config, expires_at=EXPIRES)
    ssh = ScriptedSsh([(0, _reply(lease_id=None))])
    process_pending_once(NoLeaseId("approved"), config, now=NOW, ssh_runner=ssh)
    assert _reports(config) == _report("uncertain", "NO_VALID_REPLY")


def test_a_missing_target_is_refused_only_when_each_node_says_so(config) -> None:
    _write_input(config, expires_at=EXPIRES)
    ssh = ScriptedSsh([(3, _NOT_HERE), (3, _NOT_HERE)])
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    assert _reports(config) == _report("refused", "TARGET_NOT_FOUND")

    _write_input(config, expires_at=EXPIRES)
    (config.state_dir / "results" / "req-1.json").unlink()
    ssh = ScriptedSsh([(3, _NOT_HERE), (255, "")])
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)
    assert _reports(config) == _report("uncertain", "NO_VALID_REPLY")


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (subprocess.TimeoutExpired("ssh", 240), "NO_VALID_REPLY"),
        (SshCaptureError("x"), "NO_VALID_REPLY"),
        (OSError("x"), "WORKER_ERROR"),
    ],
)
def test_an_interrupted_ssh_call_is_uncertain(config, error, code) -> None:
    def failed(argv, **kwargs):
        raise error

    _write_input(config, expires_at=EXPIRES)
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=failed)
    assert _reports(config) == _report("uncertain", code)


@pytest.mark.parametrize(
    ("broker", "later"),
    [
        (FakeBroker("approved"), 1000),
        (FakeBroker("expired"), 0),
        (FakeBroker("approved", status_error=BrokerHTTPError(404, "x")), 0),
        (FakeBroker("approved", cert_error=BrokerHTTPError(409, "x")), 0),
    ],
    ids=["local-expiry", "broker-expiry", "status-refusal", "certificate-refusal"],
)
def test_every_other_end_is_a_worker_error(config, broker, later) -> None:
    _write_input(config, expires_at=EXPIRES)
    process_pending_once(broker, config, now=NOW + later, ssh_runner=ScriptedSsh([]))
    assert _reports(config) == _report("uncertain", "WORKER_ERROR")


@pytest.mark.parametrize("status", ["denied", "cancelled", "pending"])
def test_a_request_without_an_approval_has_no_report(config, status) -> None:
    _write_input(config)
    process_pending_once(FakeBroker(status), config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert _reports(config) == {}


def test_an_unavailable_broker_leaves_no_report(config) -> None:
    _write_input(config)
    broker = FakeBroker("approved", cert_error=BrokerUnavailable("x"))
    process_pending_once(broker, config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert _reports(config) == {}


def test_an_unreadable_input_gets_its_modification_time_as_the_limit(config) -> None:
    bad = _write_bad_input(config, b"{not json", age=61)
    modified_at = int(bad.stat().st_mtime)
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert _reports(config) == {"bad": {"state": "uncertain", "code": "WORKER_ERROR", "expires_at": modified_at}}


@pytest.mark.parametrize("step", ["results", "reports", "key", "input"])
@pytest.mark.parametrize("before", [True, False], ids=["before", "after"])
def test_a_stop_at_each_step_gives_one_dispatch_and_one_report(config, monkeypatch, step, before) -> None:
    """A stop before the result leaves the certificate, so the outcome is then not known."""
    input_file = _write_input(config, expires_at=EXPIRES)
    write, unlink = worker.write_state_json, Path.unlink

    def stop(real, name, *args, **kwargs):
        if before and name == step:
            raise KeyboardInterrupt
        real(*args, **kwargs)
        if name == step:
            raise KeyboardInterrupt

    def stopped_write(path, data):
        stop(write, path.parent.name, path, data)

    def stopped_unlink(path, *args, **kwargs):
        stop(unlink, "input" if path == input_file else path.suffix[1:], path, *args, **kwargs)

    ssh = ScriptedSsh([(0, _reply())])
    with monkeypatch.context() as fault:
        fault.setattr(worker, "write_state_json", stopped_write)
        fault.setattr(Path, "unlink", stopped_unlink)
        with pytest.raises(KeyboardInterrupt):
            process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ssh)

    process_pending_once(FakeBroker("approved"), config, now=NOW + 1000, ssh_runner=ssh)
    stopped = before and step == "results"
    expected = ("uncertain", "WORKER_STOPPED") if stopped else ("succeeded", "OPERATION_SUCCEEDED")
    assert _reports(config) == _report(*expected)
    assert len(ssh.calls) == 1
    assert not input_file.exists()
    assert list((config.state_dir / "keys").iterdir()) == []


@pytest.mark.parametrize(
    "content",
    ['{"status": "succeeded"}', '{"status": "succeeded", "report": {"state": "succeeded", "code": "X"}}', "{damaged"],
)
def test_a_stored_result_without_a_valid_report_is_uncertain(config, content) -> None:
    """An older worker can stop after its result, and the new worker then finishes the request."""
    _write_input(config, expires_at=EXPIRES)
    results = config.state_dir / "results"
    results.mkdir()
    (results / "req-1.json").write_text(content)
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert _reports(config) == _report("uncertain", "WORKER_ERROR")
    assert (results / "req-1.json").read_text() == content


def test_a_report_is_not_a_request(config) -> None:
    _write_input(config, expires_at=EXPIRES)
    process_pending_once(FakeBroker("approved"), config, now=NOW, ssh_runner=ScriptedSsh([(0, _reply())]))
    before = _reports(config)
    broker = FakeBroker("approved")
    process_pending_once(broker, config, now=NOW, ssh_runner=ScriptedSsh([]))
    assert broker.calls == 0
    assert _reports(config) == before
    assert (config.state_dir / "reports" / "req-1.json").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("during", ["status", "ssh"])
def test_a_stop_request_starts_no_further_operation(config: WorkerConfig, during: str) -> None:
    for request_id in ("req-1", "req-2"):
        _write_input(config, request_id)
    stop: list[bool] = []

    class Broker(FakeBroker):
        def request(self, method, path, payload=None, **options):
            if during == "status" and path.count("/") == 4:
                stop.append(True)
            return super().request(method, path, payload, **options)

    class Ssh(ScriptedSsh):
        def __call__(self, argv, **kwargs):
            stop.append(True)
            return super().__call__(argv, **kwargs)

    ssh = Ssh([(0, _reply())])
    process_pending_once(Broker("approved"), config, now=NOW, ssh_runner=ssh, stopping=lambda: bool(stop))

    results = list((config.state_dir / "results").glob("*.json"))
    assert len(ssh.calls) == len(results) == (1 if during == "ssh" else 0)
    assert all(json.loads(path.read_text())["status"] == "succeeded" for path in results)
    assert len(list((config.state_dir / "input").iterdir())) == 2 - len(results)


CONTACT = "/v1/broker/lease-public-key"


@pytest.fixture
def clock(monkeypatch) -> list[float]:
    """Replace the clock of the worker: only a sleep moves it, one second at most."""
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    monkeypatch.setattr(worker, "time", SimpleNamespace(monotonic=lambda: now[0], sleep=sleep, time=time.time))
    monkeypatch.setattr(worker, "_STOP_CHECK_SECONDS", 1.0)
    return now


class ContactBroker:
    """Record the time of each contact, and fail the contacts that have an error in ``errors``."""

    def __init__(self, clock: list[float], *errors: Exception | None) -> None:
        self.clock, self.errors, self.times = clock, list(errors), []

    def request(self, method: str, path: str, payload: dict | None = None, **options: object) -> dict:
        assert (method, path, payload, options) == ("GET", CONTACT, None, {"timeout": 2.0})
        self.times.append(self.clock[0])
        if self.errors and (error := self.errors.pop(0)) is not None:
            raise error
        return {"public_key": "synthetic-reply-text"}


@pytest.mark.parametrize("poll_interval", [1, 5, 100])
def test_an_idle_worker_contacts_the_broker_at_the_start_and_every_30_seconds(config, clock, poll_interval) -> None:
    broker = ContactBroker(clock)
    worker.run(broker, replace(config, poll_interval=poll_interval), stopping=lambda: clock[0] >= 65)
    assert broker.times == [0, 30, 60]


def test_a_poll_and_a_contact_that_are_due_together_start_with_the_poll(config, clock, monkeypatch) -> None:
    events: list[tuple[str, float]] = []
    monkeypatch.setattr(worker, "process_pending_once", lambda *args, **kwargs: events.append(("poll", clock[0])))

    class SlowBroker:
        def request(self, *args: object, **options: object) -> dict:
            events.append(("contact", clock[0]))
            clock[0] += 2  # The broker does not answer before the timeout.
            raise BrokerUnavailable("synthetic-reply-text")

    worker.run(SlowBroker(), replace(config, poll_interval=30), stopping=lambda: clock[0] >= 65)
    assert events == [(name, due) for due in (0, 30, 60) for name in ("poll", "contact")]


def test_the_requests_and_reports_come_before_the_contact(config: WorkerConfig, clock) -> None:
    paths: list[str] = []

    class Broker(FakeBroker):
        def request(self, method: str, path: str, payload: dict | None = None, **options: object) -> dict:
            paths.append(path.rpartition("/")[2])
            return {} if path == CONTACT else super().request(method, path, payload, **options)

    _write_input(config, expires_at=int(time.time()) + 300)
    ssh = ScriptedSsh([(0, _reply())])
    # The clock ends the run when no contact comes.
    stopping = lambda: "lease-public-key" in paths or clock[0] >= 10  # noqa: E731
    worker.run(Broker("approved"), config, ssh_runner=ssh, stopping=stopping)
    assert paths == ["req-1", "lease", "certificate", "result", "lease-public-key"]


def test_a_lost_contact_and_its_return_are_logged_once(config, clock, caplog) -> None:
    caplog.set_level(logging.INFO, logger="privilege_broker.pve.worker")
    down = BrokerUnavailable("synthetic-reply-text", 503)
    refused = BrokerHTTPError(403, "synthetic-reply-text")
    broker = ContactBroker(clock, down, refused, OSError("synthetic-reply-text"), None, None, down)
    worker.run(broker, config, stopping=lambda: clock[0] >= 160)
    assert broker.times == [0, 30, 60, 90, 120, 150]
    lines = [r.getMessage() for r in caplog.records if "contact" in r.getMessage()]
    lost = "contact with the broker lost: BrokerUnavailable, HTTP status 503"
    assert lines == [lost, "contact with the broker is back", lost]
    assert "synthetic-reply-text" not in caplog.text


def test_a_stop_during_the_poll_makes_no_contact(config, clock, monkeypatch) -> None:
    polls: list[int] = []
    monkeypatch.setattr(worker, "process_pending_once", lambda *args, **kwargs: polls.append(1))
    broker = ContactBroker(clock)
    worker.run(broker, config, stopping=lambda: bool(polls))
    assert polls == [1] and broker.times == []

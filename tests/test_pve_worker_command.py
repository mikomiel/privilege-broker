"""The worker command: environment mapping, refusal to start and the state lock.

No test starts the poll loop against a broker or opens a socket.
"""

from __future__ import annotations

import configparser
import json
import os
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from shutil import which

import pytest

from privilege_broker.pve import worker_command
from privilege_broker.pve.environment import ConfigurationError
from privilege_broker.pve.worker import WorkerConfig
from privilege_broker.pve.worker_command import StartupError, exclusive_state, load_configuration, main

EXAMPLES = Path(__file__).parent.parent / "examples" / "worker"
REQUIRED = (
    "PVE_BROKER_URL",
    "PVE_BROKER_MTLS_CERT_PATH",
    "PVE_BROKER_MTLS_KEY_PATH",
    "PVE_BROKER_STATE_DIR",
    "PVE_WORKER_SSH_TARGETS",
    "PVE_WORKER_SSH_PORT",
    "PVE_WORKER_KNOWN_HOSTS",
)


def _example_environment() -> dict[str, str]:
    lines = (EXAMPLES / "worker.env").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_the_example_environment_is_a_complete_configuration() -> None:
    client, worker = load_configuration(_example_environment())
    assert client.broker_url == "https://broker.example.test"
    assert client.ca_path == "/etc/privilege-broker/broker-ca.pem"
    assert worker.targets == ("pve-ai-ops@node-a.example.test", "pve-ai-ops@node-b.example.test")
    assert worker.ssh_port == 8922
    assert (worker.poll_interval, worker.ssh_timeout, worker.expiry_grace) == (5.0, 240.0, 60.0)


def test_the_example_unit_owns_the_example_state_directory() -> None:
    unit = configparser.ConfigParser(strict=False, interpolation=None)
    unit.optionxform = str  # type: ignore[assignment,method-assign]
    unit.read(EXAMPLES / "privilege-broker-worker.service", encoding="utf-8")
    service = unit["Service"]
    assert _example_environment()["PVE_BROKER_STATE_DIR"] == f"/var/lib/{service['StateDirectory']}"
    assert service["StateDirectoryMode"] == "0700"
    assert service["User"] != "root"


def test_an_empty_environment_names_every_required_variable() -> None:
    with pytest.raises(ConfigurationError) as failure:
        load_configuration({})
    assert str(failure.value) == "; ".join(f"{name} is not set" for name in REQUIRED)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("PVE_BROKER_URL", "http://broker.example.test"),
        ("PVE_BROKER_TLS_CA_PATH", "relative.pem"),
        ("PVE_BROKER_STATE_DIR", "relative"),
        ("PVE_WORKER_SSH_TARGETS", "ops@node-a,,ops@node-b"),
        ("PVE_WORKER_SSH_TARGETS", "-oProxyCommand=synthetic"),
        ("PVE_WORKER_SSH_TARGETS", "ops@node-a ops@node-b"),
        ("PVE_WORKER_SSH_TARGETS", "ops@node-a,ops@node-b:0"),
        ("PVE_WORKER_SSH_TARGETS", "ops@node-a:65536"),
        ("PVE_WORKER_SSH_TARGETS", "ops@node-a:"),
        ("PVE_WORKER_SSH_TARGETS", "ops@node-a:+22"),
        ("PVE_WORKER_SSH_TARGETS", "ops@node\x01a"),
        ("PVE_WORKER_SSH_TARGETS", "ops@node-a:\u0662\u0662"),
        ("PVE_WORKER_SSH_TARGETS", "ops@[2001:db8::10]22"),
        ("PVE_WORKER_SSH_TARGETS", "ops@node-a,ops@"),
        ("PVE_WORKER_SSH_PORT", "65536"),
        ("PVE_WORKER_SSH_PORT", "ssh"),
        ("PVE_WORKER_POLL_INTERVAL", "0"),
        ("PVE_WORKER_SSH_TIMEOUT", "inf"),
        ("PVE_WORKER_EXPIRY_GRACE", "nan"),
    ],
)
def test_an_invalid_value_is_named(name: str, value: str) -> None:
    with pytest.raises(ConfigurationError) as failure:
        load_configuration({**_example_environment(), name: value})
    assert str(failure.value).startswith(f"{name} must be ")


def test_targets_with_and_without_a_port_are_kept_as_configured() -> None:
    targets = ("ops@node-a.example.test:2222", "ops@[2001:db8::10]:22", "ops@2001:db8::11", "ops@192.0.2.10")
    _, worker = load_configuration({**_example_environment(), "PVE_WORKER_SSH_TARGETS": ", ".join(targets)})
    assert worker.targets == targets


def test_the_expiry_grace_covers_the_minimum_pickup_time() -> None:
    name = "PVE_WORKER_EXPIRY_GRACE"
    with pytest.raises(ConfigurationError) as failure:
        load_configuration({**_example_environment(), name: "59"})
    assert str(failure.value) == f"{name} must be a number of seconds, at least 60"
    _, worker = load_configuration({**_example_environment(), name: "60"})
    assert worker.expiry_grace == 60


def test_a_second_worker_does_not_poll_the_same_state(tmp_path: Path, monkeypatch, capsys) -> None:
    (tmp_path / "known_hosts").touch()
    environment = {**_example_environment(), "PVE_BROKER_STATE_DIR": str(tmp_path / "state")}
    environment["PVE_WORKER_KNOWN_HOSTS"] = str(tmp_path / "known_hosts")
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    started: list[Path] = []
    monkeypatch.setattr(worker_command, "_open_client", lambda config: config)
    monkeypatch.setattr(worker_command, "run", lambda client, config, stopping: started.append(config.state_dir))

    with exclusive_state(tmp_path / "state"):
        assert main([]) == 2
    assert started == []
    assert "another worker" in capsys.readouterr().err

    assert main([]) == 0
    assert started == [tmp_path / "state"]


@pytest.mark.parametrize(
    ("changed", "named"),
    [
        ({"PVE_BROKER_TLS_CA_PATH": "invalid"}, "PVE_BROKER_TLS_CA_PATH"),
        ({"PVE_BROKER_MTLS_CERT_PATH": "missing"}, "PVE_BROKER_MTLS_CERT_PATH"),
        ({"PVE_BROKER_MTLS_KEY_PATH": "missing"}, "PVE_BROKER_MTLS_KEY_PATH"),
        ({}, "PVE_BROKER_MTLS_CERT_PATH or PVE_BROKER_MTLS_KEY_PATH"),
        ({"PVE_BROKER_STATE_DIR": "invalid/state"}, "PVE_BROKER_STATE_DIR"),
        ({"PVE_WORKER_KNOWN_HOSTS": "missing"}, "PVE_WORKER_KNOWN_HOSTS"),
    ],
)
def test_an_unusable_path_is_named_and_can_be_retried(changed, named, tmp_path: Path, monkeypatch, capsys) -> None:
    (tmp_path / "invalid").write_text("synthetic-content")
    paths = {"PVE_BROKER_MTLS_CERT_PATH": "invalid", "PVE_BROKER_MTLS_KEY_PATH": "invalid"}
    paths = {**paths, "PVE_BROKER_STATE_DIR": "state", "PVE_WORKER_KNOWN_HOSTS": "invalid", **changed}
    environment = {**_example_environment(), "PVE_BROKER_TLS_CA_PATH": ""}
    for name, value in {**environment, **{name: str(tmp_path / path) for name, path in paths.items()}}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(worker_command, "run", lambda client, config: pytest.fail("the worker started"))
    # The sample unit does not restart after status 2.
    assert main([]) == 1
    error = capsys.readouterr().err
    assert error.startswith(f"privilege-broker-worker: {named} cannot be used: ")
    assert error.count("\n") == 1
    assert "synthetic-content" not in error


@pytest.mark.parametrize("name", ["input", "results", "keys", "reports"])
def test_a_state_subdirectory_that_is_a_file_is_named(name: str, tmp_path: Path) -> None:
    (tmp_path / name).write_text("synthetic-content")
    with pytest.raises(StartupError, match=f"^{name} in PVE_BROKER_STATE_DIR cannot be used: "):
        with exclusive_state(tmp_path):
            pytest.fail("the worker started")
    assert (tmp_path / name).read_text() == "synthetic-content"


def test_the_command_reports_configuration_errors_and_exits_2(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-I", "-m", "privilege_broker.pve.worker_command"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        cwd=tmp_path,
        env={},
    )
    assert result.returncode == 2
    assert "PVE_BROKER_URL is not set" in result.stderr
    assert "Traceback" not in result.stderr


def test_the_example_unit_lets_an_operation_end_on_a_stop() -> None:
    unit = configparser.ConfigParser(strict=False, interpolation=None)
    unit.optionxform = str  # type: ignore[assignment,method-assign]
    unit.read(EXAMPLES / "privilege-broker-worker.service", encoding="utf-8")
    assert unit["Service"]["KillMode"] == "mixed"
    assert int(unit["Service"]["TimeoutStopSec"]) > WorkerConfig.ssh_timeout


_MODES = pytest.mark.parametrize("options", [[], ["--check"]], ids=["start", "check"])


@pytest.fixture(scope="module")
def pair(tmp_path_factory) -> tuple[str, str]:
    """A real certificate and key, so that a check can pass."""
    if which("openssl") is None:
        pytest.skip("openssl is not installed")
    directory = tmp_path_factory.mktemp("tls")
    cert, key = str(directory / "cert.pem"), str(directory / "key.pem")
    command = ["openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-subj", "/CN=synthetic"]
    subprocess.run([*command, "-keyout", key, "-out", cert], check=True, capture_output=True, timeout=60)
    return cert, key


def _configure(tmp_path: Path, monkeypatch, pair: tuple[str, str], changed: dict[str, str]) -> None:
    (tmp_path / "known_hosts").touch()
    environment = {
        **_example_environment(),
        "PVE_BROKER_MTLS_CERT_PATH": pair[0],
        "PVE_BROKER_MTLS_KEY_PATH": pair[1],
        "PVE_BROKER_TLS_CA_PATH": pair[0],
        "PVE_BROKER_STATE_DIR": str(tmp_path / "state"),
        "PVE_WORKER_KNOWN_HOSTS": str(tmp_path / "known_hosts"),
    }
    # "{}" stands for the temporary directory.
    environment.update({name: value.replace("{}", str(tmp_path)) for name, value in changed.items()})
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(worker_command, "run", lambda client, config, stopping: None)


def _snapshot(root: Path) -> dict[str, tuple[int, int, int]]:
    found = {str(path): path.lstat() for path in (root, *root.rglob("*"))}
    return {name: (entry.st_mode, entry.st_size, entry.st_mtime_ns) for name, entry in found.items()}


def _state(tmp_path: Path, *parts: str) -> None:
    """Make a state directory: "name/" is a directory, "name>" a link to nowhere, else a file."""
    for part in parts:
        path = tmp_path / part.rstrip("/>")
        path.parent.mkdir(parents=True, exist_ok=True)
        if part.endswith("/"):
            path.mkdir(exist_ok=True)
        elif part.endswith(">"):
            path.symlink_to(tmp_path / "nowhere" / "target")
        else:
            path.write_text("synthetic-content")


@_MODES
@pytest.mark.parametrize(
    ("changed", "parts", "status", "named"),
    [
        ({"PVE_BROKER_URL": "http://synthetic-value"}, (), 2, "PVE_BROKER_URL must be"),
        ({"PVE_BROKER_STATE_DIR": "synthetic-value"}, (), 2, "PVE_BROKER_STATE_DIR must be"),
        ({"PVE_WORKER_SSH_TARGETS": "-synthetic-value"}, (), 2, "PVE_WORKER_SSH_TARGETS must be"),
        ({"PVE_WORKER_SSH_PORT": "synthetic-value"}, (), 2, "PVE_WORKER_SSH_PORT must be"),
        ({"PVE_WORKER_KNOWN_HOSTS": ""}, (), 2, "PVE_WORKER_KNOWN_HOSTS is not set"),
        ({"PVE_BROKER_TLS_CA_PATH": "{}/known_hosts"}, (), 1, "PVE_BROKER_TLS_CA_PATH cannot"),
        ({"PVE_BROKER_MTLS_CERT_PATH": "{}/synthetic-value"}, (), 1, "PVE_BROKER_MTLS_CERT_PATH cannot"),
        ({"PVE_BROKER_MTLS_KEY_PATH": "{}/synthetic-value"}, (), 1, "PVE_BROKER_MTLS_KEY_PATH cannot"),
        ({"PVE_BROKER_MTLS_KEY_PATH": "{}/known_hosts"}, (), 1, "PVE_BROKER_MTLS_CERT_PATH or"),
        ({"PVE_WORKER_KNOWN_HOSTS": "{}/synthetic-value"}, (), 1, "PVE_WORKER_KNOWN_HOSTS cannot"),
        ({}, ("state",), 1, "PVE_BROKER_STATE_DIR cannot"),
        ({}, ("state>",), 1, "PVE_BROKER_STATE_DIR cannot"),
        ({"PVE_BROKER_STATE_DIR": "{}/known_hosts/state"}, (), 1, "PVE_BROKER_STATE_DIR cannot"),
        ({}, ("state/worker.lock/",), 1, "PVE_BROKER_STATE_DIR cannot"),
        ({}, ("state/worker.lock>",), 1, "PVE_BROKER_STATE_DIR cannot"),
        ({}, ("state/input",), 1, "input in PVE_BROKER_STATE_DIR cannot"),
        ({}, ("state/reports>",), 1, "reports in PVE_BROKER_STATE_DIR cannot"),
    ],
)
def test_the_start_and_the_check_refuse_the_same(
    options, changed, parts, status, named, pair, tmp_path: Path, monkeypatch, capsys
) -> None:
    _state(tmp_path, *parts)
    _configure(tmp_path, monkeypatch, pair, changed)
    assert main(options) == status
    output = capsys.readouterr()
    assert output.err.startswith(f"privilege-broker-worker: {named}")
    assert output.err.count("\n") == 1
    assert output.out == ""
    assert "synthetic" not in output.err
    assert str(tmp_path) not in output.err


def _denies_access(tmp_path: Path) -> bool:
    (tmp_path / "probe").mkdir(mode=0o500)
    return not os.access(tmp_path / "probe", os.W_OK)


@_MODES
@pytest.mark.parametrize(
    ("parts", "path", "mode", "status"),
    [
        (("closed/",), "closed", 0o500, 1),
        (("state/",), "state", 0o500, 1),
        (("state/worker.lock",), "state/worker.lock", 0o400, 1),
        (("state/worker.lock",), "state", 0o500, 1),
        # Complete, so the start creates nothing and a read-only directory is enough.
        (("state/worker.lock", "state/input/", "state/results/", "state/keys/", "state/reports/"), "state", 0o500, 0),
    ],
)
def test_the_start_and_the_check_need_the_same_permissions(
    options, parts, path, mode, status, pair, tmp_path: Path, monkeypatch
) -> None:
    if not _denies_access(tmp_path):
        pytest.skip("this account ignores file permissions")
    _state(tmp_path, *parts)
    changed = {"PVE_BROKER_STATE_DIR": "{}/closed/state"} if path == "closed" else {}
    _configure(tmp_path, monkeypatch, pair, changed)
    (tmp_path / path).chmod(mode)
    try:
        assert main(options) == status
    finally:
        (tmp_path / path).chmod(0o700)


@pytest.mark.parametrize(
    "parts",
    [(), ("state/",), ("state/worker.lock", "state/input/")],
    ids=["no-directory", "empty-directory", "partial"],
)
def test_the_check_creates_nothing_and_contacts_nobody(parts, pair, tmp_path: Path, monkeypatch, capsys) -> None:
    _state(tmp_path, *parts)
    _configure(tmp_path, monkeypatch, pair, {"PVE_BROKER_STATE_DIR": "{}/state"})

    def contact(*args: object, **kwargs: object) -> None:
        pytest.fail("the check contacted something or took the lock")

    for owner, name in ((socket, "socket"), (socket, "getaddrinfo"), (subprocess, "Popen"), (os, "system")):
        monkeypatch.setattr(owner, name, contact)
    monkeypatch.setattr(worker_command.fcntl, "flock", contact)
    monkeypatch.setattr(worker_command, "run", contact)
    before = _snapshot(tmp_path)

    assert main(["--check"]) == 0

    assert _snapshot(tmp_path) == before
    assert capsys.readouterr() == ("privilege-broker-worker: check passed\n", "")


def test_the_check_passes_while_a_worker_holds_the_state(pair, tmp_path: Path, monkeypatch) -> None:
    _configure(tmp_path, monkeypatch, pair, {})
    with exclusive_state(tmp_path / "state"):
        before = _snapshot(tmp_path)
        assert main(["--check"]) == 0
        assert _snapshot(tmp_path) == before


# The real command and its real ssh runner, with a broker that approves every request.
_COMMAND = """
import signal
import sys
from privilege_broker.pve import worker_command

class Broker:
    def request(self, method, path, payload=None, **options):
        if path.endswith("/lease"):
            return {"lease_id": "lease-1", "signature": "AAAA"}
        if path.endswith("/certificate"):
            return {"certificate": "synthetic"}
        return {"status": "approved"}

worker_command._open_client = lambda config: Broker()
# A background job of a shell ignores SIGINT, and its children inherit that.
signal.signal(signal.SIGINT, signal.default_int_handler)
sys.exit(worker_command.main([]))
"""
_SSH = """#!/bin/sh
echo call >> "$0.calls"
sleep 1
printf '{"exit_code": 0, "stdout": "", "stderr": "", "lease_id": "lease-1"}'
"""


@contextmanager
def _running_command(tmp_path: Path) -> Iterator[subprocess.Popen[str]]:
    (tmp_path / "ssh").write_text(_SSH)
    (tmp_path / "ssh").chmod(0o700)
    (tmp_path / "known_hosts").touch()
    environment = {
        **_example_environment(),
        "PATH": f"{tmp_path}:/usr/bin:/bin",
        "PVE_BROKER_STATE_DIR": str(tmp_path / "state"),
        "PVE_WORKER_SSH_TARGETS": "pve-ai-ops@node-a.example.test",
        "PVE_WORKER_KNOWN_HOSTS": str(tmp_path / "known_hosts"),
        "PVE_WORKER_POLL_INTERVAL": "30",
    }
    command = [sys.executable, "-I", "-c", _COMMAND]
    with subprocess.Popen(command, env=environment, stderr=subprocess.PIPE, text=True) as process:
        try:
            assert "polling every" in process.stderr.readline()
            yield process
        finally:
            process.kill()


@pytest.mark.parametrize(("number", "status"), [(signal.SIGTERM, 0), (signal.SIGINT, 130)])
def test_a_signal_ends_an_idle_worker_at_once(number: int, status: int, tmp_path: Path) -> None:
    with _running_command(tmp_path) as process:
        time.sleep(0.2)  # the first poll finds nothing; the worker then sleeps
        process.send_signal(number)
        assert process.wait(timeout=5) == status


def test_sigterm_during_an_operation_stores_its_result_and_starts_no_other(tmp_path: Path) -> None:
    inputs = tmp_path / "state" / "input"
    inputs.mkdir(parents=True)
    (tmp_path / "state" / "keys").mkdir()
    for number in (1, 2):
        request = {"action": "ct.start", "ct_id": 9001, "public_key": "synthetic", "key_id": str(number) * 32}
        (inputs / f"req-{number}.json").write_text(json.dumps(request))

    with _running_command(tmp_path) as process:
        deadline = time.monotonic() + 5
        while not (tmp_path / "ssh.calls").exists():
            assert time.monotonic() < deadline
            time.sleep(0.02)
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=5) == 0

    (result,) = (tmp_path / "state" / "results").iterdir()
    assert json.loads(result.read_text())["status"] == "succeeded"
    assert (tmp_path / "ssh.calls").read_text() == "call\n"
    (pending,) = inputs.iterdir()
    assert pending.stem != result.stem

"""The worker command: environment mapping, refusal to start and the state lock.

No test starts the poll loop against a broker or opens a socket.
"""

from __future__ import annotations

import configparser
import subprocess
import sys
from pathlib import Path

import pytest

from privilege_broker.pve import worker_command
from privilege_broker.pve.environment import ConfigurationError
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
    monkeypatch.setattr(worker_command, "run", lambda client, config: started.append(config.state_dir))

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

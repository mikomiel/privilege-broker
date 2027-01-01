"""``privilege-broker-state check-config`` refuses what the start refuses, and changes nothing."""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import tomllib
from pathlib import Path

import pytest
from test_unifi import proposal

from privilege_broker.pve import service
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.state_command import main
from privilege_broker.unifi import UniFiPolicy

SECRET = "synthetic-secret"


@pytest.fixture
def settings(tmp_path, monkeypatch) -> Path:
    """A complete environment, in which no database and no connection can be opened."""
    for name in list(os.environ):
        if name.startswith(("PVE_BROKER_", "UNIFI_BROKER_")):
            monkeypatch.delenv(name)
    (tmp_path / "lease.pem").write_bytes(LeaseSigner.generate().to_pem())
    (tmp_path / "lease.pem").chmod(0o600)
    policy = {"version": 2, "grants": {"ct.start": [9002]}, "snapshot_retention_days": 7}
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    for name, value in {
        "DATABASE": str(tmp_path / "state" / "broker.sqlite3"),
        "LEASE_KEY_PATH": str(tmp_path / "lease.pem"),
        "POLICY_FILE": str(tmp_path / "policy.json"),
        "RP_ID": "broker.example.test",
        "ORIGIN": "https://broker.example.test",
    }.items():
        monkeypatch.setenv(f"PVE_BROKER_{name}", value)

    def refuse(*_, **__) -> None:
        raise AssertionError("check-config opened a database or a connection")

    monkeypatch.setattr(sqlite3, "connect", refuse)
    monkeypatch.setattr(socket, "socket", refuse)
    return tmp_path


def test_valid_settings(settings, capsys) -> None:
    before = sorted(settings.iterdir())
    assert main(["check-config"]) == 0
    assert capsys.readouterr() == ("the settings are valid\n", "")
    assert sorted(settings.iterdir()) == before


@pytest.mark.parametrize(
    "name",
    [
        "PVE_BROKER_ORIGIN", "PVE_BROKER_RP_ID", "PVE_BROKER_POLICY_FILE", "PVE_BROKER_LEASE_KEY_PATH",
        "PVE_BROKER_CERT_SOURCE", "PVE_BROKER_MTLS_CLIENTS_JSON", "PVE_BROKER_NOTIFY_BACKEND",
        "PVE_BROKER_NOTIFY_WEBHOOK_FILE", "PVE_BROKER_LABELS_FILE", "PVE_BROKER_MONITORING_TOKEN_FILE",
        "PVE_BROKER_OPERATOR_SESSION_TTL_SECONDS", "PVE_BROKER_AUDIT_RETENTION_SECONDS",
        "PVE_BROKER_ADMIN_MANAGEMENT_ENABLED", "UNIFI_BROKER_OPERATOR_PROXY_TOKEN",
    ],
)  # fmt: skip
def test_an_invalid_setting_has_the_message_of_the_start(settings, monkeypatch, capsys, name) -> None:
    if name == "UNIFI_BROKER_OPERATOR_PROXY_TOKEN":  # Missing, not wrong.
        monkeypatch.setenv("UNIFI_BROKER_POLICY_FILE", SECRET)
    else:
        monkeypatch.setenv(name, SECRET)
    assert main(["check-config"]) == 1
    out, err = capsys.readouterr()
    assert out == "" and name in err and SECRET not in err
    with pytest.raises(RuntimeError) as start:
        service.create_broker_app_from_env()
    assert err == f"privilege-broker-state: {start.value}\n"


ENROLLMENT = "PVE_BROKER_ENROLLMENT_KEY"
OPERATOR = "UNIFI_BROKER_OPERATOR_PROXY_TOKEN"


@pytest.fixture
def secrets_needed(settings, monkeypatch) -> Path:
    """Settings that need both secrets. Return the path for the file of a secret."""
    policy = UniFiPolicy(
        requesters={"agent-example": "192.0.2.10"},
        executor="executor-example",
        executor_sources=["192.0.2.12"],
        targets=[proposal()["target"]],
    )
    (settings / "unifi.json").write_text(policy.model_dump_json())
    monkeypatch.setenv("UNIFI_BROKER_POLICY_FILE", str(settings / "unifi.json"))
    monkeypatch.setenv("PVE_BROKER_ENROLLMENT_ENABLED", "true")
    monkeypatch.setenv(ENROLLMENT, "k")
    monkeypatch.setenv(OPERATOR, "t" * 32)
    return settings / "secret-name"


def _use_file(monkeypatch, name: str, path: Path, content: str, mode: int = 0o400) -> None:
    path.write_text(content)
    path.chmod(mode)
    monkeypatch.delenv(name)
    monkeypatch.setenv(f"{name}_FILE", str(path))


def _refused(capsys) -> str:
    """Return the message of the check, which is also the one of the start and shows no secret or path."""
    assert main(["check-config"]) == 1
    out, err = capsys.readouterr()
    with pytest.raises(RuntimeError) as start:
        service.create_broker_app_from_env()
    assert (out, err) == ("", f"privilege-broker-state: {start.value}\n")
    assert SECRET not in err and "secret-name" not in err
    return str(start.value)


@pytest.mark.parametrize(
    ("name", "option"), [(ENROLLMENT, "enrollment_key"), (OPERATOR, "unifi_operator_token")]
)
def test_a_secret_from_a_file(secrets_needed, monkeypatch, capsys, name, option) -> None:
    secret = SECRET + " with a space " + "x" * 32
    _use_file(monkeypatch, name, secrets_needed, secret + "\r\n")
    monkeypatch.setenv(name, "")  # As not set.
    assert main(["check-config"]) == 0
    assert service.read_settings()[1][option] == secret
    # An empty name of a file is as not set too.
    monkeypatch.setenv(f"{name}_FILE", "")
    monkeypatch.setenv(name, "y" * 32)
    assert service.read_settings()[1][option] == "y" * 32


@pytest.mark.parametrize("name", [ENROLLMENT, OPERATOR])
def test_a_secret_file_that_cannot_be_used(secrets_needed, monkeypatch, capsys, name) -> None:
    long = SECRET + "x" * 32
    for content, mode, reason in (
        ("", 0o400, "one line"), (" \n", 0o400, "one line"), (f"{long}\n{long}", 0o400, "one line"),
        (f"{long}\n\n", 0o400, "one line"), (f"{long}\0", 0o400, "one line"), (f"{long}\u00e9", 0o400, "ASCII"),
        (long, 0o440, "group or others"), (long * 100, 0o400, "more than"),
    ):  # fmt: skip
        secrets_needed.unlink(missing_ok=True)
        monkeypatch.setenv(name, "")
        _use_file(monkeypatch, name, secrets_needed, content, mode)
        message = _refused(capsys)
        assert message.startswith(f"{name}_FILE is invalid: ") and reason in message
    secrets_needed.unlink()
    assert _refused(capsys) == f"{name}_FILE is invalid: the file cannot be read (No such file or directory)"


@pytest.mark.parametrize("name", [ENROLLMENT, OPERATOR])
def test_a_secret_and_its_file_exclude_each_other(secrets_needed, monkeypatch, capsys, name) -> None:
    _use_file(monkeypatch, name, secrets_needed, SECRET + "x" * 32)
    monkeypatch.setenv(name, SECRET + "x" * 32)
    assert _refused(capsys) == f"{name} and {name}_FILE are both set: use only one of them"


def test_a_short_operator_token_in_a_file_is_refused(secrets_needed, monkeypatch, capsys) -> None:
    _use_file(monkeypatch, OPERATOR, secrets_needed, SECRET + "\n")
    assert _refused(capsys) == f"{OPERATOR}_FILE must have at least 32 characters"


def test_an_unexpected_error_does_not_show_its_text(settings, monkeypatch, capsys) -> None:
    def fail() -> None:
        raise ValueError(SECRET)

    monkeypatch.setattr(service, "read_settings", fail)
    assert main(["check-config"]) == 1
    assert capsys.readouterr() == ("", "privilege-broker-state: the settings cannot be checked: ValueError\n")


def test_the_installed_command_has_the_check() -> None:
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["scripts"]["privilege-broker-state"] == f"{main.__module__}:main"

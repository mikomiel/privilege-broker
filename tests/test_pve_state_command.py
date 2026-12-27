"""``privilege-broker-state check-config`` refuses what the start refuses, and changes nothing."""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import tomllib
from pathlib import Path

import pytest

from privilege_broker.pve import service
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.state_command import main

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


def test_an_unexpected_error_does_not_show_its_text(settings, monkeypatch, capsys) -> None:
    def fail() -> None:
        raise ValueError(SECRET)

    monkeypatch.setattr(service, "read_settings", fail)
    assert main(["check-config"]) == 1
    assert capsys.readouterr() == ("", "privilege-broker-state: the settings cannot be checked: ValueError\n")


def test_the_installed_command_has_the_check() -> None:
    project = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    assert project["scripts"]["privilege-broker-state"] == f"{main.__module__}:main"

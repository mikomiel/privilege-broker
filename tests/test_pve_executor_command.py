"""The PVE pull executor CLI: ``--version`` and side-effect-free ``--check``."""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_mcp_server import _certificate

from privilege_broker.core.signing import SigningKey
from privilege_broker.core.version import package_version
from privilege_broker.pve import executor_command
from privilege_broker.pve.executor import ExecutionStore

ROOT = Path(__file__).parents[1]
SYNTHETIC_TOKEN = "executor@pve!pull=00000000-0000-0000-0000-000000000000"
POLICY_V3 = {
    "version": 3,
    "denied_targets": {"ct": [7099], "vm": []},
    "mutations": {"ct": {"ct.reboot": [7001]}, "vm": {}},
    "reads": {"ct": {}, "vm": {}, "host_units": []},
    "limits": {
        "snapshot_retention_days": 7, "max_read_lines": 100, "max_read_line_chars": 500,
        "max_diagnostic_bytes": 4096, "max_inventory_bytes": 16384,
        "read_timeout_seconds": 10, "backup_verify_timeout_seconds": 60,
    },
}
POLICY_V2 = {"version": 2, "grants": {"ct.reboot": [7001]}, "snapshot_retention_days": 7}


def _env(tmp_path: Path, *, policy: dict[str, object] = POLICY_V3) -> dict[str, str]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    _certificate(tmp_path, "client", _certificate(tmp_path, "ca"))
    key_path, policy_path, token_path = tmp_path / "lease.pub", tmp_path / "policy.json", tmp_path / "pve.token"
    key_path.write_text(SigningKey.generate().public_key_openssh() + "\n", encoding="utf-8")
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    token_path.write_text(SYNTHETIC_TOKEN + "\n", encoding="utf-8")
    os.chmod(token_path, 0o600)
    return {
        "PVE_EXECUTOR_BROKER_URL": "https://broker.example.test:8443",
        "PVE_EXECUTOR_ID": "pve-node-a.example.test",
        "PVE_EXECUTOR_BROKER_CA_FILE": str(tmp_path / "ca.pem"),
        "PVE_EXECUTOR_BROKER_CERT_FILE": str(tmp_path / "client.pem"),
        "PVE_EXECUTOR_BROKER_KEY_FILE": str(tmp_path / "client.key"),
        "PVE_EXECUTOR_LEASE_PUBLIC_KEY_FILE": str(key_path),
        "PVE_EXECUTOR_POLICY_FILE": str(policy_path),
        "PVE_EXECUTOR_STATE_DB": str(tmp_path / "state" / "executions.sqlite3"),
        "PVE_EXECUTOR_PVE_URL": "https://127.0.0.1:8006/api2/json",
        "PVE_EXECUTOR_PVE_CA_FILE": str(tmp_path / "ca.pem"),
        "PVE_EXECUTOR_PVE_TOKEN_FILE": str(token_path),
        "PVE_EXECUTOR_POLL_INTERVAL": "5",
        "PVE_EXECUTOR_BROKER_TIMEOUT": "15",
        "PVE_EXECUTOR_PVE_TIMEOUT": "30",
    }


def _set_env(monkeypatch: pytest.MonkeyPatch, values: dict[str, str]) -> None:
    for name in list(os.environ):
        if name.startswith("PVE_EXECUTOR_"):
            monkeypatch.delenv(name)
    for name, value in values.items():
        monkeypatch.setenv(name, value)


def _forbid_network(*args: object, **kwargs: object) -> None:
    pytest.fail("check mode must not open a network connection")


def test_version_and_argument_errors(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        executor_command.main(["--version"])
    assert caught.value.code == 0 and capsys.readouterr().out.strip() == package_version()
    for bad_args in (["--unknown"], ["--check", "--once"]):
        with pytest.raises(SystemExit) as caught:
            executor_command.main(bad_args)
        assert caught.value.code == 2


def test_check_passes_without_creating_db_or_using_network(tmp_path: Path, monkeypatch, capsys) -> None:
    values = _env(tmp_path)
    values["PVE_EXECUTOR_CAPABILITIES"] = "ct.lifecycle,ct.snapshot"
    _set_env(monkeypatch, values)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    assert executor_command.main(["--check"]) == 0
    assert capsys.readouterr() == ("privilege-broker-pve-executor: check passed\n", "")
    assert not (tmp_path / "state").exists()
    modes, real_run = [], executor_command._run
    monkeypatch.setattr(executor_command, "_run", lambda config, *, once: modes.append(once))
    assert executor_command.main(["--once"]) == 0 and executor_command.main([]) == 0 and modes == [True, False]
    from privilege_broker.pve.executor_client import NotSentError
    monkeypatch.setattr(executor_command, "_run", real_run)
    monkeypatch.setattr(executor_command, "run_once", lambda **kw: (_ for _ in ()).throw(NotSentError("down")))
    assert executor_command.main(["--once"]) == 1 and "could not be polled" in capsys.readouterr().err


def test_check_accepts_ipv6_loopback_and_existing_wal_db_read_only(tmp_path: Path, monkeypatch) -> None:
    values = _env(tmp_path, policy=POLICY_V2)
    values["PVE_EXECUTOR_PVE_URL"] = "https://[::1]:8006/api2/json"
    db_path = Path(values["PVE_EXECUTOR_STATE_DB"])
    ExecutionStore(db_path).close()
    before = (sorted(p.name for p in db_path.parent.iterdir()), db_path.read_bytes(), db_path.stat().st_mtime_ns)
    _set_env(monkeypatch, values)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    assert executor_command.main(["--check"]) == 0
    after = (sorted(p.name for p in db_path.parent.iterdir()), db_path.read_bytes(), db_path.stat().st_mtime_ns)
    assert after == before


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("PVE_EXECUTOR_PVE_URL", "http://127.0.0.1:8006/api2/json"),
        ("PVE_EXECUTOR_PVE_URL", "https://localhost:8006/api2/json"),
        ("PVE_EXECUTOR_PVE_URL", "https://192.0.2.10:8006/api2/json"),
        ("PVE_EXECUTOR_PVE_URL", "https://127.0.0.1/api2/json"),
        ("PVE_EXECUTOR_PVE_URL", "https://127.0.0.1:0/api2/json"),
        ("PVE_EXECUTOR_PVE_URL", "https://127.0.0.1:8006/api2/json/"),
        ("PVE_EXECUTOR_PVE_URL", "https://user@127.0.0.1:8006/api2/json"),
        ("PVE_EXECUTOR_PVE_URL", "https://127.0.0.1:8006/api2/json?x=1"),
        ("PVE_EXECUTOR_BROKER_URL", "http://broker.example.test:8443"),
        ("PVE_EXECUTOR_BROKER_URL", "https://broker.example.test/path"),
        ("PVE_EXECUTOR_ID", "bad id"),
        ("PVE_EXECUTOR_ID", "pve_node_a"),
        ("PVE_EXECUTOR_CAPABILITIES", "ct.lifecycle\r\nX: 1"),
        ("PVE_EXECUTOR_CAPABILITIES", "ct.typo"),
        ("PVE_EXECUTOR_CAPABILITIES", "vm.lifecycle"),
        ("PVE_EXECUTOR_CAPABILITIES", "vm.snapshot"),
        ("PVE_EXECUTOR_CAPABILITIES", "node.service"),
        ("PVE_EXECUTOR_POLL_INTERVAL", "0"),
        ("PVE_EXECUTOR_BROKER_TIMEOUT", "-1"),
        ("PVE_EXECUTOR_BROKER_TIMEOUT", "nan"),
        ("PVE_EXECUTOR_PVE_TIMEOUT", "inf"),
        ("PVE_EXECUTOR_PVE_TIMEOUT", "true"),
        ("PVE_EXECUTOR_BROKER_URL", ""),
    ],
)
def test_invalid_configuration_is_rejected(tmp_path: Path, monkeypatch, capsys, name: str, value: str) -> None:
    values = _env(tmp_path)
    values[name] = value
    _set_env(monkeypatch, values)
    assert executor_command.main(["--check"]) == 2
    assert name in capsys.readouterr().err


def _group_readable(st: os.stat_result) -> os.stat_result:
    return os.stat_result((stat.S_IFREG | stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP, *st[1:]))


def test_token_mode_symlink_and_content_are_enforced_without_leaking(tmp_path: Path, monkeypatch, capsys) -> None:
    values = _env(tmp_path)
    token_path, link_path, marker = (
        Path(values["PVE_EXECUTOR_PVE_TOKEN_FILE"]), tmp_path / "tok", "INVALID-FORMAT-MARKER"
    )
    real_fstat, target_ino = os.fstat, token_path.stat().st_ino
    _set_env(monkeypatch, values)
    with monkeypatch.context() as mp:
        mp.setattr(os, "fstat", lambda fd: _group_readable(st) if (st := real_fstat(fd)).st_ino == target_ino else st)
        assert executor_command.main(["--check"]) == 1 and "PVE_EXECUTOR_PVE_TOKEN_FILE" in capsys.readouterr().err
    link_path.symlink_to(token_path)
    monkeypatch.setenv("PVE_EXECUTOR_PVE_TOKEN_FILE", str(link_path))
    assert executor_command.main(["--check"]) == 0
    with monkeypatch.context() as mp:
        mp.setattr(os, "fstat", lambda fd: _group_readable(st) if (st := real_fstat(fd)).st_ino == target_ino else st)
        assert executor_command.main(["--check"]) == 1 and "PVE_EXECUTOR_PVE_TOKEN_FILE" in capsys.readouterr().err
    token_path.write_text(marker + "\n", encoding="utf-8")
    monkeypatch.setenv("PVE_EXECUTOR_PVE_TOKEN_FILE", str(token_path))
    err = (executor_command.main(["--check"]), capsys.readouterr().err)
    assert err[0] == 1 and "PVE_EXECUTOR_PVE_TOKEN_FILE" in err[1] and marker not in err[1]


@pytest.mark.parametrize(
    "policy",
    [
        POLICY_V3 | {"limits": POLICY_V3["limits"] | {"max_read_lines": True}},
        POLICY_V3 | {"mutations": {"ct": {"ct.exec": [7001]}, "vm": {}}},
    ],
)
def test_invalid_policy_is_rejected(tmp_path: Path, monkeypatch, capsys, policy: dict[str, object]) -> None:
    _set_env(monkeypatch, _env(tmp_path, policy=policy))
    assert executor_command.main(["--check"]) == 1
    assert "PVE_EXECUTOR_POLICY_FILE" in capsys.readouterr().err


def test_non_ed25519_key_and_bad_state_db_are_rejected(tmp_path: Path, monkeypatch, capsys) -> None:
    values = _env(tmp_path)
    rsa_pub = generate_private_key(65537, 2048).public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    Path(values["PVE_EXECUTOR_LEASE_PUBLIC_KEY_FILE"]).write_bytes(rsa_pub + b"\n")
    _set_env(monkeypatch, values)
    assert executor_command.main(["--check"]) == 1 and "PVE_EXECUTOR_LEASE_PUBLIC_KEY_FILE" in capsys.readouterr().err

    values = _env(tmp_path / "db-cases")
    db_path = Path(values["PVE_EXECUTOR_STATE_DB"])
    ExecutionStore(db_path).close()
    _set_env(monkeypatch, values)
    real_lstat = os.lstat
    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", lambda p: _group_readable(real_lstat(p)) if Path(p) == db_path else real_lstat(p))
        assert executor_command.main(["--check"]) == 1 and "PVE_EXECUTOR_STATE_DB" in capsys.readouterr().err
    real_access = executor_command.require_access
    for suffix in ("-wal", "-shm"):
        sidecar = db_path.with_name(db_path.name + suffix)
        sidecar.write_bytes(b"")
        os.chmod(sidecar, 0o600)

        def _vanish(p: object, mode: int, target: Path = sidecar) -> None:
            if Path(p) == target:
                target.unlink()
                raise PermissionError(13, "denied")
            real_access(p, mode)

        with monkeypatch.context() as mp:
            mp.setattr(executor_command, "require_access", _vanish)
            assert executor_command.main(["--check"]) == 0
            assert capsys.readouterr().out == "privilege-broker-pve-executor: check passed\n"
    db_path.write_bytes(b"not a sqlite database")
    assert executor_command.main(["--check"]) == 1 and "PVE_EXECUTOR_STATE_DB" in capsys.readouterr().err
    link_db = db_path.with_name("link.sqlite3")
    link_db.symlink_to(db_path)
    monkeypatch.setenv("PVE_EXECUTOR_STATE_DB", str(link_db))
    assert executor_command.main(["--check"]) == 1 and "PVE_EXECUTOR_STATE_DB" in capsys.readouterr().err

    import sqlite3
    for fname, pk in (("no-pk.sqlite3", ""), ("comp-pk.sqlite3", ", PRIMARY KEY (request_id, executor)")):
        bad_db = db_path.with_name(fname)
        with sqlite3.connect(bad_db) as conn:
            conn.execute(
                "CREATE TABLE executions (request_id TEXT, arguments_digest TEXT, executor TEXT, "
                f"issued_at INT, expires_at INT, state TEXT, upid TEXT, result_code TEXT, updated_at INT{pk})"
            )
        os.chmod(bad_db, 0o600)
        monkeypatch.setenv("PVE_EXECUTOR_STATE_DB", str(bad_db))
        assert executor_command.main(["--check"]) == 1 and "PVE_EXECUTOR_STATE_DB" in capsys.readouterr().err

def test_executor_command_needs_no_server_package() -> None:
    server = ("fastapi", "pydantic", "slowapi", "starlette", "uvicorn", "webauthn")
    code = (
        f"import sys\n"
        f"class M:\n"
        f"    @staticmethod\n"
        f"    def find_spec(n, p=None, t=None):\n"
        f"        if n in {server!r}: raise ModuleNotFoundError(n, name=n)\n"
        f"sys.meta_path.insert(0, M)\n"
        f"import privilege_broker.pve.executor_command\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30, cwd=ROOT)
    assert result.returncode == 0, result.stderr

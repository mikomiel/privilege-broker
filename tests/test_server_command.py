"""The broker server launcher exits cleanly on SIGTERM without self-signalling."""

from __future__ import annotations

import errno
import importlib
import json
import re
import signal
from pathlib import Path

import pytest
import uvicorn

from privilege_broker.pve import server_command

ROOT = Path(__file__).resolve().parents[1]


def test_sigterm_is_not_reraised_and_restores_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    raised: list[int] = []

    def fail_raise(sig: int) -> None:
        raised.append(sig)
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(signal, "raise_signal", fail_raise)
    server = server_command._BrokerServer(uvicorn.Config(app=lambda *_: None))
    previous = signal.getsignal(signal.SIGTERM)
    with server.capture_signals():
        handler = signal.getsignal(signal.SIGTERM)
        assert callable(handler)
        handler(signal.SIGTERM, None)
    assert server.should_exit is True
    assert raised == []
    assert signal.getsignal(signal.SIGTERM) is previous


def test_sigint_is_still_reraised_after_sigterm(monkeypatch: pytest.MonkeyPatch) -> None:
    raised: list[int] = []
    monkeypatch.setattr(signal, "raise_signal", raised.append)
    server = server_command._BrokerServer(uvicorn.Config(app=lambda *_: None))
    with server.capture_signals():
        handler = signal.getsignal(signal.SIGINT)
        assert callable(handler)
        handler(signal.SIGTERM, None)
        handler(signal.SIGINT, None)
    assert server.should_exit is True
    assert raised == [signal.SIGINT]


def test_startup_failure_propagates_and_restores_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    raised: list[int] = []
    monkeypatch.setattr(signal, "raise_signal", raised.append)
    server = server_command._BrokerServer(uvicorn.Config(app=lambda *_: None))
    previous = signal.getsignal(signal.SIGTERM)
    with pytest.raises(SystemExit) as exc, server.capture_signals():
        handler = signal.getsignal(signal.SIGTERM)
        assert callable(handler)
        handler(signal.SIGTERM, None)
        raise SystemExit(3)
    assert exc.value.code == 3
    assert raised == []
    assert signal.getsignal(signal.SIGTERM) is previous


def test_main_installs_and_restores_broker_server(monkeypatch: pytest.MonkeyPatch) -> None:
    uvicorn_main = importlib.import_module("uvicorn.main")
    original = uvicorn_main.Server
    seen: dict[str, object] = {}

    def fake_main(*, args=None, standalone_mode=True):
        seen["server"] = uvicorn_main.Server
        seen["args"] = args
        seen["standalone_mode"] = standalone_mode
        raise RuntimeError("startup failed")

    monkeypatch.setattr(uvicorn_main, "main", fake_main)
    with pytest.raises(RuntimeError, match="startup failed"):
        server_command.main(["app:factory", "--factory"])
    assert seen == {
        "server": server_command._BrokerServer,
        "args": ["app:factory", "--factory"],
        "standalone_mode": True,
    }
    assert uvicorn_main.Server is original


def test_containerfile_uses_server_command_and_sample_keeps_hardening() -> None:
    containerfile = (ROOT / "Containerfile").read_text(encoding="utf-8")
    (line,) = re.findall(r"^ENTRYPOINT (.+)$", containerfile, re.MULTILINE)
    command = json.loads(line)
    assert command == [
        "python",
        "-m",
        "privilege_broker.pve.server_command",
        "privilege_broker.pve.service:create_broker_app_from_env",
        "--factory",
        "--host",
        "127.0.0.1",
        "--http",
        "h11",
        "--no-proxy-headers",
    ]
    quadlet = (ROOT / "examples" / "updater" / "privilege-broker.container").read_text(encoding="utf-8")
    assert "NoNewPrivileges=true" in quadlet
    assert "DropCapability=all" in quadlet
    assert "ReadOnly=true" in quadlet

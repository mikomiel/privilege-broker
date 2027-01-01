"""The log lines of the service are visible through the entry point of the image."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import threading
import urllib.request
from contextlib import contextmanager
from pathlib import Path

from privilege_broker.pve import service
from privilege_broker.pve.authorization import LeaseSigner

ROOT = Path(__file__).resolve().parents[1]
ENROLLMENT_KEY = "synthetic-enrollment-key"


def _entrypoint() -> list[str]:
    """The command of the image."""
    (line,) = re.findall(r"^ENTRYPOINT (.+)$", (ROOT / "Containerfile").read_text(), re.MULTILINE)
    command = json.loads(line)
    assert command[:3] == ["python", "-m", "privilege_broker.pve.server_command"]
    return [sys.executable, *command[1:]]


def _environment(tmp_path: Path) -> dict[str, str]:
    key_path = tmp_path / "lease.pem"
    key_path.write_bytes(LeaseSigner.generate().to_pem())
    key_path.chmod(0o600)
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({"version": 2, "grants": {"ct.start": [9002]}, "snapshot_retention_days": 7}))
    kept = {k: v for k, v in os.environ.items() if not k.startswith(("PVE_BROKER_", "UNIFI_BROKER_", "UVICORN_"))}
    return kept | {
        # A free port instead of the one of the image.
        "UVICORN_PORT": "0",
        "PVE_BROKER_DATABASE": str(tmp_path / "broker.sqlite3"),
        "PVE_BROKER_LEASE_KEY_PATH": str(key_path),
        "PVE_BROKER_POLICY_FILE": str(policy_path),
        "PVE_BROKER_RP_ID": "broker.example.test",
        "PVE_BROKER_ORIGIN": "https://broker.example.test",
        "PVE_BROKER_ENROLLMENT_KEY": ENROLLMENT_KEY,
    }


def test_the_image_entry_point_shows_each_line_once(tmp_path: Path) -> None:
    process = subprocess.Popen(
        _entrypoint(), cwd=ROOT, env=_environment(tmp_path), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    # A start that hangs must end the test, not block it.
    timer = threading.Timer(60, process.kill)
    timer.start()
    lines = []
    address = None
    try:
        for line in process.stderr:
            lines.append(line)
            if address := re.search(r"running on (http://127\.0\.0\.1:\d+)", line):
                break
        assert address, "".join(lines)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(address[1] + "/health", timeout=10) as reply:
            assert reply.status == 200
        process.terminate()
        out, err = process.communicate(timeout=30)
        assert process.returncode == 0, "".join(lines) + err + out
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
            process.communicate()
    log = "".join(lines) + err + out
    assert re.search(
        r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} INFO privilege_broker\.pve\.service: approval notifications disabled: "
        r"PVE_BROKER_NOTIFY_WEBHOOK_FILE is not set$",
        log,
        re.MULTILINE,
    ), log
    for text in ("approval notifications disabled", "Application startup complete", "GET /health"):
        assert log.count(text) == 1, log
    assert ENROLLMENT_KEY not in log


def test_the_image_entry_point_stops_for_an_unusable_webhook_file(tmp_path: Path) -> None:
    webhook_path = tmp_path / "webhook"
    webhook_path.write_bytes(b"https://notify.example.test/synthetic-secret\xff")
    environment = _environment(tmp_path) | {"PVE_BROKER_NOTIFY_WEBHOOK_FILE": str(webhook_path)}
    result = subprocess.run(_entrypoint(), cwd=ROOT, env=environment, capture_output=True, text=True, timeout=60)
    log = result.stderr + result.stdout
    assert result.returncode != 0
    assert "PVE_BROKER_NOTIFY_WEBHOOK_FILE is invalid: the webhook file cannot be read as UTF-8 text" in log
    assert "synthetic-secret" not in log
    assert str(webhook_path) not in log


@contextmanager
def _package_logger():
    """The logger of the package without the handlers of the test runner."""
    logger = logging.getLogger("privilege_broker")
    handlers, level, propagate = logger.handlers[:], logger.level, logger.propagate
    logger.handlers[:] = []
    logger.propagate = False
    try:
        yield logger
    finally:
        logger.handlers[:] = handlers
        logger.setLevel(level)
        logger.propagate = propagate


def test_a_configured_logger_stays_as_it_is() -> None:
    handler = logging.NullHandler()
    with _package_logger() as logger:
        logger.addHandler(handler)
        logger.setLevel(logging.ERROR)
        service._show_log_lines()
        assert logger.handlers == [handler]
        assert logger.level == logging.ERROR


def test_a_second_app_adds_no_second_handler() -> None:
    with _package_logger() as logger:
        service._show_log_lines()
        service._show_log_lines()
        assert len(logger.handlers) == 1

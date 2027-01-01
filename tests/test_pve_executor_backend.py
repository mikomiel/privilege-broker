"""Unit tests for the API-only loopback PVE backend and ``ExecutionStore.finish``."""

from __future__ import annotations

import json
import os
import ssl
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

import pytest
from test_mcp_server import _certificate

from privilege_broker.pve.executor import _CONFLICTING_REPORTS, ExecutionStore
from privilege_broker.pve.executor_backend import (
    DispatchResult,
    PveApiBackend,
    PveApiError,
    TaskOutcome,
    snapshot_name_for,
)
from privilege_broker.pve.results import CONFLICTING_REPORTS

NODE = "pve-node-a"
REQ_ID = "00000000-0000-4000-8000-000000000001"
SNAP = snapshot_name_for(REQ_ID)
UPID = f"UPID:{NODE}:0001:0002:0003:vzreboot:7001:executor@pve:"
TOKEN = "executor@pve!pull=00000000-0000-0000-0000-000000000000"
NOW = 1_800_000_000


class _Handler(BaseHTTPRequestHandler):
    def _handle(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
        self.server.calls.append((self.command, self.path, body, self.headers.get("Authorization")))
        status, headers, raw = self.server.respond(self.command, self.path, body)
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = do_DELETE = _handle

    def log_message(self, *args: object) -> None:
        pass


def _json(data: object, status: int = 200) -> tuple[int, dict[str, str], bytes]:
    return status, {"Content-Type": "application/json"}, json.dumps({"data": data}).encode("utf-8")


@pytest.fixture
def pve_server(tmp_path: Path):
    _certificate(tmp_path, "server", _certificate(tmp_path, "ca"))
    token_path = tmp_path / "pve.token"
    token_path.write_text(TOKEN + "\n", encoding="utf-8")
    os.chmod(token_path, 0o600)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")
    with ThreadingHTTPServer(("127.0.0.1", 0), _Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.calls, server.dir, server.token_path = [], tmp_path, token_path
        server.respond = lambda m, p, b: _json(UPID)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        yield server
        server.shutdown()
        thread.join()


def _backend(server, **options) -> PveApiBackend:
    return PveApiBackend(
        f"https://127.0.0.1:{server.server_port}/api2/json",
        node=NODE, ca_path=str(server.dir / "ca.pem"), token_path=str(server.token_path),
        timeout=options.pop("timeout", 2.0), poll_interval=options.pop("poll_interval", 0.02), **options,
    )


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ("ct.start", ("POST", f"/api2/json/nodes/{NODE}/lxc/7001/status/start", "")),
        ("ct.stop", ("POST", f"/api2/json/nodes/{NODE}/lxc/7001/status/stop", "")),
        ("ct.reboot", ("POST", f"/api2/json/nodes/{NODE}/lxc/7001/status/reboot", "")),
        ("ct.shutdown", ("POST", f"/api2/json/nodes/{NODE}/lxc/7001/status/shutdown", "")),
        ("ct.snapshot", ("POST", f"/api2/json/nodes/{NODE}/lxc/7001/snapshot", f"snapname={SNAP}")),
    ],
)
def test_dispatch_hits_closed_ct_endpoints(pve_server, monkeypatch, action: str, expected: tuple) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    snap = SNAP if action == "ct.snapshot" else None
    assert _backend(pve_server).dispatch(action, 7001, REQ_ID) == DispatchResult(UPID, snap)
    assert pve_server.calls == [(*expected, f"PVEAPIToken={TOKEN}")]


def test_snapshot_prune_deletes_only_oldest_expired_broker_snapshot(pve_server) -> None:
    rows = [
        {"name": "current"}, {"name": "manual-old", "snaptime": NOW - 99 * 86400},
        {"name": "broker-bbbbbbbbbbbb", "snaptime": NOW - 10 * 86400},
        {"name": "broker-aaaaaaaaaaaa", "snaptime": str(NOW - 12 * 86400)},
        {"name": "broker-cccccccccccc", "snaptime": NOW - 2 * 86400},
    ]
    pve_server.respond = lambda m, p, b: _json(rows) if m == "GET" else _json(UPID)
    backend = _backend(pve_server)
    got = backend.dispatch("ct.snapshot_prune", 7001, REQ_ID, retention_days=7, now=NOW)
    assert got == DispatchResult(UPID, "broker-aaaaaaaaaaaa", 1)
    assert [(m, p) for m, p, _, _ in pve_server.calls] == [
        ("GET", f"/api2/json/nodes/{NODE}/lxc/7001/snapshot"),
        ("DELETE", f"/api2/json/nodes/{NODE}/lxc/7001/snapshot/broker-aaaaaaaaaaaa"),
    ]
    pve_server.calls.clear()
    pve_server.respond = lambda m, p, b: _json([{"name": "manual-old", "snaptime": NOW - 99 * 86400}])
    assert backend.dispatch("ct.snapshot_prune", 7001, REQ_ID, retention_days=7, now=NOW) is None
    assert len(pve_server.calls) == 1
    for bad_stamp in ("bad", None):
        bad_rows = [{"name": "broker-aaaaaaaaaaaa", "snaptime": bad_stamp}]
        pve_server.respond = lambda m, p, b, r=bad_rows: _json(r)
        with pytest.raises(PveApiError):
            backend.dispatch("ct.snapshot_prune", 7001, REQ_ID, retention_days=7, now=NOW)


def test_is_local_checks_ct_and_raises_on_probe_error(pve_server) -> None:
    backend = _backend(pve_server)
    for good in ([{"vmid": 7001}], [{"vmid": "7001"}]):
        pve_server.respond = lambda m, p, b, g=good: _json(g)
        assert backend.is_local(NODE, "ct", 7001) is True
        assert not backend.is_local(NODE, "ct", 7002) and not backend.is_local(NODE, "vm", 7001)
        assert not backend.is_local("other-node", "ct", 7001)
    for reply in (
        (200, {}, b'{"data":[{"vmid":7001}],"data":[]}'),
        _json([{"vmid": "abc"}]),
        _json([{"vmid": 0}]),
        _json([{"vmid": True}]),
        _json({"error": "nope"}, 500),
    ):
        pve_server.respond = lambda m, p, b, r=reply: r
        with pytest.raises(PveApiError):
            backend.is_local(NODE, "ct", 7001)


def test_refuses_redirects_bad_token_mode_and_bad_upid(pve_server, monkeypatch) -> None:
    backend = _backend(pve_server)
    pve_server.respond = lambda m, p, b: (302, {"Location": "/other"}, b"")
    with pytest.raises(PveApiError):
        backend.dispatch("ct.start", 7001, REQ_ID)
    assert len(pve_server.calls) == 1
    for bad_upid in ("", "not-a-upid", 123):
        pve_server.respond = lambda m, p, b, val=bad_upid: _json(val)
        with pytest.raises(PveApiError):
            backend.dispatch("ct.start", 7001, REQ_ID)
    pve_server.calls.clear()
    real_fstat, target_ino = os.fstat, pve_server.token_path.stat().st_ino
    mode = stat.S_IFREG | stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP
    def _group_readable(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        return os.stat_result((mode, *st[1:])) if st.st_ino == target_ino else st

    with monkeypatch.context() as mp:
        mp.setattr(os, "fstat", _group_readable)
        with pytest.raises(PveApiError):
            backend.dispatch("ct.start", 7001, REQ_ID)
    assert pve_server.calls == []


def test_poll_reconcile_and_read_back(pve_server) -> None:
    backend, quoted = _backend(pve_server, poll_interval=0.05), quote(UPID, safe="")
    pve_server.respond = lambda m, p, b: _json({"status": "running"})
    assert backend.poll_task(UPID, time.monotonic() + 0.3) == TaskOutcome("UNCERTAIN", "TASK_TIMEOUT")
    assert backend.reconcile_task(UPID, action="ct.start") == TaskOutcome("UNCERTAIN", "TASK_STILL_RUNNING")
    assert all(m == "GET" and f"/tasks/{quoted}/status" in p for m, p, _, _ in pve_server.calls)
    pve_server.respond = lambda m, p, b: _json({"status": "stopped", "exitstatus": "OK"})
    assert backend.reconcile_task(UPID, action="ct.start") == TaskOutcome("SUCCEEDED", "TASK_OK")
    assert backend.reconcile_task(UPID, action="ct.snapshot_prune") == TaskOutcome(
        "UNCERTAIN", "PRUNE_RECOVERY_UNKNOWN"
    )
    assert backend.reconcile_task(UPID, action="ct.snapshot_prune", remaining_expired=1) == TaskOutcome(
        "SUCCEEDED", "PRUNED_PARTIAL"
    )
    assert backend.reconcile_task(UPID, action="ct.snapshot_prune", remaining_expired=0) == TaskOutcome(
        "SUCCEEDED", "TASK_OK"
    )
    with pytest.raises(ValueError):
        backend.reconcile_task(UPID, action="ct.exec")
    assert backend.poll_task(UPID, time.monotonic() + 1.0, remaining_expired=1) == TaskOutcome(
        "SUCCEEDED", "PRUNED_PARTIAL"
    )
    pve_server.respond = lambda m, p, b: _json({"status": "stopped", "exitstatus": "command failed"})
    assert backend.reconcile_task(UPID, action="ct.start") == TaskOutcome("FAILED", "TASK_FAILED")
    pve_server.respond = lambda m, p, b: _json({"status": "stopped", "exitstatus": None})
    assert backend.reconcile_task(UPID, action="ct.start") == TaskOutcome("UNCERTAIN", "TASK_STATUS_UNKNOWN")
    pve_server.respond = lambda m, p, b: _json({"status": "running"})
    assert backend.read_back("ct.start", 7001) is True and backend.read_back("ct.stop", 7001) is False
    pve_server.respond = lambda m, p, b: _json([{"name": SNAP}])
    assert backend.read_back("ct.snapshot", 7001, snapshot_name=SNAP) is True
    assert backend.read_back("ct.snapshot_prune", 7001) is False
    assert backend.read_back("ct.snapshot_prune", 7001, snapshot_name=SNAP) is False
    other = snapshot_name_for("11111111-1111-4000-8000-000000000002")
    assert backend.read_back("ct.snapshot_prune", 7001, snapshot_name=other) is True
    for bad_rows in ([{}], [{"name": None}], [{"name": ""}]):
        pve_server.respond = lambda m, p, b, r=bad_rows: _json(r)
        assert backend.read_back("ct.snapshot_prune", 7001, snapshot_name=other) is False


def test_execution_store_rejects_conflicting_reports_and_url_validation(tmp_path: Path) -> None:
    assert _CONFLICTING_REPORTS == CONFLICTING_REPORTS
    with ExecutionStore(tmp_path / "state" / "exec.sqlite3") as store:
        with pytest.raises(ValueError, match="result state or code"):
            store.finish(REQ_ID, "UNCERTAIN", CONFLICTING_REPORTS, NOW)
    for bad in (
        "http://127.0.0.1:8006/api2/json",
        "https://localhost:8006/api2/json",
        "https://192.0.2.1:8006/api2/json",
    ):
        with pytest.raises(ValueError):
            PveApiBackend(bad, node=NODE, ca_path="a", token_path="b")
    with pytest.raises(ValueError):
        PveApiBackend("https://127.0.0.1:8006/api2/json", node=NODE, ca_path="a", token_path="b", timeout=True)

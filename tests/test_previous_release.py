"""The version rule: the service of this source tree works with the previous minor release.

docs/upgrading.md "Supported versions of the components" has the rule. Set
PRIVILEGE_BROKER_PREVIOUS to a directory that scripts/previous_release.py filled;
without the variable the end-to-end test is skipped. With it, missing files fail.

Published parts: the MCP server, the bridge command, the worker command and the
dispatcher. From this tree: the service, over mTLS through a small forwarder.
Substituted: SSH is a script that starts the dispatcher, and ``pct`` is synthetic.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import shlex
import subprocess
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_e2e_lifecycle import CT_ID, _approve, _pct_calls, _result, _status, environment  # noqa: F401
from test_mcp_server import Broker, call_tool

ROOT = Path(__file__).resolve().parents[1]
PREVIOUS = os.environ.get("PRIVILEGE_BROKER_PREVIOUS")

_SPEC = importlib.util.spec_from_file_location("previous_release", ROOT / "scripts" / "previous_release.py")
previous_release = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(previous_release)


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("0.12.0", "0.11.2"),
        ("0.12.1", "0.11.2"),
        # A release pull request: the new version and its changelog section exist, its files do not.
        ("0.13.0", "0.12.0"),
        ("1.0.0", "0.12.0"),
    ],
)
def test_the_previous_release_is_the_last_patch_of_the_earlier_minor(version: str, expected: str) -> None:
    released = [version, "0.12.0", "0.11.0", "0.11.2", "0.11.1", "0.10.0"]
    changelog = "".join(f"## [{found}](https://example.test) (2026-01-01)\n" for found in released)
    assert previous_release.previous_release(version, changelog) == expected


def test_the_changelog_of_this_tree_names_a_previous_release() -> None:
    assert previous_release.expected_release()


class _Forward(http.server.BaseHTTPRequestHandler):
    """Gives each call of an agent to the service of this tree and records the version headers."""

    def _forward(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        skipped = {"host", "content-length", "connection", "accept-encoding"}
        headers = {name: value for name, value in self.headers.items() if name.lower() not in skipped}
        reply = self.server.service.request(self.command, self.path, content=body, headers=headers)
        self.server.versions.append((self.headers["Component-Version"], self.headers["Mcp-Server-Version"]))
        self.send_response(reply.status_code)
        self.send_header("Content-Type", reply.headers.get("content-type", "application/json"))
        self.send_header("Content-Length", str(len(reply.content)))
        self.end_headers()
        self.wfile.write(reply.content)

    do_GET = do_POST = _forward

    def log_message(self, *_arguments: object) -> None:
        pass


@pytest.fixture
def frontend(environment, tmp_path: Path):  # noqa: F811
    server = Broker(tmp_path)  # its certificates and its client certificate check
    server.RequestHandlerClass = _Forward
    server.service = TestClient(environment["client"].app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.mark.skipif(PREVIOUS is None, reason="PRIVILEGE_BROKER_PREVIOUS names no downloaded previous release")
def test_the_components_of_the_previous_release_work_with_this_service(
    environment, frontend, tmp_path: Path  # noqa: F811
) -> None:
    release = previous_release.expected_release()
    directory = Path(PREVIOUS).resolve()
    programs = directory / "venv" / "bin"
    server = directory / "privilege-broker-mcp"
    for file in (programs / "privilege-broker-bridge", programs / "privilege-broker-worker",
                 programs / "privilege-broker-dispatcher", server):
        assert file.is_file(), f"{file} is missing"

    # A new environment: the old programs must not import anything of this tree.
    path = tmp_path / "bin"
    path.mkdir()
    base = {"PATH": f"{path}:/usr/bin:/bin", "HOME": str(tmp_path)}
    ask = "from importlib.metadata import version; print(version('privilege-broker'))"
    installed = subprocess.run(
        [programs / "python", "-I", "-c", ask],
        env=base, capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert installed == release

    dispatch = environment["dispatch"]
    dispatcher = shlex.join(
        [
            str(programs / "privilege-broker-dispatcher"),
            "--policy", str(dispatch.policy_path),
            "--lease-public-key", str(dispatch.lease_public_key_path),
            "--claim-db", str(dispatch.claim_db_path),
            "--lxc-conf-dir", str(dispatch.lxc_conf_dir),
            "--sudo-path", dispatch.sudo_path,
            "--pct-path", dispatch.pct_path,
        ]
    )
    ssh = path / "ssh"
    ssh.write_text(
        f"#!/bin/sh\nexport FAKE_PCT_LOG={shlex.quote(str(environment['log']))}\nexec {dispatcher}\n",
        encoding="utf-8",
    )
    ssh.chmod(0o755)
    state = environment["state"]
    known_hosts = tmp_path / "known_hosts"
    known_hosts.touch()
    agent = base | {
        "PVE_BROKER_URL": f"https://127.0.0.1:{frontend.server_port}",
        "PVE_BROKER_MTLS_CERT_PATH": str(tmp_path / "client.pem"),
        "PVE_BROKER_MTLS_KEY_PATH": str(tmp_path / "client.key"),
        "PVE_BROKER_TLS_CA_PATH": str(tmp_path / "ca.pem"),
        "PVE_BROKER_STATE_DIR": str(state),
    }
    bridge = agent | {
        "PVE_MCP_COMMAND": json.dumps([str(programs / "privilege-broker-bridge")]),
        "PVE_BROKER_PUBLIC_URL": "https://broker.example.test/",
        "PVE_BRIDGE_REQUESTER": "agent-demo",
    }
    worker = agent | {
        "PVE_WORKER_SSH_TARGETS": "ops@node-a.example.test",
        "PVE_WORKER_SSH_PORT": "22",
        "PVE_WORKER_KNOWN_HOSTS": str(known_hosts),
        "PVE_WORKER_POLL_INTERVAL": "0.2",
    }

    create = {"action": "ct.start", "ct_id": CT_ID, "reason": "synthetic version rule"}
    failed, text = call_tool(str(server), bridge, "pve_mutation_request", create)
    assert not failed, text
    request_id = json.loads(text)["request_id"]
    _approve(environment, request_id)

    log = tmp_path / "worker.log"
    with log.open("w", encoding="utf-8") as output:
        process = subprocess.Popen([programs / "privilege-broker-worker"], env=worker, stderr=output)
        try:
            deadline = time.monotonic() + 60
            # The report of the worker is the last step of the request, also after a failure.
            while _status(environment, request_id).get("execution_report") is None:
                assert process.poll() is None and time.monotonic() < deadline, log.read_text(encoding="utf-8")
                time.sleep(0.2)
        finally:
            process.terminate()
            process.wait(timeout=30)

    assert _result(environment, request_id)["status"] == "succeeded", log.read_text(encoding="utf-8")
    assert _status(environment, request_id)["execution_state"] == "succeeded"
    assert _pct_calls(environment["log"]) == [["start", str(CT_ID)]]
    failed, text = call_tool(str(server), bridge, "pve_mutation_status", {"request_id": request_id})
    assert not failed and json.loads(text)["status"] == "succeeded", text
    # The calls came over the frontend. A release that reports its version reports this one.
    components, servers = zip(*frontend.versions, strict=True)
    assert set(components) <= {None, f"bridge/{release}", f"worker/{release}"}
    assert set(servers) <= {None, release}

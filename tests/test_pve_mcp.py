"""Synthetic tests for the MCP server; no broker, network or real client is used."""

import asyncio
import json
from pathlib import Path
from typing import get_args

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from privilege_broker.pve import mcp_command
from privilege_broker.pve.bridge import ApprovalBridge, BridgeConfig
from privilege_broker.pve.client import BrokerHTTPError, BrokerUnavailable
from privilege_broker.pve.common import TYPED_ACTIONS
from privilege_broker.pve.environment import ConfigurationError

REQUEST_ID = "6f1d2c3a-4b5a-4c6d-8e9f-0a1b2c3d4e5f"
CREATED = {"request_id": REQUEST_ID, "status": "pending", "expires_at": 1_800_000_000}
ARGUMENTS = {"action": "ct.start", "ct_id": 7001, "reason": "Synthetic"}
TOKEN = "synthetic-" + "t" * 32
AUTHORIZED = {"Authorization": f"Bearer {TOKEN}"}
PORT = 8765


class Client:
    """Records each call and returns or raises one scripted outcome."""

    def __init__(self, outcome: object = CREATED) -> None:
        self.outcome = outcome
        self.payloads: list[dict] = []

    def request(self, method: str, path: str, payload: dict) -> object:
        self.payloads.append(payload)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def _server(tmp_path: Path, client: Client):
    bridge = ApprovalBridge(BridgeConfig(tmp_path, "https://broker.example.test", "example-agent"))
    return mcp_command.build_server(bridge, client)


def _call(tmp_path: Path, client: Client, name: str = "pve_mutation_request", arguments: dict = ARGUMENTS):
    return asyncio.run(_server(tmp_path, client).call_tool(name, arguments))


def _refusal(tmp_path: Path, client: Client, **call) -> str:
    with pytest.raises(ToolError) as caught:
        _call(tmp_path, client, **call)
    return str(caught.value)


def test_only_the_two_tools_exist(tmp_path: Path) -> None:
    tools = asyncio.run(_server(tmp_path, Client()).list_tools())
    assert {tool.name for tool in tools} == {"pve_mutation_request", "pve_mutation_status"}
    assert set(get_args(mcp_command.Action)) == TYPED_ACTIONS


def test_request_returns_the_approval_url_and_the_configured_requester(tmp_path: Path) -> None:
    client = Client()
    result = _call(tmp_path, client, arguments={**ARGUMENTS, "requester": "somebody-else"})
    document = json.loads(result.content[0].text)
    assert document["status"] == "pending"
    assert document["approval_url"] == f"https://broker.example.test/v1/broker/requests/{REQUEST_ID}/approval"
    assert [payload["requester"] for payload in client.payloads] == ["example-agent"]
    status = _call(tmp_path, client, "pve_mutation_status", {"request_id": REQUEST_ID})
    assert json.loads(status.content[0].text) == {"status": "pending"}


@pytest.mark.parametrize("ct_id", [0, True, "7001", 7001.5])
def test_an_inexact_container_id_never_reaches_the_broker(tmp_path: Path, ct_id: object) -> None:
    client = Client()
    _refusal(tmp_path, client, arguments={**ARGUMENTS, "ct_id": ct_id})
    assert client.payloads == []


@pytest.mark.parametrize(
    "outcome",
    [
        BrokerHTTPError(403, "broker HTTP 403: not granted"),
        BrokerUnavailable("broker HTTP 429: too many pending requests", 429),
    ],
)
def test_a_refusal_keeps_its_reason_and_leaves_no_state(tmp_path: Path, outcome: Exception) -> None:
    client = Client(outcome)
    message = _refusal(tmp_path, client)
    assert len(client.payloads) == 1
    # Only a reached limit is shared with other agents and ends by waiting.
    limit = getattr(outcome, "status", None) == 429
    assert ("share the limit" in message) is limit
    assert ("Do not retry now" in message) is limit
    assert str(outcome) in message
    assert "unknown" not in message
    assert [path for path in tmp_path.rglob("*") if path.is_file()] == []


@pytest.mark.parametrize(
    "outcome",
    [
        BrokerUnavailable("broker unavailable: TimeoutError"),
        BrokerUnavailable("broker HTTP 503: private-detail", 503),
        BrokerHTTPError(500, "broker HTTP 500: private-detail"),
        RuntimeError("private-detail"),
        OSError("private-detail"),
        {},
    ],
)
def test_an_uncertain_outcome_forbids_a_repeat_and_is_sent_once(tmp_path: Path, outcome: object) -> None:
    client = Client(outcome)
    message = _refusal(tmp_path, client)
    assert "Do not repeat the call" in message
    assert "private-detail" not in message
    assert len(client.payloads) == 1


def test_status_masks_a_damaged_result(tmp_path: Path) -> None:
    (tmp_path / "results").mkdir()
    (tmp_path / "results" / f"{REQUEST_ID}.json").write_text("private-detail")
    call = {"name": "pve_mutation_status", "arguments": {"request_id": REQUEST_ID}}
    assert _refusal(tmp_path, Client(), **call).endswith("Error executing tool pve_mutation_status")
    call["arguments"] = {"request_id": "../x"}
    assert "canonical UUID" in _refusal(tmp_path, Client(), **call)


def _post(
    tmp_path: Path, client: Client, headers: dict[str, str], base: str = f"http://127.0.0.1:{PORT}"
) -> httpx.Response:
    app = mcp_command.http_app(_server(tmp_path, client), TOKEN.encode(), "127.0.0.1", PORT)
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "pve_mutation_request", "arguments": ARGUMENTS},
    }

    async def send() -> httpx.Response:
        async with app._app.router.lifespan_context(app._app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=base) as http:
                accept = {"Accept": "application/json, text/event-stream"}
                return await http.post("/mcp", json=message, headers={**accept, **headers})

    return asyncio.run(send())


def test_http_call_with_the_token_runs_the_tool(tmp_path: Path) -> None:
    client = Client()
    response = _post(tmp_path, client, AUTHORIZED)
    assert response.status_code == 200
    assert REQUEST_ID in response.text
    assert len(client.payloads) == 1


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({}, 401),
        ({"Authorization": f"Bearer {TOKEN}x"}, 401),
        ({"Authorization": TOKEN}, 401),
        ({**AUTHORIZED, "Host": "broker.example.test"}, 421),
        ({**AUTHORIZED, "Origin": "https://page.example.test"}, 403),
        ({**AUTHORIZED, "Origin": f"http://127.0.0.1:{PORT}"}, 403),
    ],
)
def test_http_refuses_before_a_tool_runs(tmp_path: Path, headers: dict[str, str], status: int) -> None:
    client = Client()
    assert _post(tmp_path, client, headers).status_code == status
    assert client.payloads == []


def test_token_file_must_be_private_and_long_enough(tmp_path: Path) -> None:
    path = tmp_path / "token"
    path.write_text(TOKEN + "\n")
    path.chmod(0o600)
    assert mcp_command.read_token(str(path)) == TOKEN.encode()
    link = tmp_path / "link"
    link.symlink_to(path)
    for bad in (link, tmp_path, tmp_path / "absent"):
        with pytest.raises(ConfigurationError):
            mcp_command.read_token(str(bad))
    for content, mode in ((TOKEN, 0o640), (TOKEN, 0o604), ("", 0o600), ("short", 0o600), (f"{TOKEN} x", 0o600)):
        path.write_text(content)
        path.chmod(mode)
        with pytest.raises(ConfigurationError) as caught:
            mcp_command.read_token(str(path))
        assert TOKEN not in str(caught.value)


def _environ(tmp_path: Path, **changes: str) -> dict[str, str]:
    token = tmp_path / "token"
    token.write_text(TOKEN)
    token.chmod(0o600)
    return {
        "PVE_BROKER_URL": "https://broker.example.test",
        "PVE_BROKER_PUBLIC_URL": "https://broker.example.test",
        "PVE_BROKER_MTLS_CERT_PATH": "/unused/client.pem",
        "PVE_BROKER_MTLS_KEY_PATH": "/unused/client.key",
        "PVE_BROKER_STATE_DIR": str(tmp_path / "state"),
        "PVE_MCP_REQUESTER": "example-agent",
        "PVE_MCP_PORT": str(PORT),
        "PVE_MCP_TOKEN_FILE": str(token),
        **changes,
    }


@pytest.fixture
def started(monkeypatch) -> list[dict]:
    calls: list[dict] = []
    monkeypatch.setattr(mcp_command.uvicorn, "run", lambda app, **options: calls.append(options))
    monkeypatch.setattr(mcp_command, "BrokerClient", lambda config: Client())
    return calls


def test_command_serves_only_on_loopback(tmp_path: Path, monkeypatch, capsys, started) -> None:
    for name, value in _environ(tmp_path).items():
        monkeypatch.setenv(name, value)
    assert mcp_command.main(["http"]) == 0
    assert [(call["host"], call["port"]) for call in started] == [("127.0.0.1", PORT)]
    for address in ("0.0.0.0", "::", "192.0.2.10", "broker.example.test"):
        monkeypatch.setenv("PVE_MCP_ADDRESS", address)
        assert mcp_command.main(["http"]) == 2
        assert "PVE_MCP_ADDRESS" in capsys.readouterr().err
    assert len(started) == 1


def test_command_names_missing_settings(monkeypatch, capsys, started) -> None:
    for name in ("PVE_MCP_TOKEN_FILE", "PVE_MCP_PORT", "PVE_BROKER_PUBLIC_URL"):
        monkeypatch.delenv(name, raising=False)
    assert mcp_command.main(["http"]) == 2
    error = capsys.readouterr().err
    assert all(name in error for name in ("PVE_MCP_TOKEN_FILE", "PVE_MCP_PORT", "PVE_BROKER_PUBLIC_URL"))
    assert started == []


def test_sample_environment_is_complete(started) -> None:
    lines = (Path(__file__).parents[1] / "examples/mcp/mcp.env").read_text().splitlines()
    environ = dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))
    # Every setting is accepted; only the example token file does not exist.
    with pytest.raises(ConfigurationError, match="PVE_MCP_TOKEN_FILE cannot be opened"):
        mcp_command._serve("http", environ)

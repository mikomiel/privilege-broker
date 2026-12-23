"""MCP server for the approval bridge; needs the ``mcp`` extra.

One loopback HTTP instance serves every agent session of a host, or one client
starts the command over stdio. The server only requests and reports. A client
that accepts a tool call has not approved anything: approval is a passkey
assertion at the broker.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import logging
import os
import stat
import sys
from collections.abc import Callable, Mapping
from typing import Annotated, Any, Literal

import uvicorn
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import Field

from .bridge import ApprovalBridge, BridgeConfig, BrokerReplyError
from .client import BrokerClient, BrokerHTTPError, BrokerUnavailable
from .environment import ConfigurationError, Environment, absolute_path, client_config, https_url, port_number

logger = logging.getLogger(__name__)

_MIN_TOKEN_LENGTH = 32
_MAX_TOKEN_LENGTH = 512
_MAX_BODY_BYTES = 64 * 1024

INSTRUCTIONS = """\
Request a typed Proxmox VE container operation that a human operator approves with a passkey.
Give the approval_url to the operator, then poll pve_mutation_status. Accepting a tool call is not approval.
Never repeat a request because its outcome is unknown."""

_UNKNOWN_OUTCOME = (
    "the outcome of this call is unknown: the request may exist at the broker. "
    "Do not repeat the call. Ask the operator to check the pending requests first."
)

_LIMIT_REACHED = (
    "the broker refused the request because a request limit is reached. No request was created. "
    "All agents that use this server share the limit, so other agents can have used it. "
    "Do not retry now. Wait until pending requests are approved, denied or expired, and tell the operator. "
    "Broker reply: "
)

Action = Literal["ct.reboot", "ct.shutdown", "ct.snapshot", "ct.snapshot_prune", "ct.start", "ct.stop"]
ContainerId = Annotated[int, Field(strict=True, ge=1, description="Container ID.")]
Reason = Annotated[
    str, Field(min_length=1, max_length=500, description="Why the operation is needed; the operator reads it.")
]
RequestId = Annotated[str, Field(description="The request_id that pve_mutation_request returned.")]


def build_server(bridge: ApprovalBridge, client: BrokerClient) -> MCPServer:
    """Return the server with its two tools; it starts nothing."""
    server = MCPServer("privilege-broker", instructions=INSTRUCTIONS)

    @server.tool()
    def pve_mutation_request(action: Action, ct_id: ContainerId, reason: Reason) -> dict[str, Any]:
        """Request one container operation. Nothing runs until the operator approves it with a passkey.

        Returns request_id, status, expires_at and approval_url. Give the approval_url to the operator.
        """
        try:
            return bridge.request_mutation(action, ct_id, reason, client)
        except (BrokerHTTPError, BrokerUnavailable) as exc:
            if exc.status == 429:
                raise ToolError(f"{_LIMIT_REACHED}{exc}") from exc
            if exc.status is not None and exc.status < 500:
                raise ToolError(f"the broker refused the request: {exc}") from exc
            logger.warning("request outcome is unknown: %s", exc)
        except BrokerReplyError as exc:
            logger.warning("request outcome is unknown: %s", exc)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
        except Exception:
            # Fail safe: only a clear refusal proves that no request exists.
            logger.exception("request outcome is unknown")
        raise ToolError(_UNKNOWN_OUTCOME)

    @server.tool()
    def pve_mutation_status(request_id: RequestId) -> dict[str, Any]:
        """Return the state of one request: pending, a final result, or unknown.

        pending covers both the wait for approval and a running operation.
        """
        try:
            return bridge.read_status(request_id)
        except ValueError as exc:
            if str(exc) == "request_id must be a canonical UUID":
                raise ToolError(str(exc)) from exc
            raise

    return server


def read_token(path: str) -> bytes:
    """Read the bearer token from a private file, or refuse to start."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise ConfigurationError("PVE_MCP_TOKEN_FILE cannot be opened") from None
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode) or status.st_uid != os.geteuid() or status.st_mode & 0o077:
            raise ConfigurationError("PVE_MCP_TOKEN_FILE must be a regular file that only this account can access")
        token = os.read(descriptor, _MAX_TOKEN_LENGTH + 2).strip()
    finally:
        os.close(descriptor)
    if not _MIN_TOKEN_LENGTH <= len(token) <= _MAX_TOKEN_LENGTH or not token.isascii() or b" " in token:
        raise ConfigurationError(
            f"PVE_MCP_TOKEN_FILE must hold one token of {_MIN_TOKEN_LENGTH}-{_MAX_TOKEN_LENGTH} characters"
        )
    return token


class RequireToken:
    """ASGI wrapper that refuses every HTTP request without the bearer token."""

    def __init__(self, app: Callable[..., Any], token: bytes) -> None:
        self._app = app
        self._expected = b"Bearer " + token

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "lifespan":
            values = [value for name, value in scope.get("headers", ()) if name == b"authorization"]
            if len(values) != 1 or not hmac.compare_digest(values[0], self._expected):
                headers = [(b"www-authenticate", b"Bearer"), (b"content-length", b"0")]
                await send({"type": "http.response.start", "status": 401, "headers": headers})
                await send({"type": "http.response.body", "body": b""})
                return
        await self._app(scope, receive, send)


def http_app(server: MCPServer, token: bytes, host: str, port: int) -> RequireToken:
    """Return the shared instance: no MCP sessions, no browser origin and one token."""
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        max_request_body_size=_MAX_BODY_BYTES,
        transport_security=TransportSecuritySettings(
            allowed_hosts=[authority, f"localhost:{port}"], allowed_origins=[]
        ),
    )
    return RequireToken(app, token)


def _loopback_address(value: str) -> str:
    if not ipaddress.ip_address(value).is_loopback:
        raise ValueError
    return value


def load_bridge(env: Environment) -> Callable[[], tuple[ApprovalBridge, BrokerClient]]:
    """Read the bridge and client settings; build both after ``env.check()``."""
    build_client = client_config(env)
    bridge = {
        "state_dir": env.read("PVE_BROKER_STATE_DIR", absolute_path, "an absolute path"),
        "public_url": env.read("PVE_BROKER_PUBLIC_URL", https_url, "an https:// URL"),
        "requester": env.read("PVE_MCP_REQUESTER", _requester, "a name of 1-100 characters"),
    }
    return lambda: (ApprovalBridge(BridgeConfig(**bridge)), BrokerClient(build_client()))


def _requester(value: str) -> str:
    if len(value) > 100:
        raise ValueError
    return value


def _serve(transport: str, environ: Mapping[str, str]) -> None:
    env = Environment(environ)
    build = load_bridge(env)
    if transport == "stdio":
        env.check()
        build_server(*build()).run()
        return
    host = env.read("PVE_MCP_ADDRESS", _loopback_address, "a loopback IP address", default="127.0.0.1")
    port = env.read("PVE_MCP_PORT", port_number, "an integer in 1-65535")
    token_file = env.read("PVE_MCP_TOKEN_FILE", absolute_path, "an absolute path")
    env.check()
    app = http_app(build_server(*build()), read_token(token_file), host, port)
    uvicorn.run(app, host=host, port=port, access_log=False, proxy_headers=False, server_header=False)


def main(argv: list[str] | None = None) -> int:
    """Serve until the process is stopped; return 2 when it cannot start."""
    parser = argparse.ArgumentParser(
        prog="privilege-broker-mcp",
        description="Serve the approval bridge over MCP. Configuration comes from the environment only.",
    )
    parser.add_argument("transport", choices=("http", "stdio"), help="one shared loopback instance, or one client")
    arguments = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        _serve(arguments.transport, os.environ)
    except ConfigurationError as exc:
        print(f"privilege-broker-mcp: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

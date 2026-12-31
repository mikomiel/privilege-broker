"""Command for one call of the approval bridge.

Reads one JSON frame from stdin, answers with one JSON frame on stdout and
ends. A local program starts it directly or through ``sudo``; a program on
another host starts it through SSH with a forced command. The sender is not
trusted: the frame is checked completely before this module reads a credential
or contacts the broker. The bridge repeats a create call only when the reply
is lost, and then with the same idempotency key.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from ..core.canonical import unique_names
from ..core.version import plain_version
from ._client_settings import client_config
from .bridge import ApprovalBridge, BridgeConfig, validate_mutation, validate_request_id
from .client import BrokerClient, BrokerClientConfig, BrokerHTTPError, BrokerUnavailable
from .dispatcher import read_request
from .environment import ConfigurationError, Environment, absolute_path, https_url

FRAME_VERSION = 1
_ID_RE = re.compile(r"[0-9a-f]{32}")
_MESSAGE_LIMIT = 2048
_CHECKS: dict[str, tuple[frozenset[str], Callable[..., None]]] = {
    "request": (frozenset({"action", "ct_id", "reason"}), validate_mutation),
    "status": (frozenset({"request_id"}), validate_request_id),
}
_NOT_CONFIGURED = "the bridge command is not configured correctly, and nothing was sent to the broker"
_LIMIT_REACHED = (
    "a request limit is reached, and no request was created. Other agents can share this limit. "
    "Wait until pending requests are approved, denied or expired"
)


class FrameError(ValueError):
    """The frame is not valid; ``frame_id`` is set when a reply is possible."""

    def __init__(self, message: str, frame_id: str | None = None) -> None:
        super().__init__(message)
        self.frame_id = frame_id


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def parse_frame(document: str) -> tuple[str, str, dict[str, Any], str | None]:
    """Return the ID, the operation, the checked arguments and the version of the MCP server."""
    try:
        frame = json.loads(document, object_pairs_hook=unique_names, parse_constant=_no_constant)
        # An escaped lone surrogate is valid JSON but not valid text.
        json.dumps(frame, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        raise FrameError("the frame is not one valid JSON document") from None
    frame_id = frame.get("id") if isinstance(frame, dict) else None
    if not isinstance(frame_id, str) or not _ID_RE.fullmatch(frame_id):
        raise FrameError("the frame has no valid id")
    # Information only: a bad value becomes "unknown" and refuses nothing.
    server = plain_version(frame.pop("mcp_server_version")) if "mcp_server_version" in frame else None
    if frame.keys() != {"version", "id", "operation", "arguments"}:
        raise FrameError("the frame members are not valid", frame_id)
    if type(frame["version"]) is not int or frame["version"] != FRAME_VERSION:
        raise FrameError("the frame version is not supported", frame_id)
    operation, arguments = frame["operation"], frame["arguments"]
    if not isinstance(operation, str) or operation not in _CHECKS:
        raise FrameError("the operation is not supported", frame_id)
    names, check = _CHECKS[operation]
    if not isinstance(arguments, dict) or arguments.keys() != names:
        raise FrameError("the arguments are not valid", frame_id)
    try:
        check(**arguments)
    except ValueError as exc:
        raise FrameError(str(exc), frame_id) from None
    return frame_id, operation, arguments, server


def _requester(value: str) -> str:
    if len(value) > 100:
        raise ValueError
    return value


def load_configuration(environ: Mapping[str, str]) -> tuple[BridgeConfig, BrokerClientConfig]:
    """Map the environment to the two library configurations, or refuse to start."""
    env = Environment(environ)
    build_client = client_config(env, "bridge")
    bridge = {
        "state_dir": env.read("PVE_BROKER_STATE_DIR", absolute_path, "an absolute path"),
        "public_url": env.read("PVE_BROKER_PUBLIC_URL", https_url, "an https:// URL"),
        "requester": env.read("PVE_BRIDGE_REQUESTER", _requester, "a name of 1-100 characters"),
    }
    env.check()
    return BridgeConfig(**{**bridge, "state_dir": Path(bridge["state_dir"])}), build_client()


def _log(message: str) -> None:
    print(f"privilege-broker-bridge: {message}", file=sys.stderr)


def _refused(message: str) -> dict[str, Any]:
    return {"outcome": "refused", "message": message[:_MESSAGE_LIMIT]}


def _create(bridge: ApprovalBridge, client: BrokerClient, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        return {"outcome": "ok", "result": bridge.request_mutation(**arguments, client=client)}
    except (BrokerHTTPError, BrokerUnavailable) as exc:
        if exc.status == 429:
            return _refused(f"{_LIMIT_REACHED}: {exc}")
        if exc.status is not None and 400 <= exc.status < 500:
            return _refused(str(exc))
        _log(f"the outcome is unknown: {exc}")
    except Exception as exc:
        # Only a clear refusal proves that the broker has no request.
        _log(f"the outcome is unknown: {type(exc).__name__}: {exc}")
    return {"outcome": "unknown"}


def _status(bridge: ApprovalBridge, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        result = bridge.read_status(**arguments)
        if isinstance(result, dict):
            return {"outcome": "ok", "result": result}
        _log("the result file is not a JSON object")
    except (OSError, ValueError, RecursionError) as exc:
        _log(f"the status cannot be read: {type(exc).__name__}: {exc}")
    return {"outcome": "failed"}


def answer(
    operation: str,
    arguments: dict[str, Any],
    environ: Mapping[str, str],
    connect: Callable[[BrokerClientConfig], BrokerClient] = BrokerClient,
) -> dict[str, Any]:
    """Run one checked operation and return the outcome members of the reply."""
    try:
        bridge_config, broker_config = load_configuration(environ)
        bridge = ApprovalBridge(bridge_config)
        if operation == "status":
            return _status(bridge, arguments)
        client = connect(broker_config)
    except (ConfigurationError, OSError) as exc:
        _log(str(exc))
        return _refused(_NOT_CONFIGURED)
    return _create(bridge, client, arguments)


def main(argv: list[str] | None = None, *, stdin: Any = None, stdout: Any = None) -> int:
    """Answer one frame; return 1 without a reply when the frame has no valid ID."""
    parser = argparse.ArgumentParser(
        prog="privilege-broker-bridge",
        description="Answer one approval bridge frame from stdin. Configuration comes from the environment only.",
    )
    parser.parse_args(argv)
    try:
        frame_id, operation, arguments, server = parse_frame(
            read_request(sys.stdin if stdin is None else stdin, errors="strict")
        )
    except ValueError as exc:
        _log(str(exc))
        frame_id = getattr(exc, "frame_id", None)
        if frame_id is None:
            return 1
        outcome = _refused(str(exc))
    else:
        outcome = answer(
            operation,
            arguments,
            os.environ,
            lambda config: BrokerClient(replace(config, mcp_server_version=server)),
        )
    out = sys.stdout if stdout is None else stdout
    out.write(json.dumps({"version": FRAME_VERSION, "id": frame_id, **outcome}) + "\n")
    out.flush()
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

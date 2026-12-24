"""Agent-facing approval request bridge.

Creates typed broker requests with an ephemeral Ed25519 key and records the
pending input file the worker consumes. This is a library: it starts no
server, reads no environment and carries no deployment default. The approval
URL it returns points at the operator-facing page of the configured public
URL.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from ._state import write_state_json
from .authorization import _public_key_fingerprint
from .client import BrokerClient, BrokerUnavailable
from .common import TYPED_ACTIONS

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

#: The MCP server stops the bridge command after 30 seconds. All broker calls of
#: one request must end before that, also a cancellation.
_TOTAL_SECONDS = 25.0
_CALL_SECONDS = 12.0


def validate_mutation(action: object, ct_id: object, reason: object) -> None:
    """Refuse arguments that no broker request may contain."""
    if not isinstance(action, str) or action not in TYPED_ACTIONS:
        raise ValueError(f"action must be one of {sorted(TYPED_ACTIONS)}")
    if type(ct_id) is not int or ct_id < 1:
        raise ValueError("ct_id must be a positive integer")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
        raise ValueError("reason must be 1-500 characters")


def validate_request_id(request_id: object) -> None:
    if not isinstance(request_id, str) or not _UUID_RE.fullmatch(request_id):
        raise ValueError("request_id must be a canonical UUID")


def _time_left(deadline: float) -> float:
    return min(_CALL_SECONDS, max(1.0, deadline - time.monotonic()))


@dataclass(frozen=True)
class BridgeConfig:
    """Explicit bridge configuration; no deployment defaults exist."""

    #: Persistent state root; holds ``input/``, ``results/`` and ``keys/``.
    state_dir: Path
    #: ``https://`` base URL of the broker's public approval pages.
    public_url: str
    #: Requester name sent in every broker request.
    requester: str

    def __post_init__(self) -> None:
        if isinstance(self.state_dir, str):
            object.__setattr__(self, "state_dir", Path(self.state_dir))
        if not self.public_url.startswith("https://"):
            raise ValueError("public_url must be an https:// URL")
        if not isinstance(self.requester, str) or not 1 <= len(self.requester.strip()) <= 100:
            raise ValueError("requester must be 1-100 characters")


class ApprovalBridge:
    """Creates approval-gated mutation requests and reads their local state.

    Nothing executes here: a request only exists at the broker until a human
    approves it, and the worker turns an approval into a dispatch.
    """

    def __init__(self, config: BridgeConfig) -> None:
        self._config = config

    @property
    def _input_dir(self) -> Path:
        return self._config.state_dir / "input"

    @property
    def _results_dir(self) -> Path:
        return self._config.state_dir / "results"

    @property
    def _keys_dir(self) -> Path:
        return self._config.state_dir / "keys"

    def _create(self, payload: dict[str, Any], client: BrokerClient, deadline: float) -> tuple[object, bool]:
        """Send the create call, and repeat it once with the same key when the reply is lost.

        Returns the reply and whether the call was repeated. After a lost reply,
        no refusal of the second call proves that the broker has no request.
        """
        key = str(uuid.uuid4())

        def call() -> object:
            return client.request(
                "POST", "/v1/broker/requests", payload, idempotency_key=key, timeout=_time_left(deadline)
            )

        try:
            return call(), False
        except BrokerUnavailable as exc:
            if exc.status == 429 or time.monotonic() >= deadline:
                raise
            lost = exc
        try:
            return call(), True
        except RuntimeError as exc:
            raise BrokerUnavailable(f"{lost}; the repeated call also failed: {exc}", lost.status) from exc

    def _validated_create_response(
        self, response: object, repeated: bool, fingerprint: str, client: BrokerClient, deadline: float
    ) -> tuple[str, int]:
        """Validate the broker create response before any filesystem publication.

        A request with another key must not get an approval, so cancel it.
        """
        if not isinstance(response, dict):
            raise ValueError("broker create response must be an object")
        request_id = response.get("request_id")
        if not isinstance(request_id, str) or not _UUID_RE.fullmatch(request_id):
            raise ValueError("broker create response request_id must be a canonical UUID")
        if response.get("ssh_fingerprint") != fingerprint:
            try:
                client.request("POST", f"/v1/broker/requests/{request_id}/cancel", timeout=_time_left(deadline))
            except Exception as exc:
                cancelled = f"could not be cancelled ({type(exc).__name__})"
            else:
                cancelled = "was cancelled"
            raise ValueError(f"broker create response does not name the key of this call; {request_id} {cancelled}")
        # The operator can approve the first request before the call is repeated.
        if response.get("status") not in (("pending", "approved") if repeated else ("pending",)):
            raise ValueError("broker create response status must be pending")
        expires_at = response.get("expires_at")
        if type(expires_at) is not int:
            raise ValueError("broker create response expires_at must be an integer")
        return request_id, expires_at

    def request_mutation(self, action: str, ct_id: int, reason: str, client: BrokerClient) -> dict[str, Any]:
        """Request an approval-gated typed operation; nothing runs until approved.

        Returns ``request_id``, ``status``, ``expires_at`` and the
        ``approval_url`` to hand to the operator. ``pending`` means that the
        worker has no result yet. On failure, remove the key and temporary input
        created by this attempt. Publish complete JSON only.

        When the reply of the broker is lost, the call is sent once more with the
        same idempotency key. A broker that does not know this key can then have
        two requests. The worker uses only the one that is returned here.
        """
        validate_mutation(action, ct_id, reason)
        private_key = Ed25519PrivateKey.generate()
        key_id = uuid.uuid4().hex
        key_path = self._keys_dir / f"{key_id}.key"
        key_created = False
        published = False
        try:
            self._keys_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            key_created = True
            with os.fdopen(fd, "wb") as key_file:
                key_file.write(private_key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
                key_file.flush()
                os.fsync(key_file.fileno())
            public_key = private_key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")
            payload = {
                "action": action,
                "ct_id": ct_id,
                "reason": reason,
                "requester": self._config.requester,
                "ssh_public_key": public_key,
            }
            deadline = time.monotonic() + _TOTAL_SECONDS
            response, repeated = self._create(payload, client, deadline)
            fingerprint = _public_key_fingerprint(public_key)
            request_id, expires_at = self._validated_create_response(
                response, repeated, fingerprint, client, deadline
            )
            self._input_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            input_data = {
                "request_id": request_id,
                "action": action,
                "ct_id": ct_id,
                "reason": reason,
                "public_key": public_key,
                "key_id": key_id,
                "expires_at": expires_at,
            }
            write_state_json(self._input_dir / f"{request_id}.json", input_data)
            published = True
            return {
                "request_id": request_id,
                "status": "pending",
                "expires_at": expires_at,
                "approval_url": f"{self._config.public_url.rstrip('/')}/v1/broker/requests/{request_id}/approval",
            }
        finally:
            if key_created and not published:
                key_path.unlink(missing_ok=True)

    def read_status(self, request_id: str) -> dict[str, Any]:
        """Return the worker's terminal result, ``pending``, or ``unknown``."""
        validate_request_id(request_id)
        # A worker publishes its result before removing the input. Observe
        # the input first so that handoff cannot look like a missing request.
        pending = (self._input_dir / f"{request_id}.json").exists()
        result_file = self._results_dir / f"{request_id}.json"
        if result_file.exists():
            return json.loads(result_file.read_text(encoding="utf-8"))
        if pending:
            return {"status": "pending"}
        return {"status": "unknown", "error": "request not found or expired"}

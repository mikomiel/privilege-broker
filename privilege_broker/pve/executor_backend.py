"""API-only local Proxmox VE backend for the pull executor.

Connects solely to loopback HTTPS ``/api2/json`` with a pinned CA, no proxies, no
redirect following and a ``0600`` regular-file API token read on each call.
Only the six closed ``ct.*`` actions are supported.
"""

from __future__ import annotations

import json
import math
import re
import time
from contextlib import suppress
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from ..core.canonical import unique_names
from .common import TYPED_ACTIONS
from .dispatcher import _LEASE_UUID_RE, _SNAPSHOT_NAME_RE
from .executor import _UPID_RE
from .read_client import PveReadClient, open_connection, pinned_context, read_body
from .read_policy import _NODE_NAME

_STATUS_VERBS = {
    "ct.start": ("start", "running"), "ct.stop": ("stop", "stopped"),
    "ct.reboot": ("reboot", "running"), "ct.shutdown": ("shutdown", "stopped"),
}
_SECONDS_PER_DAY = 86400
_INT_RE = re.compile(r"0|[1-9][0-9]{0,18}")
_NUM_RE = re.compile(r"[0-9]{1,18}(?:\.[0-9]{1,18})?")


class PveApiError(RuntimeError):
    """A call to the local PVE API failed; after a write, the outcome is unknown."""


@dataclass(frozen=True)
class DispatchResult:
    """Validated task submission; callers persist ``upid`` before polling."""

    upid: str
    snapshot_name: str | None = None
    remaining_expired: int = 0


@dataclass(frozen=True)
class TaskOutcome:
    """Normalized outcome of polling or reconciling one PVE task UPID."""

    state: str
    code: str


def _positive_finite(value: object, name: str) -> float:
    bad = isinstance(value, bool) or not isinstance(value, (int, float))
    if bad or (isinstance(value, float) and not math.isfinite(value)) or value <= 0:
        raise ValueError(f"{name} must be a positive finite number")
    return float(value)


def _loopback_address(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    port, plain = parts.port, not (parts.query or parts.fragment or "@" in parts.netloc)
    bad_host = parts.hostname not in ("127.0.0.1", "::1")
    if parts.scheme != "https" or not plain or bad_host or parts.path != "/api2/json" or not port:
        raise ValueError("PVE URL must be https://127.0.0.1:<port>/api2/json or https://[::1]:<port>/api2/json")
    return parts.hostname, port


def snapshot_name_for(lease_or_request_id: str) -> str:
    """Return the deterministic ``broker-<12 hex>`` snapshot name for a lowercase UUID."""
    if not _LEASE_UUID_RE.fullmatch(lease_or_request_id):
        raise ValueError("snapshot requires a lowercase UUID")
    return f"broker-{lease_or_request_id.replace('-', '')[:12]}"


def _pve_int(value: Any) -> int:
    if isinstance(value, str) and _INT_RE.fullmatch(value):
        value = int(value)
    if type(value) is not int or not 0 <= value < 2**63:
        raise PveApiError("the local PVE API returned an invalid integer")
    return value


def _pve_number(value: Any) -> int | float:
    if isinstance(value, str) and _NUM_RE.fullmatch(value):
        value = float(value)
    if type(value) is float and math.isfinite(value) and value >= 0:
        return value
    return _pve_int(value)


def _require_upid(value: object) -> str:
    if not isinstance(value, str) or not _UPID_RE.match(value):
        raise PveApiError("the PVE API returned no valid task ID")
    return value


class PveApiBackend:
    """Loopback HTTPS backend for the six closed ``ct.*`` pull-executor actions."""

    def __init__(
        self, pve_url: str, *, node: str, ca_path: str, token_path: str,
        timeout: float = 30.0, poll_interval: float = 0.5,
    ) -> None:
        self._host, self._port = _loopback_address(pve_url)
        if not isinstance(node, str) or not _NODE_NAME.fullmatch(node):
            raise ValueError("node name is invalid")
        self._node, self._ca_path, self._token_path = node, ca_path, token_path
        self._timeout = _positive_finite(timeout, "timeout")
        self._poll_interval = _positive_finite(poll_interval, "poll_interval")

    def _request(self, method: str, path: str, *, deadline: float, body: bytes | None = None) -> Any:
        token_client = PveReadClient(self._host, self._port, self._ca_path, self._token_path)
        with suppress(OSError, ValueError):
            context, token = pinned_context(self._ca_path), token_client.token()
            headers = {"Authorization": f"PVEAPIToken={token}", "Accept": "application/json"}
            if body is not None:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            with open_connection(self._host, self._port, context, deadline) as connection, suppress(Exception):
                connection.request(method, "/api2/json" + path, body=body, headers=headers)
                with connection.getresponse() as response:
                    if response.status != 200:
                        raise ValueError("unusable reply")
                    doc = json.loads(read_body(response).decode("utf-8"), object_pairs_hook=unique_names)
                    if not isinstance(doc, dict) or "data" not in doc:
                        raise ValueError("reply without data")
                    return doc["data"]
        raise PveApiError("the local PVE API call failed or gave no usable reply")

    def _snapshots(self, target_id: int, deadline: float) -> list[dict[str, Any]]:
        data = self._request("GET", f"/nodes/{self._node}/lxc/{target_id}/snapshot", deadline=deadline)
        valid = isinstance(data, list) and all(
            isinstance(row, dict) and isinstance(row.get("name"), str) and bool(row["name"]) for row in data
        )
        if not valid:
            raise PveApiError("the local PVE API returned an invalid snapshot list")
        return data

    def is_local(self, node: str, target_kind: str, target_id: int) -> bool:
        """Return whether CT *target_id* exists on *node*; raise ``PveApiError`` on probe failure."""
        if target_kind != "ct" or type(target_id) is not int or target_id < 1 or node != self._node:
            return False
        data = self._request("GET", f"/nodes/{node}/lxc", deadline=time.monotonic() + self._timeout)
        if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
            raise PveApiError("the local PVE API returned an invalid guest list")
        vmids: set[int] = set()
        for row in data:
            vmid = _pve_int(row.get("vmid"))
            if vmid < 1:
                raise PveApiError("the local PVE API returned an invalid guest ID")
            vmids.add(vmid)
        return target_id in vmids

    def dispatch(
        self, action: str, target_id: int, lease_or_request_id: str, retention_days: int = 7,
        *, now: float | None = None,
    ) -> DispatchResult | None:
        """Submit one typed ``ct.*`` operation and return its validated ``DispatchResult``.

        ``ct.snapshot_prune`` deletes at most one oldest expired ``broker-*`` snapshot so
        every write UPID can be persisted before polling; returns ``None`` if none expired.
        """
        if action not in TYPED_ACTIONS:
            raise ValueError("unsupported action")
        if type(target_id) is not int or target_id < 1:
            raise ValueError("target_id must be a positive integer")
        deadline, base = time.monotonic() + self._timeout, f"/nodes/{self._node}/lxc/{target_id}"
        if action in _STATUS_VERBS:
            upid = _require_upid(self._request("POST", f"{base}/status/{_STATUS_VERBS[action][0]}", deadline=deadline))
            return DispatchResult(upid)
        if action == "ct.snapshot":
            snap = snapshot_name_for(lease_or_request_id)
            body = urlencode({"snapname": snap}).encode("ascii")
            return DispatchResult(
                _require_upid(self._request("POST", f"{base}/snapshot", deadline=deadline, body=body)), snap
            )
        if type(retention_days) is not int or retention_days < 1:
            raise ValueError("retention_days must be a positive integer")
        cutoff = (time.time() if now is None else now) - retention_days * _SECONDS_PER_DAY
        expired: list[tuple[int | float, str]] = []
        for row in self._snapshots(target_id, deadline):
            name = row["name"]
            if not _SNAPSHOT_NAME_RE.fullmatch(name):
                continue
            stamp = _pve_number(row.get("snaptime"))
            if stamp < cutoff:
                expired.append((stamp, name))
        if not expired:
            return None
        oldest = min(expired)[1]
        upid = _require_upid(self._request("DELETE", f"{base}/snapshot/{oldest}", deadline=deadline))
        return DispatchResult(upid, oldest, len(expired) - 1)

    def _task_status(self, upid: str, deadline: float) -> tuple[str | None, Any]:
        if not isinstance(upid, str) or not _UPID_RE.match(upid):
            raise ValueError("the PVE task ID is invalid")
        data = self._request("GET", f"/nodes/{self._node}/tasks/{quote(upid, safe='')}/status", deadline=deadline)
        if not isinstance(data, dict) or not isinstance(data.get("status"), str):
            return None, None
        return data["status"], data.get("exitstatus")

    @staticmethod
    def _outcome(
        status: str | None, exitstatus: Any, *, running_code: str, ok_code: str = "TASK_OK"
    ) -> TaskOutcome:
        if status == "stopped" and exitstatus == "OK":
            return TaskOutcome("SUCCEEDED", ok_code)
        if status == "stopped" and isinstance(exitstatus, str) and exitstatus:
            return TaskOutcome("FAILED", "TASK_FAILED")
        if status == "running":
            return TaskOutcome("UNCERTAIN", running_code)
        return TaskOutcome("UNCERTAIN", "TASK_STATUS_UNKNOWN")

    def poll_task(self, upid: str, deadline: float, *, remaining_expired: int = 0) -> TaskOutcome:
        """Poll a task until it stops or *deadline* passes; errors yield ``UNCERTAIN``."""
        _positive_finite(deadline, "deadline")
        if type(remaining_expired) is not int or remaining_expired < 0:
            raise ValueError("remaining_expired must be a non-negative integer")
        ok_code = "PRUNED_PARTIAL" if remaining_expired > 0 else "TASK_OK"
        while time.monotonic() < deadline:
            try:
                status, exitstatus = self._task_status(upid, deadline)
            except PveApiError:
                return TaskOutcome("UNCERTAIN", "TASK_STATUS_UNKNOWN")
            if status != "running":
                return self._outcome(status, exitstatus, running_code="TASK_STATUS_UNKNOWN", ok_code=ok_code)
            wait = min(self._poll_interval, max(0.0, deadline - time.monotonic()))
            if wait <= 0:
                break
            time.sleep(wait)
        return TaskOutcome("UNCERTAIN", "TASK_TIMEOUT")

    def reconcile_task(
        self, upid: str, *, action: str, remaining_expired: int | None = None
    ) -> TaskOutcome:
        """Perform one read-only task status lookup for recovery; never dispatches."""
        if action not in TYPED_ACTIONS:
            raise ValueError("unsupported action")
        if remaining_expired is not None and (type(remaining_expired) is not int or remaining_expired < 0):
            raise ValueError("remaining_expired must be a non-negative integer")
        try:
            status, exitstatus = self._task_status(upid, time.monotonic() + self._timeout)
        except PveApiError:
            return TaskOutcome("UNCERTAIN", "TASK_STATUS_UNKNOWN")
        if action == "ct.snapshot_prune" and status == "stopped" and exitstatus == "OK":
            if remaining_expired is None:
                return TaskOutcome("UNCERTAIN", "PRUNE_RECOVERY_UNKNOWN")
            return TaskOutcome("SUCCEEDED", "PRUNED_PARTIAL" if remaining_expired > 0 else "TASK_OK")
        return self._outcome(status, exitstatus, running_code="TASK_STILL_RUNNING")

    def read_back(self, action: str, target_id: int, *, snapshot_name: str | None = None) -> bool:
        """Single-pass post-OK verification of guest power status or snapshot presence."""
        if action not in TYPED_ACTIONS or type(target_id) is not int or target_id < 1:
            return False
        deadline = time.monotonic() + self._timeout
        with suppress(PveApiError):
            if action in _STATUS_VERBS:
                data = self._request("GET", f"/nodes/{self._node}/lxc/{target_id}/status/current", deadline=deadline)
                return isinstance(data, dict) and data.get("status") == _STATUS_VERBS[action][1]
            rows = self._snapshots(target_id, deadline)
            if not snapshot_name or not _SNAPSHOT_NAME_RE.fullmatch(snapshot_name):
                return False
            if action == "ct.snapshot":
                return any(row.get("name") == snapshot_name for row in rows)
            return all(row.get("name") != snapshot_name for row in rows)
        return False

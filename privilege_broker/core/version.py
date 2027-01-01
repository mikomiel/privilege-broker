"""The version of the installed package, for the service and for its clients.

This module needs only the standard library, so the worker and the bridge can use it.
"""

from __future__ import annotations

import re
import time
from functools import cache
from importlib.metadata import version
from threading import Lock
from typing import Any

#: Shown when the package metadata gives no usable version.
UNKNOWN_VERSION = "unknown"
#: Such a text needs no escape in HTML, in a label of the metrics or in a header.
_PLAIN = re.compile(r"[0-9A-Za-z.+!_-]{1,64}")

#: Sent by a component with each call, for example ``worker/1.2.3``.
COMPONENT_HEADER = "Component-Version"
#: Sent by the bridge for the MCP server that started it: only the version.
MCP_SERVER_HEADER = "Mcp-Server-Version"
#: The PVE components that name themselves in ``COMPONENT_HEADER``.
COMPONENTS = frozenset({"bridge", "worker"})
#: The UniFi components accepted for requester and executor roles.
UNIFI_REQUESTER_COMPONENTS = frozenset({"unifi-mcp"})
UNIFI_EXECUTOR_COMPONENTS = frozenset({"unifi-executor"})
#: The component accepted from a PVE executor, and from no other role.
PVE_EXECUTOR_COMPONENTS = frozenset({"pve-executor"})
#: The components that ``ComponentVersions.note()`` accepts when its caller names no role.
REPORTED_COMPONENTS = COMPONENTS | UNIFI_REQUESTER_COMPONENTS | UNIFI_EXECUTOR_COMPONENTS
_MCP_SERVER = "MCP server"
#: The label of each component in the metrics.
_LABELS = {"worker": "worker", "bridge": "bridge", _MCP_SERVER: "mcp_server"}


def plain_version(value: object) -> str:
    """Return *value* if it is a plain version text, else the fixed text for an unknown one."""
    return value if isinstance(value, str) and _PLAIN.fullmatch(value) else UNKNOWN_VERSION


@cache
def package_version() -> str:
    """Return the version of the installed package. It is read only once.

    No reply without authentication can contain it.
    """
    try:
        found = version("privilege-broker")
    except Exception:  # Missing or damaged metadata must not stop a start.
        return UNKNOWN_VERSION
    return plain_version(found)


def version_headers(component: str, mcp_server_version: str | None = None) -> dict[str, str]:
    """Return the headers with which a component reports its version."""
    headers = {COMPONENT_HEADER: f"{component}/{package_version()}"}
    if mcp_server_version is not None:
        headers[MCP_SERVER_HEADER] = plain_version(mcp_server_version)
    return headers


class ComponentVersions:
    """The version that each component of a verified identity reported last.

    It is only in memory. A version is a claim of the client: show it to an
    admin, and never use it for a decision. A bad value never raises an error.
    """

    #: One identity has at most six entries.
    MAX_ENTRIES = 200

    def __init__(self, *, pve_executors: bool = False) -> None:
        """With *pve_executors*, the last calls also have the label of a PVE executor."""
        self._labels = _LABELS | {name: name for name in PVE_EXECUTOR_COMPONENTS if pve_executors}
        self._seen: dict[tuple[str, str], tuple[str, int]] = {}
        self._last_calls = dict.fromkeys(self._labels.values(), 0)
        self._lock = Lock()

    def note(
        self,
        identity: str,
        headers: Any,
        *,
        allowed_components: frozenset[str] = REPORTED_COMPONENTS,
    ) -> None:
        """Record one authorized call with the headers of its request. The caller must have verified *identity*."""
        component, sep, reported = _single(headers.getlist(COMPONENT_HEADER)).partition("/")
        if not sep or component not in allowed_components:
            component = reported = UNKNOWN_VERSION
        found = {component: plain_version(reported)}
        if component == "bridge" and (servers := headers.getlist(MCP_SERVER_HEADER)):
            found[_MCP_SERVER] = plain_version(_single(servers))
        now = int(time.time())
        with self._lock:
            for name, reported in found.items():
                # Delete first, so that the order of the entries is the order of the last call.
                self._seen.pop((identity, name), None)
                self._seen[identity, name] = (reported, now)
                if name in self._labels:
                    self._last_calls[self._labels[name]] = now
            while len(self._seen) > self.MAX_ENTRIES:
                del self._seen[next(iter(self._seen))]

    def entries(self) -> list[tuple[str, str, str, int]]:
        """Return identity, component, version and time of the last call, sorted."""
        with self._lock:
            return sorted((*key, *value) for key, value in self._seen.items())

    def last_calls(self) -> dict[str, int]:
        """Return the time of the last call for each label of a component, or 0 before the first one."""
        with self._lock:
            return dict(self._last_calls)


def _single(values: list[str]) -> str:
    """Return the value of a header. A repeated header has no usable value."""
    return values[0] if len(values) == 1 else ""

"""A client for the PVE API that sends only GET, only to the closed list of paths in ``ReadPath``.

It uses ``http.client``, which reads no proxy from the environment and follows no redirect.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import socket
import ssl
import stat
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from ..core.canonical import unique_names
from .read_policy import _NODE_NAME, ReadCode, ReadError

#: The largest reply that the client reads, before it removes the members that are not permitted.
_MAX_BODY_BYTES = 1024 * 1024
#: The largest number of bytes that the client receives on one connection: body, headers and chunk framing.
_MAX_RECEIVED_BYTES = _MAX_BODY_BYTES + 256 * 1024
_TOKEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_MAX_TOKEN_BYTES = 512
_TOKEN = re.compile(r"[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+=[A-Za-z0-9-]+")
_STORAGE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,99}")


class ReadPath(StrEnum):
    NODE_STATUS = "/nodes/{node}/status"
    NODE_CTS = "/nodes/{node}/lxc"
    NODE_VMS = "/nodes/{node}/qemu"
    CT_STATUS = "/nodes/{node}/lxc/{guest}/status/current"
    VM_STATUS = "/nodes/{node}/qemu/{guest}/status/current"
    # The values in force. Without current=1, PVE mixes in the changes that wait for a restart of the guest.
    CT_CONFIG = "/nodes/{node}/lxc/{guest}/config?current=1"
    VM_CONFIG = "/nodes/{node}/qemu/{guest}/config?current=1"
    CT_SNAPSHOTS = "/nodes/{node}/lxc/{guest}/snapshot"
    VM_SNAPSHOTS = "/nodes/{node}/qemu/{guest}/snapshot"
    # More tasks than the reply shows, because the reader removes those of the denied guests after this limit.
    TASKS = "/nodes/{node}/tasks?source=all&limit=500"
    CLUSTER_GUESTS = "/cluster/resources?type=vm"
    STORAGES = "/nodes/{node}/storage"
    BACKUPS = "/nodes/{node}/storage/{storage}/content?content=backup"


def _segment(name: str, value: object) -> str:
    if name == "guest" and type(value) is int and value >= 1:
        return str(value)
    pattern = {"node": _NODE_NAME, "storage": _STORAGE_NAME}.get(name)
    if pattern is None or not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError("invalid path parameter")
    return value


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


class _DeadlineSocket(ssl.SSLSocket):
    """Give each receive only the time that remains, and limit the bytes of the complete reply.

    A usual socket timeout starts again with each byte, so a slow server could hold the read open.
    ``http.client`` has no limit for some replies: a chunk with a negative size, or endless interim replies.
    """

    deadline = 0.0
    received = 0

    def recv_into(self, buffer: Any, nbytes: int | None = None, flags: int = 0) -> int:
        self.settimeout(_remaining(self.deadline))
        count = super().recv_into(buffer, nbytes, flags)
        self.received += count
        if self.received > _MAX_RECEIVED_BYTES:
            raise OSError("oversized reply")
        return count


@dataclass(frozen=True)
class PveReadClient:
    """The endpoint and the files of the read-only credential. The object does not contain the token.

    The time limit cannot interrupt the name resolution of the system. Use an IP address or a hosts entry
    for ``host``; the certificate must contain the same address or name.
    """

    host: str
    port: int
    #: PEM file with the only certificate authorities that the client trusts.
    ca_path: str
    #: Private file with one line, ``USER@REALM!TOKENID=SECRET``.
    token_path: str

    def get(self, path: ReadPath, *, deadline: float, **parameters: int | str) -> Any:
        """Return the ``data`` member of the reply. *deadline* is a value of ``time.monotonic()``."""
        with contextlib.suppress(OSError, http.client.HTTPException, ValueError):
            return self._get(path, deadline, parameters)
        # Raised outside the handler: the exception then has no link to an error with remote text.
        raise ReadError(ReadCode.UNAVAILABLE)

    def _get(self, path: ReadPath, deadline: float, parameters: dict[str, int | str]) -> Any:
        segments = {name: _segment(name, value) for name, value in parameters.items()}
        target = "/api2/json" + ReadPath(path).value.format(**segments)
        headers = {"Authorization": f"PVEAPIToken={self.token()}", "Accept": "application/json"}
        context = self.tls_context()
        connection = http.client.HTTPSConnection(self.host, self.port, context=context)
        with contextlib.closing(connection), self._connect(deadline) as raw:
            raw.settimeout(_remaining(deadline))
            connection.sock = context.wrap_socket(raw, server_hostname=self.host)
            connection.sock.deadline = deadline
            connection.sock.settimeout(_remaining(deadline))
            connection.request("GET", target, headers=headers)
            # From here the server controls the input, and http.client and json have no closed list of errors:
            # a chunk size can cause OverflowError, and deep JSON RecursionError.
            # An unexpected error before this stays visible.
            with contextlib.suppress(Exception):
                return self._receive(connection)
        raise ReadError(ReadCode.UNAVAILABLE)

    @staticmethod
    def _receive(connection: http.client.HTTPSConnection) -> Any:
        with connection.getresponse() as response:
            if response.status != 200 or (response.length or 0) > _MAX_BODY_BYTES:
                raise ValueError("unusable reply")
            body = response.read(_MAX_BODY_BYTES + 1)
            # After the read, length is the number of declared bytes that did not arrive.
            if response.length or len(body) > _MAX_BODY_BYTES:
                raise ValueError("incomplete or oversized reply")
        document = json.loads(body.decode("utf-8"), object_pairs_hook=unique_names)
        if not isinstance(document, dict) or "data" not in document:
            raise ValueError("reply without data")
        return document["data"]

    def _connect(self, deadline: float) -> socket.socket:
        for *_, address in socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM):
            with contextlib.suppress(OSError):
                return socket.create_connection(address[:2], _remaining(deadline))
        raise OSError("no address accepts a connection")

    def tls_context(self) -> ssl.SSLContext:
        # Not create_default_context: without a CA file that function trusts the certificates of the system.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=self.ca_path)
        context.sslsocket_class = _DeadlineSocket
        return context

    def token(self) -> str:
        descriptor = os.open(self.token_path, _TOKEN_FLAGS)
        try:
            state = os.fstat(descriptor)
            private = stat.S_IMODE(state.st_mode) == 0o600 and state.st_uid == os.geteuid()
            if not private or not stat.S_ISREG(state.st_mode):
                raise OSError("the token must be in a private regular file with mode 0600")
            token = os.read(descriptor, _MAX_TOKEN_BYTES).decode("ascii").removesuffix("\n")
        finally:
            os.close(descriptor)
        if not _TOKEN.fullmatch(token):
            raise ValueError("unusable token file")
        return token

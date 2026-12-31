"""The HTTP service of the read lane: one route for typed reads, a health check and one counter.

It uses only the standard library. The ``server`` extra also installs a WebAuthn package, which must not be
in the process of the read lane, and one small route needs no web framework.
"""

from __future__ import annotations

import io
import json
import logging
import re
import socket
import socketserver
import sys
import threading
import time
from collections import Counter
from functools import partial
from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace
from typing import Any

from ..core.canonical import unique_names
from ..core.identity import TrustedProxyMtlsExtractor
from ..core.monitoring import has_token
from .common import Policy
from .read_audit import ReadAudit, ReadOutcome
from .read_client import PveReadClient
from .read_metadata import read_metadata
from .read_policy import _DIAGNOSTIC_ACTIONS, METADATA_ACTIONS, ReadCode, ReadError, ReadRequest

READ_PATH = "/v1/pve/reads"
#: The calls of one identity in one minute. One more call is refused with a record, and the others without one.
MAX_CALLS_PER_MINUTE = 60
#: The reads at the same time, for all identities. A further call does not wait.
MAX_READS = 4
MAX_CONNECTIONS = 32
MAX_BODY_BYTES = 1024
#: The service receives a larger body to this size and refuses it. A close with unread bytes could destroy the reply.
_MAX_DISCARDED_BYTES = 256 * 1024
#: The time to receive a complete request, and then the time to send the reply.
_TRANSFER_SECONDS = 10.0

STATUSES = {
    ReadCode.REFUSED: 403,
    ReadCode.SENSITIVE_BLOCKED: 409,
    ReadCode.TRUNCATED: 422,
    ReadCode.UNAVAILABLE: 503,
}
_REFUSAL_TEXT = "the read returned no data"

# Labels of the counter. A completed read has the label of the design, and the audit log keeps its own word.
_OK = "ok"
# The calls that have no audit record of their own.
_LIMITED = "limited"
_UNVERIFIED = "unverified"
_OTHER_ACTION = "other"
_ACTIONS = METADATA_ACTIONS.keys() | _DIAGNOSTIC_ACTIONS
#: The names of a malformed request. No policy permits them.
_MALFORMED = ReadRequest("", "", "")

_LOG = logging.getLogger(__name__)


def _json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")


class ReadService:
    """Limits, decides, reads and records each call. It knows nothing about HTTP."""

    def __init__(self, policy: Policy, client: PveReadClient, audit: ReadAudit) -> None:
        self._policy = policy
        self._client = client
        self._audit = audit
        self._reads = threading.BoundedSemaphore(MAX_READS)
        self._lock = threading.Lock()
        self._minute = 0
        self._calls: Counter[str] = Counter()
        # Start with a zero for each pair, so that the first call is an increase.
        self._totals = Counter(
            {
                (action, outcome): 0
                for action in (*sorted(_ACTIONS), _OTHER_ACTION)
                for outcome in (_OK, *(ReadOutcome[code.name] for code in ReadCode), _LIMITED, _UNVERIFIED)
            }
        )

    def _count(self, action: str, outcome: str) -> None:
        with self._lock:
            self._totals[action if action in _ACTIONS else _OTHER_ACTION, outcome] += 1

    def refuse_unverified(self) -> ReadError:
        """Count a call without a verified identity. It gets no record: anyone could fill the disk with them."""
        self._count(_OTHER_ACTION, _UNVERIFIED)
        return ReadError(ReadCode.REFUSED)

    def _calls_in_this_minute(self, requester: str) -> int:
        with self._lock:
            minute = int(time.monotonic() // 60)
            if minute != self._minute:
                self._minute = minute
                self._calls.clear()
            self._calls[requester] += 1
            return self._calls[requester]

    def _read(self, request: ReadRequest) -> bytes:
        if not self._reads.acquire(blocking=False):
            raise ReadError(ReadCode.UNAVAILABLE)
        try:
            # R1 has no collector yet: after the decision of the policy, read_metadata refuses a permitted R1 read
            # too. A collector gets its call here, for its own actions.
            return _json(read_metadata(self._policy, request, self._client))
        except ReadError:
            raise
        except Exception as error:
            # The text of the error can contain data from PVE.
            _LOG.error("a read failed with an unexpected %s", type(error).__name__)
            raise ReadError(ReadCode.UNAVAILABLE) from None
        finally:
            self._reads.release()

    def answer(self, requester: str, request: ReadRequest) -> bytes:
        """Return the reply for a verified *requester*, or raise ``ReadError``. The record is durable before that."""
        calls = self._calls_in_this_minute(requester)
        limited = calls > MAX_CALLS_PER_MINUTE
        if calls > MAX_CALLS_PER_MINUTE + 1:
            # The record of the first refused call shows the limit. A record for each one could fill the disk.
            self._count(request.action, _LIMITED)
            raise ReadError(ReadCode.UNAVAILABLE)
        timestamp, start = int(time.time()), time.monotonic()
        reply = b""
        failure = ReadCode.UNAVAILABLE if limited else None
        if not limited:
            try:
                reply = self._read(request)
            except ReadError as error:
                failure = error.code
        outcome = ReadOutcome[failure.name] if failure else ReadOutcome.COMPLETED
        try:
            self._audit.record(
                request,
                timestamp=timestamp,
                requester=requester,
                outcome=outcome,
                duration_ms=int((time.monotonic() - start) * 1000),
            )
        except ReadError as error:
            _LOG.error("the read audit log cannot be written, so the call returned no data")
            failure, outcome = error.code, ReadOutcome.UNAVAILABLE
        self._count(request.action, _LIMITED if limited else outcome if failure else _OK)
        if failure:
            raise ReadError(failure)
        return reply

    def metrics(self) -> bytes:
        name = "privilege_broker_pve_read_requests_total"
        with self._lock:
            totals = list(self._totals.items())
        lines = [f"# HELP {name} Calls of the read lane since the start of the process.", f"# TYPE {name} counter"]
        # Each label is from a fixed list and needs no escape.
        lines += [f'{name}{{action="{action}",outcome="{outcome}"}} {total}' for (action, outcome), total in totals]
        return "\n".join(lines).encode("ascii") + b"\n"


class _RequestReader(io.RawIOBase):
    """One time limit for the complete request. A usual socket timeout starts again with each byte."""

    def __init__(self, connection: socket.socket) -> None:
        self._connection = connection
        self._deadline = time.monotonic() + _TRANSFER_SECONDS

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self._connection.settimeout(remaining)
        return self._connection.recv_into(buffer)


class _HeadReader(io.BufferedReader):
    """Find a CR inside a line of the request head.

    ``http.client`` ends a line only at LF, but the header parser behind it also ends one at a CR alone. So a
    value with a CR could add a header, or hide a repeated one, and the parser reports no defect.
    """

    bare_cr = False

    def readline(self, size: int | None = -1, /) -> bytes:
        line = super().readline(size)
        self.bare_cr = self.bare_cr or b"\r" in line.removesuffix(b"\r\n")
        return line


def _parse(body: bytes | None) -> ReadRequest:
    """Read the closed schema. ``ReadRequest`` itself makes a member with a wrong type empty."""
    try:
        members = json.loads((body or b"").decode("utf-8"), object_pairs_hook=unique_names)
    except (ValueError, RecursionError):
        return _MALFORMED
    if not isinstance(members, dict) or members.keys() != {"action", "target_kind", "target_id"}:
        return _MALFORMED
    return ReadRequest(**members)


class _Handler(BaseHTTPRequestHandler):
    server: ReadServer
    rfile: _HeadReader

    def setup(self) -> None:
        super().setup()
        self.rfile.close()
        self.rfile = _HeadReader(_RequestReader(self.connection))

    def do_GET(self) -> None:
        token = self.server.monitoring_token
        if self.path == "/health":
            self._reply(200, _json({"status": "ok"}))
        elif self.path == "/metrics" and token and has_token(self._headers(), token):
            self._reply(200, self.server.service.metrics(), "text/plain; version=0.0.4; charset=utf-8")
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        if self.path != READ_PATH:
            self.send_error(404)
            return
        body = self._body()
        service = self.server.service
        try:
            requester = self._requester()
            if requester is None:
                raise service.refuse_unverified()
            reply = service.answer(requester, _parse(body))
        except ReadError as error:
            self._reply(STATUSES[error.code], _json({"detail": _REFUSAL_TEXT, "code": error.code}))
        else:
            self._reply(200, reply)

    def _body(self) -> bytes | None:
        """Return the body, or None if it has no single valid length, is incomplete or is too large."""
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or "Transfer-Encoding" in self.headers or not re.fullmatch(r"[0-9]{1,9}", lengths[0]):
            return None
        length = int(lengths[0])
        body = self.rfile.read(min(length, _MAX_DISCARDED_BYTES))
        return body if len(body) == length <= MAX_BODY_BYTES else None

    def _headers(self) -> SimpleNamespace:
        # The shared checks refuse a repeated header, which they find only with this method.
        return SimpleNamespace(getlist=partial(self.headers.get_all, failobj=[]))

    def _requester(self) -> str | None:
        # The parser stops at a malformed line, so a repeated header can be after it.
        if self.rfile.bare_cr or self.headers.defects:
            return None
        peer = SimpleNamespace(host=self.client_address[0])
        try:
            return self.server.extractor.extract(SimpleNamespace(client=peer, headers=self._headers())).identity
        except PermissionError:
            return None

    def _reply(self, status: int, body: bytes, content_type: str = "application/json") -> None:
        self.connection.settimeout(_TRANSFER_SECONDS)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Replace the page of the base class, which repeats a part of the request."""
        self.close_connection = True
        self._reply(code, _json({"detail": "the request is not valid"}))

    def version_string(self) -> str:
        return "privilege-broker"

    def log_message(self, *args: Any) -> None:
        """Write no access log. It would contain text from the caller."""


class ReadServer(socketserver.ThreadingTCPServer):
    """One thread for each connection, up to a fixed number. Each connection carries one request."""

    allow_reuse_address = True
    daemon_threads = True  # A stop does not wait for PVE.
    request_queue_size = MAX_CONNECTIONS

    def __init__(
        self,
        address: tuple[str, int],
        service: ReadService,
        extractor: TrustedProxyMtlsExtractor,
        monitoring_token: str = "",
    ) -> None:
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        self.service = service
        self.extractor = extractor
        self.monitoring_token = monitoring_token
        self._connections = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, _Handler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connections.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connections.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Log only the type. The base class writes the complete traceback."""
        error = sys.exc_info()[1]
        if not isinstance(error, OSError):  # Usually the caller closed the connection.
            _LOG.error("a connection failed with an unexpected %s", type(error).__name__)

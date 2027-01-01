"""The four calls of a pull executor to the broker, over mutual TLS with one pinned authority.

Each failed call raises one of three errors, so that a caller never has to guess:

- ``NotSentError``: no connection to a verified broker, so the broker did not get the call.
- ``BrokerRefusedError``: the broker refused the call.
- ``OutcomeUnknownError``: the call was sent, but there is no usable answer. For a claim, this is
  ``ClaimOutcomeUnknownError``: the broker can have given the only grant. Do not claim again. ``work`` names the
  request in ``recover_ids`` when the grant ended, and only ``recovery`` and ``result`` are then of use.

No error contains a path, an address or text of the reply. No proxy is used, and a redirect is not followed.
"""

from __future__ import annotations

import http.client
import json
import math
import re
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, TypeVar
from urllib.parse import urlsplit
from uuid import UUID

from ..core.canonical import unique_names
from ..core.version import version_headers
from .client import _refusal_code
from .executor import _ACTIONS, _CODE_RE, _RESULT_STATES, check_proposal
from .read_client import open_connection, pinned_context, read_body

_HOST = re.compile(r"[A-Za-z0-9._:-]+")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_CAPABILITY = re.compile(r"[a-z0-9._-]+")
_CANDIDATE_KEYS = frozenset({"request_id", "action", "target_kind", "target_id", "arguments_digest", "expires_at"})
#: The broker never lists more.
_WORK_LIMIT = 20
# Keep aligned with privilege_broker.pve.results.CONFLICTING_REPORTS; results.py needs the server extra.
_CONFLICTING_REPORTS = "CONFLICTING_REPORTS"
_Parsed = TypeVar("_Parsed")


class ExecutorCallError(RuntimeError):
    """A call to the broker failed."""


class NotSentError(ExecutorCallError):
    """The broker did not get the call, so a later repetition is safe."""


class BrokerRefusedError(ExecutorCallError):
    """The broker refused the call with *status* and *code*. The code can be of a later release."""

    def __init__(self, status: int, code: str) -> None:
        super().__init__(f"the broker refused the call: HTTP {status}, {code}")
        self.status, self.code = status, code


class OutcomeUnknownError(ExecutorCallError):
    """The call was sent without a usable answer. ``work``, ``recovery`` and the same ``result`` can be repeated."""


class ClaimOutcomeUnknownError(OutcomeUnknownError):
    """The broker can have accepted the claim. Never claim this request again."""


@dataclass(frozen=True)
class Candidate:
    request_id: str
    action: str
    target_kind: str
    target_id: int
    arguments_digest: str
    expires_at: int


@dataclass(frozen=True)
class Work:
    candidates: tuple[Candidate, ...]
    recover_ids: tuple[str, ...]


def broker_address(url: str) -> tuple[str, int]:
    """Return the host and the port of an ``https://`` URL without a path, or raise ``ValueError``."""
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port
    plain = not (parts.path.strip("/") or parts.query or parts.fragment or "@" in parts.netloc)
    known = False
    with suppress(UnicodeError):
        # The name resolution refuses an empty or too long label with an error that is not an OSError.
        known = bool(_HOST.fullmatch(host) and host.encode("idna"))
    if parts.scheme != "https" or not plain or not known or port == 0:
        raise ValueError("the broker needs an https:// URL without a path")
    return host, port or 443


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("unknown form of a reply")


def _request_id(value: Any) -> str:
    _require(isinstance(value, str) and str(UUID(value)) == value)
    return value


def _members(raw: bytes, names: set[str]) -> dict[str, Any]:
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_names)
    _require(isinstance(data, dict) and data.keys() == names)
    return data


def _require_known(target_kind: str, action: str) -> None:
    _require(action in _ACTIONS.get(target_kind, ()))


def _candidate(row: Any) -> Candidate:
    _require(isinstance(row, dict) and row.keys() == _CANDIDATE_KEYS)
    found = Candidate(**row)
    _request_id(found.request_id)
    _require(all(isinstance(text, str) for text in (found.action, found.target_kind, found.arguments_digest)))
    _require_known(found.target_kind, found.action)
    _require(bool(_DIGEST.fullmatch(found.arguments_digest)))
    _require(all(type(number) is int and number > 0 for number in (found.target_id, found.expires_at)))
    return found


def _work(raw: bytes) -> Work:
    data = _members(raw, {"candidates", "recover_ids"})
    _require(all(isinstance(rows, list) and len(rows) <= _WORK_LIMIT for rows in data.values()))
    return Work(tuple(map(_candidate, data["candidates"])), tuple(map(_request_id, data["recover_ids"])))


def _recovery(raw: bytes) -> tuple[dict[str, Any], bool]:
    data = _members(raw, {"proposal", "read_back_permitted"})
    _require(type(data["read_back_permitted"]) is bool)
    proposal = check_proposal(data["proposal"])
    _require_known(proposal["target_kind"], proposal["action"])
    return proposal, data["read_back_permitted"]


class ExecutorClient:
    """The calls of one executor. *address* is from :func:`broker_address`, and *timeout* is for one complete call.

    The time limit does not cover the name resolution of the system.
    """

    def __init__(
        self, address: tuple[str, int], *, ca_path: str, cert_path: str, key_path: str,
        capabilities: tuple[str, ...] = ("ct.lifecycle",), timeout: float = 15.0,
    ) -> None:  # fmt: skip
        if not capabilities or not all(map(_CAPABILITY.fullmatch, capabilities)):
            raise ValueError("a capability name is invalid")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or (isinstance(timeout, float) and not math.isfinite(timeout))
            or timeout <= 0
        ):
            raise ValueError("the timeout must be a positive finite number")
        self._address, self._timeout = address, timeout
        part, reason = "CA file", None
        try:
            self._context = pinned_context(ca_path)
            part = "certificate or key file"
            self._context.load_cert_chain(cert_path, key_path)
        except OSError as error:
            reason = error.strerror or "it is not usable"
        if reason:
            # Raised outside the handler: the first error can have the path of the key.
            raise ValueError(f"the {part} of the executor cannot be used: {reason}")
        self._headers = version_headers("pve-executor") | {"X-PVE-Executor-Capabilities": ",".join(capabilities)}
        self._claimed: set[str] = set()

    def work(self) -> Work:
        """Return the requests that this executor can claim, and its claims that need a recovery."""
        return self._parsed(_work, self._call("GET", "/v1/pve/work"))

    def claim(self, request_id: str) -> bytes:
        """Claim the request and return the reply for ``accept_grant``, which decides if it permits anything.

        After a reply, also an unusable one, and after ``ClaimOutcomeUnknownError``, this object sends no second claim
        for the request. After a restart, the broker refuses it. ``request_state_conflict`` can also mean that this
        executor has the claim: ``recover_ids`` then shows it.
        """
        path = self._path(request_id, "claim")
        if request_id in self._claimed:
            raise ClaimOutcomeUnknownError("this request was already claimed: use only the recovery")
        self._claimed.add(request_id)
        try:
            return self._call("POST", path)
        except OutcomeUnknownError as error:
            text = f"{error}: the claim can exist, use only the recovery"
        except (NotSentError, BrokerRefusedError):
            self._claimed.discard(request_id)
            raise
        raise ClaimOutcomeUnknownError(text)

    def recovery(self, request_id: str) -> tuple[dict[str, Any], bool]:
        """Return the proposal of an ended claim and if its target may still be read. This gives no authority."""
        return self._parsed(_recovery, self._call("GET", self._path(request_id, "recovery")))

    def result(self, request_id: str, state: str, code: str) -> None:
        """Report the *state* and *code* of ``ExecutionStore``. The same result can be sent again."""
        if state not in _RESULT_STATES or not _CODE_RE.match(code) or code == _CONFLICTING_REPORTS:
            raise ValueError("the result state or code is invalid")
        report = {"state": state.lower(), "code": code}

        def check(raw: bytes) -> None:
            data = _members(raw, {"request_id", "state", "code", "reported_at"})
            _require(type(data.pop("reported_at")) is int and data == report | {"request_id": request_id})

        self._parsed(check, self._call("POST", self._path(request_id, "result"), json.dumps(report).encode()))

    @staticmethod
    def _path(request_id: str, call: str) -> str:
        return f"/v1/pve/requests/{_request_id(request_id)}/{call}"

    @staticmethod
    def _parsed(parse: Callable[[bytes], _Parsed], raw: bytes) -> _Parsed:
        with suppress(ValueError, RecursionError):
            return parse(raw)
        # Raised outside the handler: the exception then has no link to an error with remote text.
        raise OutcomeUnknownError("the reply of the broker has an unknown form")

    def _call(self, method: str, path: str, body: bytes | None = None) -> bytes:
        headers = self._headers | ({"Content-Type": "application/json"} if body else {})
        deadline = time.monotonic() + self._timeout
        sent, answer = False, None
        with suppress(OSError), open_connection(*self._address, self._context, deadline) as connection:
            sent = True
            # The server controls the input from here, and http.client has no closed list of errors.
            with suppress(Exception):
                answer = self._exchange(connection, method, path, body, headers)
        if answer is None:
            if sent:
                raise OutcomeUnknownError("the broker gave no usable answer")
            raise NotSentError("no connection to the broker with a certificate of the configured authority")
        status, raw = answer
        if status == 200:
            return raw
        code = _refusal_code(raw)
        if 400 <= status < 500 and code:
            raise BrokerRefusedError(status, code)
        # Also a 4xx without a code: another server in front of the broker sent it.
        raise OutcomeUnknownError(f"the answer is not from the broker or is an error of it: HTTP {status}")

    @staticmethod
    def _exchange(
        connection: http.client.HTTPSConnection, method: str, path: str, body: bytes | None, headers: dict[str, str]
    ) -> tuple[int, bytes]:
        connection.request(method, path, body, headers)
        with connection.getresponse() as response:
            return response.status, read_body(response)

"""Readiness of the broker, and the access to the pages of the monitoring system.

A readiness check shows if the broker can store a decision. It gives no
authority, and it is not a reason to restart the service.

Starlette is imported only where a page is served, so that
``privilege-broker-state`` can use ``load_token`` without the server extra.
"""

from __future__ import annotations

import hmac
import os
import sqlite3
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from starlette.datastructures import Headers
    from starlette.responses import Response
    from starlette.types import ASGIApp, Receive, Scope, Send

    from .store import Store

MIN_TOKEN_LENGTH = 32
#: A small commit succeeds on a full disk, because it needs no new page.
MIN_FREE_BYTES = 16 * 1024 * 1024
#: Together with the time limit of the key check, below the usual 10 seconds of a scrape.
LOCK_WAIT_SECONDS = 2.0
WRITER_WAIT_MILLISECONDS = 1000
#: Many calls must not cause many commits or processes.
RESULT_SECONDS = 5.0

OK = "ok"
NOT_REQUIRED = "not_required"
_SQLITE_CODES = {
    sqlite3.SQLITE_BUSY: "busy",
    sqlite3.SQLITE_LOCKED: "busy",
    sqlite3.SQLITE_READONLY: "read_only",
    sqlite3.SQLITE_FULL: "full",
}

#: Returns a fixed code: ``ok``, ``not_required`` or the kind of the failure.
Check = Callable[[], str]


def load_token(path: Path) -> str:
    """Read the monitoring token. The error names neither the path nor the content."""
    try:
        token = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        raise ValueError("the token file cannot be read as ASCII text") from None
    _require_token(token)
    return token


def _require_token(token: str) -> None:
    if len(token) < MIN_TOKEN_LENGTH or not all("!" <= char <= "~" for char in token):
        raise ValueError(f"the token must have at least {MIN_TOKEN_LENGTH} printable ASCII characters and no spaces")


def has_token(headers: Headers, token: str) -> bool:
    """Check the one ``Authorization`` header. Only the ``getlist`` method of *headers* is used."""
    values = headers.getlist("authorization")
    if len(values) != 1:
        return False
    scheme, _, given = values[0].partition(" ")
    return scheme.lower() == "bearer" and hmac.compare_digest(given.encode("latin-1"), token.encode("ascii"))


def check_database(store: Store) -> str:
    """Commit one row on the connection that the decisions use."""
    if not store.lock.acquire(timeout=LOCK_WAIT_SECONDS):
        return "busy"
    try:
        wait = store.connection.execute("PRAGMA busy_timeout").fetchone()[0]
        store.connection.execute(f"PRAGMA busy_timeout = {WRITER_WAIT_MILLISECONDS}")
        try:
            with store.transaction():
                store.connection.execute(
                    "INSERT INTO broker_readiness (id, checked_at) VALUES (1, ?) "
                    "ON CONFLICT (id) DO UPDATE SET checked_at = excluded.checked_at",
                    (int(time.time()),),
                )
        finally:
            store.connection.execute(f"PRAGMA busy_timeout = {wait}")
    except sqlite3.Error as exc:
        return _SQLITE_CODES.get(getattr(exc, "sqlite_errorcode", 0) & 0xFF, "error")
    finally:
        store.lock.release()
    return OK


def free_bytes(directory: Path) -> int | None:
    """Return the space that the service account can use, or None without an answer."""
    try:
        status = os.statvfs(directory)
    except OSError:
        return None
    return status.f_bavail * status.f_frsize


def check_storage(directory: Path) -> str:
    free = free_bytes(directory)
    if free is None:
        return "error"
    return OK if free >= MIN_FREE_BYTES else "low"


def check_temporary_directory() -> str:
    """Write and remove a private file where certificate signing does."""
    try:
        with tempfile.NamedTemporaryFile() as file:
            file.write(b"readiness\n")
            file.flush()
    except OSError:
        return "unusable"
    return OK


class Readiness:
    """Run the checks one after the other, one call at a time, and keep the result for a short time."""

    def __init__(self, checks: Mapping[str, Check]) -> None:
        self._checks = dict(checks)
        self._lock = threading.Lock()
        self._codes: dict[str, str] = {}
        self._valid_until = 0.0

    def codes(self) -> dict[str, str]:
        with self._lock:
            if not self._codes or time.monotonic() >= self._valid_until:
                self._codes = {name: check() for name, check in self._checks.items()}
                self._valid_until = time.monotonic() + RESULT_SECONDS
            return dict(self._codes)

    def reply(self) -> Response:
        from starlette.responses import JSONResponse

        codes = self.codes()
        ready = all(code in (OK, NOT_REQUIRED) for code in codes.values())
        return JSONResponse(
            {"status": "ready" if ready else "not_ready", "checks": codes},
            status_code=200 if ready else 503,
            headers={"Cache-Control": "no-store"},
        )


#: Set in the scope of an answered call, so that the reply counter can name the page.
PAGE_KEY = "privilege_broker.monitoring_page"


class MonitoringLayer:
    """Answer *pages* for the correct token and pass on every other call.

    The router has no such routes. A caller without the token thus gets the reply
    for an unknown path: a route would show itself through its rate limit
    headers, its 405 reply, the redirect of a final slash and the API schema.
    """

    def __init__(self, app: ASGIApp, *, token: str, pages: Mapping[str, Callable[[], Response]]) -> None:
        _require_token(token)
        self._app = app
        self._token = token
        self._pages = dict(pages)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        from starlette.concurrency import run_in_threadpool
        from starlette.datastructures import Headers

        if (
            scope["type"] != "http"
            or scope["method"] != "GET"
            or scope["path"] not in self._pages
            or not has_token(Headers(scope=scope), self._token)
        ):
            await self._app(scope, receive, send)
            return
        scope[PAGE_KEY] = scope["path"]
        reply = await run_in_threadpool(self._pages[scope["path"]])
        await reply(scope, receive, send)

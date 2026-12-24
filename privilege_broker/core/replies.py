"""A counter of HTTP replies that keeps no text from a caller."""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Iterable, Mapping

from starlette.routing import BaseRoute, Match
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .monitoring import PAGE_KEY

UNMATCHED = "unmatched"
OTHER_METHOD = "other"
METHODS = frozenset({"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"})
UNHANDLED_ERROR = 500


class HttpReplies:
    """The totals of one process, for each route template, method and status."""

    def __init__(self, routes: Iterable[BaseRoute]) -> None:
        self._routes = tuple(routes)
        self._lock = threading.Lock()
        # Start with a zero for each unhandled error, so that the first one is an increase.
        self._totals: Counter[tuple[str, str, int]] = Counter(
            {
                (route.path, method, UNHANDLED_ERROR): 0
                for route in self._routes
                for method in getattr(route, "methods", None) or ()
            }
        )

    def add(self, route: str, method: str, status: int) -> None:
        with self._lock:
            self._totals[route, method if method in METHODS else OTHER_METHOD, status] += 1

    def samples(self) -> list[tuple[Mapping[str, str], int]]:
        with self._lock:
            totals = sorted(self._totals.items())
        return [
            ({"route": route, "method": method, "status": str(status)}, total)
            for (route, method, status), total in totals
        ]

    def template(self, scope: Scope) -> str:
        """Find the route as the router does. The router itself runs after some of the refusals."""
        partial = None
        for route in self._routes:
            match, _ = route.matches(scope)
            if match is Match.FULL:
                return route.path
            if match is Match.PARTIAL and partial is None:
                partial = route.path
        return partial or UNMATCHED


class ReplyCounterLayer:
    """Count each reply that starts. This must be the outermost layer of the application."""

    def __init__(self, app: ASGIApp, *, replies: HttpReplies) -> None:
        self._app = app
        self._replies = replies

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        route, method = self._replies.template(scope), scope["method"]
        started = False

        async def count(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                self._replies.add(scope.get(PAGE_KEY, route), method, message["status"])
            await send(message)

        try:
            await self._app(scope, receive, count)
        except Exception:
            # The framework sends the reply for this error outside every added layer.
            if not started:
                self._replies.add(scope.get(PAGE_KEY, route), method, UNHANDLED_ERROR)
            raise

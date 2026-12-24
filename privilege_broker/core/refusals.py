"""One format for each refusal: a text for a person and a stable code for a program."""

from __future__ import annotations

from enum import StrEnum

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from starlette.exceptions import HTTPException as RouterException


class Code(StrEnum):
    """The reasons that a client can use. A published value never changes its meaning.

    ``docs/configuration.md`` has the same list. A code must not tell a caller
    more than the status and the text of the refusal.
    """

    ACCESS_DENIED = "access_denied"
    BODY_TOO_LARGE = "body_too_large"
    CONNECTION_CLOSED = "connection_closed"
    INVALID_REQUEST = "invalid_request"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    RATE_LIMITED = "rate_limited"
    ROUTE_NOT_FOUND = "route_not_found"


class Refusal(HTTPException):
    """An HTTP refusal with a code."""

    def __init__(self, status_code: int, code: Code, detail: str) -> None:
        super().__init__(status_code, detail)
        self.code = code


_ROUTER_CODES = {404: Code.ROUTE_NOT_FOUND, 405: Code.METHOD_NOT_ALLOWED}


async def _refuse(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, RouterException)
    code = exc.code if isinstance(exc, Refusal) else None
    if type(exc) is RouterException:
        # Only the router raises this class itself. Our routes raise a subclass,
        # so an unknown request never looks like an unknown path.
        code = _ROUTER_CODES.get(exc.status_code)
    if code is None:
        return await http_exception_handler(request, exc)
    return JSONResponse({"detail": exc.detail, "code": code}, exc.status_code, headers=exc.headers)


def _refuse_rate(request: Request, exc: Exception) -> Response:
    """Keep the ``error`` member of slowapi for present clients.

    This must stay a normal function: slowapi also calls it from its middleware.
    """
    assert isinstance(exc, RateLimitExceeded)
    text = f"Rate limit exceeded: {exc.detail}"
    response = JSONResponse({"error": text, "detail": text, "code": Code.RATE_LIMITED}, 429)
    return request.app.state.limiter._inject_headers(response, request.state.view_rate_limit)


def install_refusal_format(app: FastAPI) -> None:
    """Answer each refusal of a route, of the router and of the request limiter in one format."""
    app.add_exception_handler(RouterException, _refuse)
    app.add_exception_handler(RateLimitExceeded, _refuse_rate)

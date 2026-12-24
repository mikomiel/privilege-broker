"""One size limit and one refusal format for every HTTP request body."""

from __future__ import annotations

import json
import math
from collections.abc import AsyncGenerator, Awaitable, Callable
from typing import Annotated, Any

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import JsonValue, ValidationError, ValidatorFunctionWrapHandler, WrapValidator
from starlette.requests import ClientDisconnect

from .codes import Code
from .refusals import Refusal

#: A UniFi proposal has at most 32 KiB in canonical JSON. The same proposal is at
#: most six times as long when a client escapes each character as ``\\uXXXX``.
MAX_REQUEST_BODY_BYTES = 256 * 1024

_MAX_REPORTED_FIELDS = 20


class InputError(ValueError):
    """A refusal with a fixed text that the caller may read.

    Never put a part of the input in the text. The reply does not show the text
    of any other error, because library errors often repeat the input.
    """


class _BodyTooLarge(Exception):
    pass


class _BoundedRequest(Request):
    async def stream(self) -> AsyncGenerator[bytes, None]:
        size = 0
        async for chunk in super().stream():
            size += len(chunk)
            if size > MAX_REQUEST_BODY_BYTES:
                raise _BodyTooLarge
            yield chunk

    async def json(self) -> Any:
        try:
            body = await super().json()
            _check_json(body)
        except json.JSONDecodeError:
            raise
        except (ValueError, RecursionError) as reason:
            # Bytes that are not UTF-8, a very long number or very deep nesting, and our
            # own checks. FastAPI answers any other error from here with 400 and not with 422.
            raise json.JSONDecodeError(reason, "", 0) from None  # type: ignore[arg-type]
        return body


def _count(request: Request, endpoint: Callable[..., Any]) -> None:
    """Count a call that is refused before its route runs, or raise the refusal for the limit.

    The decorator of the route counts a call only when the route runs. A route
    without a decorator was already counted by the middleware.
    """
    if not hasattr(request.state, "view_rate_limit"):
        request.app.state.limiter._check_request_limit(request, endpoint, False)


class _BoundedBodyRoute(APIRoute):
    """Read the complete body, within the limit, before a dependency or the route runs.

    ``FastAPI(max_body_size=...)`` acts only when something reads the body, so a
    route without a body model would run first and be refused afterwards.
    """

    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
        handle = super().get_route_handler()

        async def bounded(request: Request) -> Response:
            request = _BoundedRequest(request.scope, request.receive)
            try:
                await request.body()
            except _BodyTooLarge:
                _count(request, self.endpoint)
                raise Refusal(413, Code.BODY_TOO_LARGE, "the request body is too large") from None
            except ClientDisconnect:
                raise Refusal(400, Code.CONNECTION_CLOSED, "the client closed the connection") from None
            try:
                return await handle(request)
            except RequestValidationError:
                _count(request, self.endpoint)
                raise

        return bounded


async def _refuse_invalid(request: Request, exc: Exception) -> JSONResponse:
    """Name the place and the type of each error and our own reason, but never repeat the input."""
    assert isinstance(exc, RequestValidationError)
    fields = []
    for error in exc.errors()[:_MAX_REPORTED_FIELDS]:
        location = list(error["loc"])
        if error["type"] == "extra_forbidden":
            location.pop()  # The caller chose this name.
        field = {"location": location, "type": error["type"]}
        reason = error.get("ctx", {}).get("error")
        if isinstance(reason, InputError):
            field["message"] = str(reason)
        fields.append(field)
    return JSONResponse(
        {"detail": "the request is not valid", "code": Code.INVALID_REQUEST, "fields": fields}, status_code=422
    )


def install_request_body_rules(app: FastAPI) -> None:
    """Apply the limit and the refusal format. Call this before a route is added."""
    app.router.route_class = _BoundedBodyRoute
    app.add_exception_handler(RequestValidationError, _refuse_invalid)


def _check_json(value: Any) -> None:
    """Refuse values that Python reads from JSON but cannot write as UTF-8 JSON."""
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            pending.extend(item)
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, float) and not math.isfinite(item):
            raise InputError("numbers must be finite")
        elif isinstance(item, str) and any("\ud800" <= char <= "\udfff" for char in item):
            raise InputError("text must be valid Unicode")


def _hide_names(value: Any, validate: ValidatorFunctionWrapHandler) -> Any:
    try:
        return validate(value)
    except ValidationError:
        # The location inside the object would repeat names that the caller chose.
        raise InputError("the value is not a valid JSON object") from None


#: An object from the caller whose keys the broker does not declare. A body model
#: must use this type and not ``dict``, because an error in a ``dict`` names the key.
JsonObject = Annotated[dict[str, JsonValue], WrapValidator(_hide_names)]

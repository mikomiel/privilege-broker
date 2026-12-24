"""Request bodies: the size limit, values that are not valid JSON text, and the refusal format."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Mapping
from typing import Annotated, Any, get_args, get_origin

import pytest
from fastapi import Body, FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import AfterValidator, BaseModel, JsonValue
from slowapi import Limiter
from slowapi.util import get_remote_address
from test_operator_ui import ORIGIN, PVE_REQ, UNIFI_OP, _make_app, _ssh_pubkey
from test_unifi import OPERATOR, REQUESTER, app_at, proposal

from privilege_broker.core.request_body import (
    MAX_REQUEST_BODY_BYTES,
    InputError,
    JsonObject,
    install_request_body_rules,
)
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.unifi import API_PREFIX, MAX_PROPOSAL_BYTES, _canonical

PVE_PREFIX = "/v1/broker/requests"
UNKNOWN_ID = "a0000000-0000-4000-8000-0000000000ff"
MARK = "submitted-by-the-caller"
JSON = {"content-type": "application/json"}


@pytest.fixture
def console(tmp_path):
    store, client = _make_app(tmp_path)
    yield store, TestClient(client.app, base_url=ORIGIN, client=("127.0.0.1", 1), raise_server_exceptions=False)
    store.close()


@pytest.fixture
def unifi(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    yield store, client
    store.close()


def _pve_body(**changes) -> dict:
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo"}
    return {**body, "ssh_public_key": _ssh_pubkey(), **changes}


def _chunks(size: int):
    while size > 0:
        yield b" " * min(size, 65_536)
        size -= 65_536


def _escaped(value: object) -> str:
    """Write each character of each string as a JSON escape, the longest form without spaces."""
    text = json.dumps(value, separators=(",", ":"))
    return re.sub(r'"([^"]*)"', lambda match: '"' + "".join(f"\\u{ord(c):04x}" for c in match[1]) + '"', text)


def _largest_proposal() -> dict:
    body = proposal()
    body["after"]["description"] = ""
    body["after"]["description"] = "x" * (MAX_PROPOSAL_BYTES - len(_canonical(body)))
    assert len(_canonical(body)) == MAX_PROPOSAL_BYTES
    return body


def test_the_largest_unifi_proposal_is_accepted_in_its_longest_form(unifi):
    _, client = unifi
    body = _largest_proposal()
    raw = _escaped(body).encode()
    assert json.loads(raw) == body
    assert 5.9 * MAX_PROPOSAL_BYTES < len(raw) < MAX_REQUEST_BODY_BYTES

    assert client.post(API_PREFIX, content=raw, headers={**REQUESTER, **JSON}).status_code == 201
    chunked = client.post(API_PREFIX, content=iter([raw[:1000], raw[1000:]]), headers={**REQUESTER, **JSON})
    assert chunked.status_code == 201
    body["after"]["description"] += "x"
    assert client.post(API_PREFIX, json=body, headers=REQUESTER).status_code == 413


@pytest.mark.parametrize("chunked", [False, True])
def test_every_route_refuses_a_large_body_before_it_uses_the_store(console, chunked):
    store, client = console
    routes = [
        (method, re.sub(r"\{\w+\}", UNKNOWN_ID, route.path))
        for route in client.app.routes
        for method in route.methods - {"HEAD"}
        if not route.path.startswith("/openapi")
    ]
    assert {("POST", f"{PVE_PREFIX}/{UNKNOWN_ID}/denial"), ("POST", "/v1/operator/logout")} <= set(routes)
    statements: list[str] = []
    store.connection.set_trace_callback(statements.append)
    for method, path in routes:
        size = MAX_REQUEST_BODY_BYTES + 1
        content = _chunks(size) if chunked else b" " * size
        response = client.request(method, path, content=content, headers={**UNIFI_OP, **JSON})
        assert (response.status_code, response.json()) == (
            413,
            {"detail": "the request body is too large", "code": "body_too_large"},
        ), path
        assert ("content-length" in response.request.headers) is not chunked
    assert statements == []


def test_a_body_at_the_limit_is_read(console):
    _, client = console
    raw = json.dumps(_pve_body()).encode().ljust(MAX_REQUEST_BODY_BYTES)
    assert client.post(PVE_PREFIX, content=raw, headers={**PVE_REQ, **JSON}).status_code == 201


def test_a_large_body_counts_against_the_limit_of_the_route(console):
    _, client = console
    large = b" " * (MAX_REQUEST_BODY_BYTES + 1)

    # A browser route and an mTLS route with their own limits.
    url = f"{PVE_PREFIX}/{UNKNOWN_ID}/denial"
    assert [client.post(url, content=large).status_code for _ in range(4)] == [413, 413, 413, 429]
    created = [client.post(PVE_PREFIX, content=large, headers=PVE_REQ).status_code for _ in range(10)]
    assert created == [413] * 10
    assert client.post(PVE_PREFIX, json=_pve_body(), headers=PVE_REQ).status_code == 429

    # The default limit applies here, and one call is one count.
    url = f"{API_PREFIX}/{UNKNOWN_ID}/approval"
    refused = [client.post(url, content=large, headers=UNIFI_OP) for _ in range(2)]
    assert [response.headers["x-ratelimit-remaining"] for response in refused] == ["59", "58"]


INVALID_BODIES = {
    "syntax": b"{",
    "utf-8": b'{"reason": "\xff"}',
    "long number": b'{"ct_id": ' + b"1" * 5000 + b"}",
    "deep nesting": b"[" * 100_000,
    "not finite": b'{"ct_id": NaN}',
    "unknown field": b'{"x": 1}',
    "no body": b"",
}


@pytest.mark.parametrize("raw", INVALID_BODIES.values(), ids=INVALID_BODIES)
def test_a_body_that_is_not_valid_counts_against_the_limit_of_the_route(console, raw):
    _, client = console

    def send(url: str, headers: dict, count: int) -> list[int]:
        return [client.post(url, content=raw, headers={**headers, **JSON}).status_code for _ in range(count)]

    # A browser route and an mTLS route with their own limits.
    assert send(f"{PVE_PREFIX}/{UNKNOWN_ID}/approval", {}, 6) == [422] * 5 + [429]
    assert send(PVE_PREFIX, PVE_REQ, 10) == [422] * 10
    assert client.post(PVE_PREFIX, json=_pve_body(), headers=PVE_REQ).status_code == 429


def test_one_invalid_call_is_one_count_with_the_default_limit(console):
    _, client = console
    url = f"/v1/broker/enrollments/{UNKNOWN_ID}/complete"
    refused = [client.post(url, content=raw, headers=JSON) for raw in INVALID_BODIES.values()]
    assert [response.status_code for response in refused] == [422] * len(refused)
    remaining = [response.headers["x-ratelimit-remaining"] for response in refused]
    assert remaining == [str(59 - index) for index in range(len(refused))]


def test_an_invalid_call_of_an_agent_does_not_use_the_limit_of_a_browser(console):
    _, client = console
    url = f"{PVE_PREFIX}/{UNKNOWN_ID}/approval"
    sent = [client.post(url, content=b"{", headers={**PVE_REQ, **JSON}).status_code for _ in range(6)]
    assert sent == [422] * 5 + [429]
    assert client.post(url, content=b"{", headers=JSON).status_code == 422


@pytest.mark.parametrize("value", ["NaN", "-Infinity", "1e999", '"\\ud800"', '{"\\udfff": 1}', '["\\ud800x"]'])
def test_values_that_are_not_valid_json_text_get_422_on_every_route(console, value):
    store, client = console
    changes = store.connection.total_changes
    routes = [route for route in client.app.routes if isinstance(route, APIRoute) and route.dependant.body_params]
    assert len(routes) == 9
    reason = "text must be valid Unicode" if "ud" in value else "numbers must be finite"
    # The field is known on some routes, unknown on others, and always refused.
    fields = ("action", "ssh_public_key", "credential", "operator", "reason", "x")
    for route in routes:
        url = re.sub(r"\{\w+\}", UNKNOWN_ID, route.path)
        for field in fields:
            client.app.state.limiter.reset()
            response = client.post(url, content=f'{{"{field}": {value}}}', headers=JSON)
            assert response.status_code == 422, (url, field, response.text)
            assert response.json() == {
                "detail": "the request is not valid",
                "code": "invalid_request",
                "fields": [{"location": ["body", 0], "type": "json_invalid", "message": reason}],
            }
    assert store.connection.total_changes == changes


def test_text_with_a_surrogate_pair_is_valid(console):
    _, client = console
    raw = json.dumps(_pve_body(reason="\U0001f600"))
    assert "\\ud83d\\ude00" in raw
    assert client.post(PVE_PREFIX, content=raw, headers={**PVE_REQ, **JSON}).status_code == 201


def _open_objects(kind: object, metadata: tuple = ()) -> list[object]:
    """Return each part of a body type that takes any key and is not a JsonObject."""
    if any(item is JsonObject.__metadata__[0] for item in metadata):
        return []
    if get_origin(kind) is Annotated:
        return _open_objects(kind.__origin__, kind.__metadata__)
    if isinstance(kind, type) and issubclass(kind, BaseModel):
        found = [kind] if kind.model_config.get("extra") == "allow" else []
        return found + [
            item
            for field in kind.model_fields.values()
            for item in _open_objects(field.annotation, tuple(field.metadata))
        ]
    if (get_origin(kind) or kind) in (dict, Mapping, Any, JsonValue):
        return [kind]
    return [item for part in get_args(kind) for item in _open_objects(part)]


def test_no_route_takes_an_open_object_that_is_not_a_json_object(console):
    class Nested(BaseModel):
        values: list[dict[str, str]] | None

    assert _open_objects(dict[str, str]) and _open_objects(Nested) and _open_objects(Nested | int)
    assert _open_objects(JsonObject | None) == []
    params = [
        (route.path, param.field_info)
        for route in console[1].app.routes
        if isinstance(route, APIRoute)
        for param in route.dependant.body_params
    ]
    assert len(params) == 9
    for path, info in params:
        assert _open_objects(info.annotation, tuple(info.metadata)) == [], path


def test_a_certificate_request_ignores_other_fields_and_needs_a_key(console):
    _, client = console
    url = f"{PVE_PREFIX}/{UNKNOWN_ID}/certificate"
    for body in ({}, {"ssh_public_key": ""}, {MARK: [MARK], "serial": 7}):
        response = client.post(url, json=body, headers=PVE_REQ)
        expected = {"detail": "ssh_public_key is required", "code": "invalid_request"}
        assert (response.status_code, response.json()) == (400, expected)
    assert client.post(url, json={"ssh_public_key": _ssh_pubkey(), "serial": 7}, headers=PVE_REQ).status_code == 409


def test_a_client_that_disconnects_gets_400_and_no_traceback(console):
    store, client = console
    sent: list[dict] = []
    parts = iter([{"type": "http.request", "body": b"{", "more_body": True}, {"type": "http.disconnect"}])
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "https",
             "path": PVE_PREFIX, "raw_path": PVE_PREFIX.encode(), "query_string": b"", "root_path": "",
             "headers": [(b"content-type", b"application/json")], "client": ("127.0.0.1", 1), "server": ("x", 443)}

    async def receive() -> dict:
        return next(parts, {"type": "http.disconnect"})

    async def send(message: dict) -> None:
        sent.append(message)

    changes = store.connection.total_changes
    asyncio.run(client.app(scope, receive, send))
    assert sent[0]["status"] == 400
    assert json.loads(sent[1]["body"]) == {
        "detail": "the client closed the connection",
        "code": "connection_closed",
    }
    assert store.connection.total_changes == changes


def test_a_refusal_does_not_repeat_the_input(unifi, console):
    _, client = unifi
    nested: object = MARK
    for _ in range(300):
        nested = {MARK: nested}
    after = proposal()["after"]
    traffic_list = {"operation": "traffic_list_create", "site_id": UNKNOWN_ID, "list_id": None, "before": None,
                    "reason": "r", "after": {"name": "n", "type": "IPV4_ADDRESSES",
                                             "items": [{"type": "IP_ADDRESS", "value": MARK}]}}
    refused = [
        client.post(API_PREFIX, json=body, headers=REQUESTER)
        for body in (
            {**proposal(), MARK: MARK},
            {**proposal(), "operation": MARK},
            {**proposal(), "policy_id": MARK},
            {**proposal(), "order": {MARK: MARK, "beforeSystemDefined": [MARK] * 50}},
            {**proposal(), "after": {**after, MARK: nested}},
            traffic_list,
            MARK,
        )
    ]
    refused.append(client.post(API_PREFIX, content=f'{{"{MARK}"', headers={**REQUESTER, **JSON}))
    refused.append(client.get(f"{API_PREFIX}/{MARK}/status", headers=OPERATOR))
    refused += [
        console[1].post(f"{PVE_PREFIX}/{UNKNOWN_ID}/certificate", json=body, headers=PVE_REQ)
        for body in ({"ssh_public_key": [MARK]}, {"ssh_public_key": {MARK: MARK}, MARK: 1})
    ]
    refused.append(console[1].post(PVE_PREFIX, json=_pve_body(ct_id=MARK, reason=MARK * 50), headers=PVE_REQ))
    for response in refused:
        assert response.status_code == 422
        assert MARK not in response.text
        body = response.json()
        assert set(body) == {"detail", "code", "fields"}
        assert isinstance(body["detail"], str)
        assert 1 <= len(body["fields"]) <= 20
        assert all(set(field) == {"location", "type"} for field in body["fields"][1:])
        assert len(response.content) < 2500
    # An invalid address: the library text repeats it, so there is no message.
    assert refused[5].json()["fields"] == [{"location": ["body", "traffic_list_create"], "type": "value_error"}]
    assert refused[-1].json()["fields"] == [
        {"location": ["body", "ct_id"], "type": "int_type"},
        {"location": ["body", "reason"], "type": "string_too_long"},
    ]


def test_a_refusal_gives_the_fixed_reason_of_an_own_check(unifi):
    _, client = unifi
    order = {"beforeSystemDefined": [UNKNOWN_ID], "afterSystemDefined": []}
    body = {"operation": "reorder", "target": proposal()["target"], "order": order, "after_order": order}
    body["reason"] = "r"
    response = client.post(API_PREFIX, json=body, headers=REQUESTER)
    assert (response.status_code, response.json()) == (
        422,
        {
            "detail": "the request is not valid",
            "code": "invalid_request",
            "fields": [
                {
                    "location": ["body", "reorder"],
                    "type": "value_error",
                    "message": "reorder must change the current ordering",
                }
            ],
        },
    )


@pytest.mark.parametrize(("error", "shown"), [(ValueError, False), (InputError, True)])
def test_only_an_input_error_shows_its_text(error, shown):
    def refuse(value: str) -> str:
        raise error("the text of the check")

    app = FastAPI()
    app.state.limiter = Limiter(key_func=get_remote_address)
    install_request_body_rules(app)

    def route(body) -> None: ...

    # Text annotations cannot name the local function.
    route.__annotations__ = {"body": Annotated[str, Body(), AfterValidator(refuse)]}
    app.post("/")(route)

    response = TestClient(app).post("/", json="x")
    expected = {"location": ["body"], "type": "value_error", **({"message": "the text of the check"} if shown else {})}
    assert (response.status_code, response.json()["fields"]) == (422, [expected])

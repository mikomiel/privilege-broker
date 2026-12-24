"""Request bodies: the size limit, values that are not valid JSON text, and the refusal format."""

from __future__ import annotations

import json
import re
from typing import Annotated

import pytest
from fastapi import Body, FastAPI
from fastapi.testclient import TestClient
from pydantic import AfterValidator
from test_operator_ui import ORIGIN, PVE_REQ, UNIFI_OP, _make_app, _ssh_pubkey
from test_unifi import OPERATOR, REQUESTER, app_at, proposal

from privilege_broker.core.request_body import MAX_REQUEST_BODY_BYTES, InputError, install_request_body_rules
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
        assert (response.status_code, response.json()) == (413, {"detail": "the request body is too large"}), path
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


@pytest.mark.parametrize("value", ["NaN", "-Infinity", "1e999", '"\\ud800"', '{"\\udfff": 1}', '["\\ud800x"]'])
def test_values_that_are_not_valid_json_text_get_422(console, value):
    store, client = console
    changes = store.connection.total_changes
    credential = f'{{"credential": {{"id": "a", "x": {value}}}}}'
    pve = json.dumps(_pve_body(reason=0)).replace('"reason": 0', f'"reason": {value}')
    rule = json.dumps(_largest_proposal()).replace('"enabled": false', f'"enabled": false, "x": {value}')
    for url, raw, headers, location in (
        (PVE_PREFIX, pve, PVE_REQ, ["body", "reason"]),
        (f"{PVE_PREFIX}/{UNKNOWN_ID}/approval", credential, {}, ["body", "credential"]),
        (f"{API_PREFIX}/{UNKNOWN_ID}/approval", credential, UNIFI_OP, ["body", "credential"]),
        ("/v1/operator/session", credential, UNIFI_OP, ["body", "credential"]),
        (API_PREFIX, rule, {**PVE_REQ, "x-pve-broker-mtls-identity": "unifi-req",
                            "x-pve-broker-mtls-source-ip": "192.0.2.10"}, ["body", "create", "after"]),
    ):
        response = client.post(url, content=raw, headers={**headers, **JSON})
        assert response.status_code == 422, (url, response.text)
        assert response.json()["detail"] == "the request is not valid"
        assert location in [field["location"] for field in response.json()["fields"]]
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
    refused.append(console[1].post(PVE_PREFIX, json=_pve_body(ct_id=MARK, reason=MARK * 50), headers=PVE_REQ))
    for response in refused:
        assert response.status_code == 422
        assert MARK not in response.text
        body = response.json()
        assert set(body) == {"detail", "fields"}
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
    install_request_body_rules(app)

    def route(body) -> None: ...

    # Text annotations cannot name the local function.
    route.__annotations__ = {"body": Annotated[str, Body(), AfterValidator(refuse)]}
    app.post("/")(route)

    response = TestClient(app).post("/", json="x")
    expected = {"location": ["body"], "type": "value_error", **({"message": "the text of the check"} if shown else {})}
    assert (response.status_code, response.json()["fields"]) == (422, [expected])

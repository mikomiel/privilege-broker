"""Refusals: one format, one stable code for each reason, and unchanged statuses and texts."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_operator_ui import ORIGIN, PVE_REQ, _make_app
from test_unifi import REQUESTER, app_at

import privilege_broker
from privilege_broker.core.codes import Code
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.unifi import API_PREFIX

PVE_PREFIX = "/v1/broker/requests"
UNKNOWN_ID = "a0000000-0000-4000-8000-0000000000ff"
DOCUMENT = Path(__file__).parents[1] / "docs" / "configuration.md"


@pytest.fixture
def client(tmp_path):
    store, made = _make_app(tmp_path)
    yield TestClient(made.app, base_url=ORIGIN, client=("127.0.0.1", 1), raise_server_exceptions=False)
    store.close()


def test_the_document_lists_each_code() -> None:
    section = DOCUMENT.read_text(encoding="utf-8").split("### Refusal codes\n")[1].split("\n### ")[0]
    assert re.findall(r"^\| `(\w+)` \|", section, re.M) == sorted(Code)
    assert all(re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) for code in Code)


@pytest.mark.parametrize(
    ("method", "path", "headers", "status", "expected"),
    [
        ("GET", "/unknown", {}, 404, {"detail": "Not Found", "code": "route_not_found"}),
        ("PUT", PVE_PREFIX, {}, 405, {"detail": "Method Not Allowed", "code": "method_not_allowed"}),
        ("GET", f"{PVE_PREFIX}/{UNKNOWN_ID}", {}, 403,
         {"detail": "not authorized", "code": "access_denied"}),
        ("GET", f"{PVE_PREFIX}/{UNKNOWN_ID}/status", PVE_REQ, 403,
         {"detail": "an agent identity cannot use the operator routes", "code": "access_denied"}),
        ("GET", f"{API_PREFIX}/{UNKNOWN_ID}", {}, 403,
         {"detail": "UniFi broker client is not authorized", "code": "access_denied"}),
    ],
)
def test_a_refusal_keeps_its_status_and_text_and_has_a_code(client, method, path, headers, status, expected):
    response = client.request(method, path, headers=headers)
    assert (response.status_code, response.json()) == (status, expected)


def test_a_wrong_method_still_names_the_permitted_one(client):
    assert client.put(PVE_PREFIX).headers["allow"] == "POST"


@pytest.mark.parametrize(
    ("path", "limit"),
    [
        (f"{PVE_PREFIX}/{UNKNOWN_ID}/denial", 3),  # The decorator of the route counts.
        (f"/v1/broker/enrollments/{UNKNOWN_ID}/complete", 60),  # The middleware counts.
    ],
)
def test_the_limiter_keeps_its_former_member_and_headers(client, path, limit):
    replies = [client.post(path) for _ in range(limit + 1)]
    assert 429 not in {reply.status_code for reply in replies[:-1]}
    body = replies[-1].json()
    text = f"Rate limit exceeded: {limit} per 1 minute"
    assert (replies[-1].status_code, body) == (429, {"error": text, "detail": text, "code": "rate_limited"})
    assert replies[-1].headers["x-ratelimit-remaining"] == "0"
    assert "retry-after" in replies[-1].headers


def test_an_unknown_request_is_not_an_unknown_path(tmp_path):
    store, client = app_at(tmp_path / "broker.sqlite", LeaseSigner.generate())
    response = client.get(f"{API_PREFIX}/{UNKNOWN_ID}", headers=REQUESTER)
    assert response.status_code == 404
    assert response.json()["detail"] == "request not found"
    assert response.json()["code"] == "request_not_found"
    store.close()


# The functions that can raise a plain error. It is not a refusal of a request:
# the configuration is wrong, or the caller turns the error into a refusal.
PLAIN_ERRORS = {
    "core/algorithms.py": {"check_new_key"},
    "core/authenticator_data.py": {"_check_authenticator_data", "_response_bytes", "_scan", "check_registration"},
    "core/canonical.py": {"unique_names"},
    "core/identity.py": {"__init__", "extract", "extractor_from_json"},
    "core/monitoring.py": {"_require_token", "load_token"},
    "core/private_file.py": {"read_private_file"},
    "core/state_command.py": {"tcp_port"},
    "pve/service.py": {"_new_public_key", "_secret_setting", "create_broker_app", "read_settings", "verify"},
    "ui/operator.py": {"validate_session_ttl"},
    "unifi.py": {"_operation_capability", "check_identities", "install_unifi_routes"},
}
#: The modules that build the replies with a code, and the one whose 503 reply is
#: a readiness report for the operator and not a refusal.
FORMAT = {"core/closed.py", "core/refusals.py", "core/request_body.py", "core/monitoring.py"}


def _refusals_without_a_code(source: str) -> tuple[list[int], set[str]]:
    """Return the lines with an HTTP refusal, and the functions that raise a plain error."""
    lines: list[int] = []
    functions: set[str] = set()

    def visit(node: ast.AST, function: str) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            function = node.name
        if isinstance(node, ast.Call):
            name = ast.unparse(node.func).rpartition(".")[2]
            status = len(node.args) > 1 or any(word.arg == "status_code" for word in node.keywords)
            if name in {"HTTPException", "RouterException"} or (name.endswith("Response") and status):
                lines.append(node.lineno)
        if isinstance(node, ast.Raise) and node.exc is not None:
            raised = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            if ast.unparse(raised) in {"ValueError", "PermissionError"}:
                functions.add(function)
        for child in ast.iter_child_nodes(node):
            visit(child, function)

    visit(ast.parse(source), "")
    return lines, functions


def test_each_refusal_in_the_source_has_a_code() -> None:
    """A plain error reaches the client as `internal_error`, so no refusal may use one."""
    root = Path(privilege_broker.__file__).parent
    paths = [*root.glob("core/*.py"), *(root / name for name in ("pve/service.py", "ui/operator.py", "unifi.py"))]
    found = {path.relative_to(root).as_posix(): _refusals_without_a_code(path.read_text("utf-8")) for path in paths}
    assert {name: lines for name, (lines, _) in found.items() if lines and name not in FORMAT} == {}
    assert {name: functions for name, (_, functions) in found.items() if functions} == PLAIN_ERRORS


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("def f():\n    raise HTTPException(409, 'x')", ([2], set())),
        ("def f():\n    raise fastapi.HTTPException(status_code=409)", ([2], set())),
        ("def f():\n    return JSONResponse({}, status_code=409)", ([2], set())),
        ("def f():\n    raise ValueError('x') from None", ([], {"f"})),
        ("def f():\n    raise Refusal(409, code, 'x')\n    return JSONResponse({}, headers={})", ([], set())),
    ],
)
def test_the_source_check_finds_a_refusal_without_a_code(source, expected) -> None:
    assert _refusals_without_a_code(source) == expected

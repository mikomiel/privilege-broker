"""The version of the service: in the metrics and for a signed-in admin, and in no open reply."""

from __future__ import annotations

import io
import itertools
import re
import ssl
import urllib.error
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as installed_version
from unittest.mock import Mock

import pytest
from starlette.datastructures import Headers
from test_operator_ui import ORIGIN, PVE_REQ, UNIFI_REQ, _make_app, _sign_in, _ssh_pubkey

from privilege_broker.core import version
from privilege_broker.core.closed import CLOSED_FILES
from privilege_broker.pve.client import BrokerClient, BrokerClientConfig
from privilege_broker.pve.worker import WorkerConfig, run
from privilege_broker.ui.operator import _component_list

#: No static text of a page can contain this by chance.
MARKER = "987.654.321+marker"
TOKEN = "synthetic-monitoring-token-000000"
MONITORING = {"Authorization": f"Bearer {TOKEN}"}
UNIFI_EXECUTOR = {"x-pve-broker-mtls-identity": "unifi-exec", "x-pve-broker-mtls-source-ip": "192.0.2.11"}


@pytest.fixture
def metadata(monkeypatch):
    """Replace what the package metadata gives, and count the reads."""
    reads: list[str] = []

    def give(value) -> list[str]:
        def read(name: str):
            reads.append(name)
            if isinstance(value, Exception):
                raise value
            return value

        monkeypatch.setattr(version, "version", read)
        version.package_version.cache_clear()
        return reads

    yield give
    version.package_version.cache_clear()


def test_version_of_the_installed_package_is_read_once(metadata) -> None:
    version.package_version.cache_clear()
    assert version.package_version() == installed_version("privilege-broker")
    reads = metadata("1.2.3")
    assert [version.package_version(), version.package_version()] == ["1.2.3", "1.2.3"]
    assert reads == ["privilege-broker"]


@pytest.mark.parametrize(
    "value",
    [PackageNotFoundError("privilege-broker"), KeyError("Version"), None, "", '1"} 1\nforged 2', "1<b>", "1" * 65],
    ids=["absent", "damaged", "none", "empty", "label", "markup", "long"],
)
def test_unusable_metadata_gives_a_fixed_text(metadata, tmp_path, value) -> None:
    metadata(value)
    store, client = _make_app(tmp_path, monitoring_token=TOKEN)
    try:
        text = client.get("/metrics", headers=MONITORING).text
        assert 'privilege_broker_build_info{version="unknown"} 1' in text.splitlines()
        assert "forged" not in text
    finally:
        store.close()


def test_metrics_and_console_of_an_admin_show_the_version(metadata, tmp_path) -> None:
    metadata(MARKER)
    store, client = _make_app(tmp_path, monitoring_token=TOKEN)
    try:
        text = client.get("/metrics", headers=MONITORING).text
        assert f'privilege_broker_build_info{{version="{MARKER}"}} 1' in text.splitlines()
        assert MARKER not in client.get("/").text
        _sign_in(client)
        assert f"Version {MARKER}<" in client.get("/").text
        assert client.post("/v1/operator/logout", headers={"origin": ORIGIN}).status_code == 200
        assert MARKER not in client.get("/").text
    finally:
        store.close()


@pytest.mark.parametrize("with_passkey", [True, False], ids=["passkey", "bootstrap"])
def test_no_reply_without_authentication_has_the_version(metadata, tmp_path, with_passkey) -> None:
    metadata(MARKER)
    store, client = _make_app(
        tmp_path, with_passkey=with_passkey, monitoring_token=TOKEN, admin_management_enabled=True
    )

    def check(method: str, path: str, headers: dict[str, str]) -> None:
        for body in (None, {}):
            reply = client.request(method, path, headers=headers, json=body)
            seen = f"{reply.text}\n{reply.headers}"
            assert MARKER not in seen, (method, path, reply.status_code)

    try:
        calls = [
            (method, re.sub(r"\{[^}]*\}", "a0000000-0000-4000-8000-0000000000ff", route.path))
            for route in client.app.routes
            for method in route.methods
        ]
        paths = {path for _, path in calls}
        assert {"/", "/health", "/openapi.json", "/security", "/v1/broker/register"} <= paths
        calls += [("GET", "/ready"), ("GET", "/metrics"), ("GET", "/unknown"), ("PUT", "/health")]
        for method, path in calls:
            for headers in ({}, {"origin": ORIGIN}, {"Authorization": "Bearer wrong"}):
                check(method, path, headers)
        (tmp_path / CLOSED_FILES[0]).touch()
        for method, path in calls:
            check(method, path, {})
    finally:
        store.close()


COMPONENT, SERVER = version.COMPONENT_HEADER, version.MCP_SERVER_HEADER
#: No header, a normal one, and values that a wrong or hostile client can send.
REPORTS = {
    "none": [],
    "normal": [(COMPONENT, f"worker/{MARKER}"), (SERVER, MARKER)],
    "markup": [(COMPONENT, "worker/<b>hostile</b>"), (SERVER, '"><script>hostile')],
    "long": [(COMPONENT, "bridge/" + "hostile" * 1000), (SERVER, "hostile" * 1000)],
    "component": [(COMPONENT, "hostile/1.2.3")],
    "empty": [(COMPONENT, ""), (SERVER, "")],
    "bytes": [(COMPONENT, b"worker/hostile\xff\xfe"), (SERVER, b"hostile\xe2\x80\xae")],
    "repeated": [(COMPONENT, "worker/1hostile"), (COMPONENT, "worker/2hostile")],
}


def _decisions(client, extra) -> list[tuple[int, str | None]]:
    """Return what the service decided about allowed and refused calls that have these headers."""
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "x", "requester": "demo", "ssh_public_key": _ssh_pubkey()}
    agent = [*PVE_REQ.items(), *extra]
    replies = [client.post("/v1/broker/requests", headers=agent, json=body)]
    path = f"/v1/broker/requests/{replies[0].json()['request_id']}"
    replies += [
        client.post("/v1/broker/requests", headers=agent, json={**body, "ct_id": 9002}),
        client.get(path, headers=agent),
        client.get(f"{path}/lease", headers=agent),
        client.get(path, headers=extra),
        client.get(path, headers=[*UNIFI_REQ.items(), *extra]),
        client.get(f"{path}/status", headers=agent),
        client.get("/v1/operator/requests", headers=extra),
        client.get("/v1/unifi/requests", headers=[*UNIFI_REQ.items(), *extra]),
    ]
    assert not [reply for reply in replies if MARKER in f"{reply.text}{reply.headers}" or "hostile" in reply.text]
    return [(reply.status_code, reply.json().get("code")) for reply in replies]


@pytest.mark.parametrize("name", REPORTS)
def test_a_reported_version_changes_no_decision_and_is_not_stored(tmp_path, name) -> None:
    results = []
    for folder, extra in (("without", []), ("with", REPORTS[name])):
        (tmp_path / folder).mkdir()
        store, client = _make_app(tmp_path / folder)
        try:
            results.append(_decisions(client, extra))
            stored = "\n".join(store.connection.iterdump())
            assert "INSERT INTO" in stored
            assert MARKER not in stored and "hostile" not in stored
            _sign_in(client)
            page = client.get("/").text
        finally:
            store.close()
    assert results[0] == results[1]
    assert [status for status, _ in results[0]] == [201, 409, 200, 409, 403, 403, 403, 401, 200]
    assert "hostile" not in page
    if name == "normal":
        assert f"<li>pve-agent: worker {MARKER}, last call 20" in page
        assert "<li>unifi-req: unknown unknown, last call 20" in page
        assert "MCP server" not in page
        assert "unifi-req: worker" not in page
    else:
        assert re.search(r"<li>pve-agent: (unknown|worker|bridge) unknown, last call 20", page)


def test_only_an_admin_sees_the_reported_versions_and_only_a_known_identity_makes_an_entry(tmp_path) -> None:
    store, client = _make_app(tmp_path, monitoring_token=TOKEN)
    try:
        for headers in ({}, {"x-pve-broker-mtls-identity": "stranger", "x-pve-broker-mtls-source-ip": "192.0.2.20"}):
            for path in ("/", "/health", "/v1/broker/lease-public-key"):
                client.get(path, headers=headers | {COMPONENT: "worker/6.6.6", SERVER: "6.6.6"})
        _sign_in(client)
        page = client.get("/").text
        assert "No call since the start of the service" in page and "6.6.6" not in page
        client.post("/v1/operator/logout", headers={"origin": ORIGIN})

        client.get("/v1/broker/lease-public-key", headers=PVE_REQ | {COMPONENT: f"bridge/{MARKER}"})
        text = client.get("/metrics", headers=MONITORING).text
        calls = dict(re.findall(r'^privilege_broker_component_last_call\w+\{component="(.+)"\} (\d+)$', text, re.M))
        # The calls without a verified identity named a worker and an MCP server.
        assert (calls["worker"], calls["mcp_server"]) == ("0", "0") and int(calls["bridge"]) > 1_700_000_000
        for path in ("/", "/health", "/openapi.json", "/v1/operator/requests", "/metrics"):
            reply = client.get(path, headers=MONITORING)
            assert MARKER not in reply.text and "pve-agent" not in reply.text, path
        _sign_in(client)
        assert f"<li>pve-agent: bridge {MARKER}, last call 20" in client.get("/").text
    finally:
        store.close()


def test_the_last_calls_have_only_fixed_labels(monkeypatch) -> None:
    versions = version.ComponentVersions()
    now = iter((10, 20, 30, 40))
    monkeypatch.setattr(version.time, "time", lambda: next(now))
    assert versions.last_calls() == {"worker": 0, "bridge": 0, "mcp_server": 0}
    versions.note("CN=one", Headers({COMPONENT: f"worker/{MARKER}"}))
    versions.note("CN=two", Headers({COMPONENT: "worker/1"}))
    versions.note("CN=two", Headers({COMPONENT: f"bridge/{MARKER}", "Mcp-Server-Version": MARKER}))
    versions.note("CN=two", Headers({COMPONENT: f"{MARKER}/1"}))
    assert versions.last_calls() == {"worker": 20, "bridge": 30, "mcp_server": 30}


def test_entries_are_limited_and_escaped(monkeypatch) -> None:
    versions = version.ComponentVersions()
    now = iter(range(10_000))
    monkeypatch.setattr(version.time, "time", lambda: next(now))
    versions.note("CN=first", Headers({COMPONENT: "worker/1"}))
    for number in range(versions.MAX_ENTRIES):
        versions.note("CN=first", Headers({COMPONENT: "worker/2"}))
        versions.note(f"CN={number}", Headers({COMPONENT: "worker/1"}))
    entries = {(identity, reported) for identity, _, reported, _ in versions.entries()}
    assert len(versions.entries()) == versions.MAX_ENTRIES
    # The entry with the oldest call goes first, not the one that was made first.
    assert ("CN=first", "2") in entries and ("CN=0", "1") not in entries

    versions.note('CN=<b>"&', Headers({COMPONENT: "bridge/1.2.3"}))
    text = _component_list(versions)
    assert "<li>CN=&lt;b&gt;&quot;&amp;: bridge 1.2.3, last call 1970-01-01" in text and "<b>" not in text


def test_the_contact_of_an_idle_worker_is_noted_and_a_closed_service_notes_nothing(tmp_path, caplog) -> None:
    store, app = _make_app(tmp_path)
    paths: list[str] = []

    def open_in_the_app(request, timeout):
        """Do the part of the TLS front end: pass the call on with the verified identity."""
        paths.append(request.selector)
        reply = app.get(request.selector, headers={**request.headers, **PVE_REQ})
        if reply.status_code != 200:
            raise urllib.error.HTTPError(request.full_url, reply.status_code, "", reply.headers, io.BytesIO())
        body = io.BytesIO(reply.content)
        body.headers = {}
        return body

    config = BrokerClientConfig("https://broker.example.test", "cert", "key", component="worker")
    broker = BrokerClient(config, ssl_context=ssl.create_default_context(), opener=Mock(open=open_in_the_app))
    worker_config = WorkerConfig(tmp_path / "state", ("ops@node-a",), 22, "/known")

    def stop_after_a_call():
        # The count ends the run when no call comes.
        checks = itertools.count()
        return lambda: bool(paths) or next(checks) > 20

    try:
        (store.directory / CLOSED_FILES[1]).touch()
        run(broker, worker_config, stopping=stop_after_a_call())
        assert "BrokerUnavailable, HTTP status 503" in caplog.text
        (store.directory / CLOSED_FILES[1]).unlink()
        _sign_in(app)
        assert "No call since the start of the service" in app.get("/").text

        paths.clear()
        run(broker, worker_config, stopping=stop_after_a_call())
        assert paths == ["/v1/broker/lease-public-key"]
        noted = f"<li>pve-agent: worker {version.package_version()}, last call 20"
        assert noted in app.get("/").text
    finally:
        store.close()


def test_unifi_reported_versions_are_shown_to_admin_only_and_never_stored(tmp_path) -> None:
    calls = [
        ("/v1/unifi/requests", UNIFI_REQ, f"unifi-mcp/{MARKER}"),
        ("/v1/unifi/work", UNIFI_EXECUTOR, f"unifi-executor/{MARKER}"),
    ]
    results = []
    for folder, with_header in (("without", False), ("with", True)):
        (tmp_path / folder).mkdir()
        store, client = _make_app(tmp_path / folder, monitoring_token=TOKEN)
        try:
            decisions = []
            for path, identity, value in calls:
                headers = {**identity, COMPONENT: value} if with_header else identity
                reply = client.get(path, headers=headers)
                assert MARKER not in f"{reply.text}{reply.headers}"
                decisions.append((reply.status_code, reply.json()))
            results.append(decisions)
            stored = "\n".join(store.connection.iterdump())
            assert "INSERT INTO" in stored
            assert MARKER not in stored and "unifi-mcp" not in stored and "unifi-executor" not in stored
            if with_header:
                assert MARKER not in client.get("/").text
                assert MARKER not in client.get("/health").text
                text = client.get("/metrics", headers=MONITORING).text
                pattern = r'^privilege_broker_component_last_call\w+\{component="(.+)"\} (\d+)$'
                assert dict(re.findall(pattern, text, re.M)) == {"worker": "0", "bridge": "0", "mcp_server": "0"}
                for path in ("/", "/health", "/openapi.json", "/v1/operator/requests", "/metrics"):
                    reply = client.get(path, headers=MONITORING)
                    assert MARKER not in reply.text, path
                    assert "unifi-req" not in reply.text and "unifi-exec" not in reply.text, path
            _sign_in(client)
            page = client.get("/").text
        finally:
            store.close()
    assert results[0] == results[1]
    assert [status for status, _ in results[0]] == [200, 200]
    assert f"<li>unifi-req: unifi-mcp {MARKER}, last call 20" in page
    assert f"<li>unifi-exec: unifi-executor {MARKER}, last call 20" in page


@pytest.mark.parametrize(
    ("path", "identity", "extra", "expected_identity", "expected_component"),
    [
        ("/v1/unifi/requests", UNIFI_REQ, [(COMPONENT, "unifi-mcp/<b>hostile</b>")], "unifi-req", "unifi-mcp"),
        ("/v1/unifi/requests", UNIFI_REQ, [(COMPONENT, "unifi-mcp/")], "unifi-req", "unifi-mcp"),
        ("/v1/unifi/work", UNIFI_EXECUTOR, [(COMPONENT, "unifi-executor/")], "unifi-exec", "unifi-executor"),
        (
            "/v1/unifi/requests",
            UNIFI_REQ,
            [(COMPONENT, f"unifi-mcp/{MARKER}"), (COMPONENT, "unifi-mcp/2hostile")],
            "unifi-req",
            "unknown",
        ),
        (
            "/v1/unifi/work",
            UNIFI_EXECUTOR,
            [(COMPONENT, f"unifi-executor/{MARKER}"), (COMPONENT, "unifi-executor/2hostile")],
            "unifi-exec",
            "unknown",
        ),
    ],
    ids=["mcp_markup", "mcp_empty", "exec_empty", "mcp_repeated", "exec_repeated"],
)
def test_unifi_hostile_reported_versions_collapse_to_unknown(
    tmp_path, path, identity, extra, expected_identity, expected_component
) -> None:
    store, client = _make_app(tmp_path)
    try:
        reply = client.get(path, headers=[*identity.items(), *extra])
        assert reply.status_code == 200
        assert "hostile" not in reply.text and MARKER not in reply.text
        stored = "\n".join(store.connection.iterdump())
        assert "INSERT INTO" in stored
        assert "hostile" not in stored and MARKER not in stored
        _sign_in(client)
        page = client.get("/").text
    finally:
        store.close()
    assert "hostile" not in page and MARKER not in page and "<b>" not in page
    assert f"<li>{expected_identity}: {expected_component} unknown, last call 20" in page


@pytest.mark.parametrize("component", ["unifi-mcp", "unifi-executor"])
def test_pve_broker_client_rejects_unifi_components(component: str) -> None:
    assert version.COMPONENTS == frozenset({"bridge", "worker"})
    assert version.REPORTED_COMPONENTS == frozenset({"bridge", "worker", "unifi-mcp", "unifi-executor"})
    with pytest.raises(ValueError, match="component must be one of"):
        BrokerClientConfig("https://broker.example.test", "cert", "key", component=component)


def test_note_enforces_allowed_components_and_bridge_for_mcp_server(monkeypatch) -> None:
    now = iter(range(10, 200, 10))
    monkeypatch.setattr(version.time, "time", lambda: next(now))

    pve = version.ComponentVersions()
    pve.note("pve-a", Headers({COMPONENT: "unifi-mcp/1.0"}), allowed_components=version.COMPONENTS)
    pve.note("pve-b", Headers({COMPONENT: "unifi-executor/1.0"}), allowed_components=version.COMPONENTS)
    pve.note("pve-c", Headers({COMPONENT: "worker/1.0", SERVER: "2.0"}), allowed_components=version.COMPONENTS)
    assert pve.last_calls() == {"worker": 30, "bridge": 0, "mcp_server": 0}
    assert [(i, c, r) for i, c, r, _ in pve.entries()] == [
        ("pve-a", "unknown", "unknown"),
        ("pve-b", "unknown", "unknown"),
        ("pve-c", "worker", "1.0"),
    ]
    pve.note("pve-d", Headers({COMPONENT: "bridge/1.0", SERVER: "2.0"}), allowed_components=version.COMPONENTS)
    assert pve.last_calls() == {"worker": 30, "bridge": 40, "mcp_server": 40}

    for allowed, good, bad in (
        (version.UNIFI_REQUESTER_COMPONENTS, "unifi-mcp", ("worker", "bridge", "unifi-executor")),
        (version.UNIFI_EXECUTOR_COMPONENTS, "unifi-executor", ("worker", "bridge", "unifi-mcp")),
    ):
        versions = version.ComponentVersions()
        for name in bad:
            versions.note(name, Headers({COMPONENT: f"{name}/1.0", SERVER: "2.0"}), allowed_components=allowed)
        assert versions.last_calls() == {"worker": 0, "bridge": 0, "mcp_server": 0}
        assert [(c, r) for _, c, r, _ in versions.entries()] == [("unknown", "unknown")] * len(bad)
        versions.note("ok", Headers({COMPONENT: f"{good}/1.0", SERVER: "2.0"}), allowed_components=allowed)
        assert versions.last_calls() == {"worker": 0, "bridge": 0, "mcp_server": 0}
        assert ("ok", good, "1.0") in {(i, c, r) for i, c, r, _ in versions.entries()}
        assert not [entry for entry in versions.entries() if entry[1] == "MCP server"]


def test_bare_component_header_without_slash_does_not_advance_last_calls(monkeypatch) -> None:
    now = iter((10, 20))
    monkeypatch.setattr(version.time, "time", lambda: next(now))

    versions = version.ComponentVersions()
    versions.note("a", Headers({COMPONENT: "bridge", SERVER: "1.2.3"}), allowed_components=version.COMPONENTS)
    versions.note("b", Headers({COMPONENT: "worker"}), allowed_components=version.COMPONENTS)
    assert versions.last_calls() == {"worker": 0, "bridge": 0, "mcp_server": 0}
    assert [(i, c, r) for i, c, r, _ in versions.entries()] == [
        ("a", "unknown", "unknown"),
        ("b", "unknown", "unknown"),
    ]


def _metric_last_calls(client) -> dict[str, str]:
    text = client.get("/metrics", headers=MONITORING).text
    return dict(re.findall(r'^privilege_broker_component_last_call\w+\{component="(.+)"\} (\d+)$', text, re.M))


def test_non_authorized_and_unmatched_routes_do_not_record_versions(tmp_path) -> None:
    missing_id = "00000000-0000-4000-8000-000000000099"
    store, client = _make_app(tmp_path, monitoring_token=TOKEN)
    try:
        pve_headers = [*PVE_REQ.items(), (COMPONENT, f"worker/{MARKER}"), (SERVER, MARKER)]
        unifi_req_headers = {**UNIFI_REQ, COMPONENT: f"unifi-mcp/{MARKER}"}
        unifi_exec_headers = {**UNIFI_EXECUTOR, COMPONENT: f"unifi-executor/{MARKER}"}
        policy_denied = {
            "action": "ct.reboot",
            "ct_id": 9999,
            "reason": "x",
            "requester": "demo",
            "ssh_public_key": _ssh_pubkey(),
        }
        calls = [
            ("GET", "/health", pve_headers, None, 200),
            ("GET", "/no-such-route", pve_headers, None, 404),
            ("GET", "/v1/operator/requests", pve_headers, None, 401),
            ("GET", f"/v1/broker/requests/{missing_id}/status", pve_headers, None, 403),
            ("GET", f"/v1/broker/requests/{missing_id}", pve_headers, None, 409),
            ("GET", "/v1/unifi/requests", pve_headers, None, 403),
            ("POST", "/v1/broker/requests", pve_headers, policy_denied, 409),
            ("GET", f"/v1/unifi/requests/{missing_id}", unifi_req_headers, None, 404),
            ("POST", f"/v1/unifi/requests/{missing_id}/claim", unifi_exec_headers, None, 404),
        ]
        for method, path, headers, body, expected_status in calls:
            reply = client.request(method, path, headers=headers, json=body)
            assert reply.status_code == expected_status, (method, path, reply.status_code)
        assert _metric_last_calls(client) == {"worker": "0", "bridge": "0", "mcp_server": "0"}
        _sign_in(client)
        page = client.get("/").text
        assert "No call since the start of the service" in page and MARKER not in page
    finally:
        store.close()


def test_cross_role_headers_do_not_advance_other_components(tmp_path) -> None:
    store, client = _make_app(tmp_path, monitoring_token=TOKEN)
    try:
        # UniFi clients cannot record PVE components on the unauthenticated lease-key route.
        for identity in (UNIFI_REQ, UNIFI_EXECUTOR):
            headers = [*identity.items(), (COMPONENT, f"worker/{MARKER}"), (SERVER, MARKER)]
            assert client.get("/v1/broker/lease-public-key", headers=headers).status_code == 200
        assert _metric_last_calls(client) == {"worker": "0", "bridge": "0", "mcp_server": "0"}
        _sign_in(client)
        assert "No call since the start of the service" in client.get("/").text
        client.post("/v1/operator/logout", headers={"origin": ORIGIN})

        # Authorized UniFi calls cannot record worker or MCP server versions.
        for path, identity in (("/v1/unifi/requests", UNIFI_REQ), ("/v1/unifi/work", UNIFI_EXECUTOR)):
            headers = [*identity.items(), (COMPONENT, f"worker/{MARKER}"), (SERVER, MARKER)]
            assert client.get(path, headers=headers).status_code == 200
        assert _metric_last_calls(client) == {"worker": "0", "bridge": "0", "mcp_server": "0"}

        # PVE role ignores UniFi component names, and Mcp-Server-Version requires bridge/.
        pve_unifi_header = PVE_REQ | {COMPONENT: f"unifi-mcp/{MARKER}"}
        assert client.get("/v1/broker/lease-public-key", headers=pve_unifi_header).status_code == 200
        _sign_in(client)
        page = client.get("/").text
        assert "<li>unifi-req: unknown unknown, last call 20" in page
        assert "<li>unifi-exec: unknown unknown, last call 20" in page
        assert "<li>pve-agent: unknown unknown, last call 20" in page
        assert MARKER not in page
        client.post("/v1/operator/logout", headers={"origin": ORIGIN})

        worker_headers = [*PVE_REQ.items(), (COMPONENT, f"worker/{MARKER}"), (SERVER, MARKER)]
        assert client.get("/v1/broker/lease-public-key", headers=worker_headers).status_code == 200
        calls = _metric_last_calls(client)
        assert int(calls["worker"]) > 1_700_000_000
        assert (calls["bridge"], calls["mcp_server"]) == ("0", "0")

        bridge_headers = [*PVE_REQ.items(), (COMPONENT, f"bridge/{MARKER}"), (SERVER, MARKER)]
        assert client.get("/v1/broker/lease-public-key", headers=bridge_headers).status_code == 200
        calls = _metric_last_calls(client)
        assert int(calls["bridge"]) > 1_700_000_000 and int(calls["mcp_server"]) > 1_700_000_000
        _sign_in(client)
        page = client.get("/").text
        assert f"<li>pve-agent: bridge {MARKER}, last call 20" in page
        assert f"<li>pve-agent: MCP server {MARKER}, last call 20" in page
    finally:
        store.close()

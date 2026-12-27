"""The version of the service: in the metrics and for a signed-in admin, and in no open reply."""

from __future__ import annotations

import re
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as installed_version

import pytest
from test_operator_ui import ORIGIN, _make_app, _sign_in

from privilege_broker.core import version
from privilege_broker.core.closed import CLOSED_FILES

#: No static text of a page can contain this by chance.
MARKER = "987.654.321+marker"
TOKEN = "synthetic-monitoring-token-000000"
MONITORING = {"Authorization": f"Bearer {TOKEN}"}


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

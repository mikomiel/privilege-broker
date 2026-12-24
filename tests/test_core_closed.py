"""The closed state: no route works while one of the files is next to the database."""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient
from test_core_maintenance import TOKEN, _app

from privilege_broker.core.closed import CLOSED_FILES
from privilege_broker.core.migrations import migrate
from privilege_broker.pve.service import BrokerStore

REFUSAL = {"detail": "the service is closed", "code": "service_closed"}
MONITORING = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture()
def store(tmp_path):
    store = BrokerStore(tmp_path / "broker.sqlite")
    migrate(store)
    yield store
    store.close()


@pytest.fixture()
def client(store) -> TestClient:
    return TestClient(_app(store), base_url="https://broker.example.test", client=("127.0.0.1", 1))


def _refused(reply) -> bool:
    # A reply to HEAD has no body.
    body = reply.request.method == "HEAD" or reply.json() == REFUSAL
    return body and (reply.status_code, reply.headers["cache-control"]) == (503, "no-store")


def test_names_are_the_ones_that_the_updater_and_the_guide_use() -> None:
    assert CLOSED_FILES == ("closed", "closed-by-updater")


def test_no_route_runs_while_the_service_is_closed(store, client, tmp_path) -> None:
    (tmp_path / "closed").touch()
    calls = [
        (method, re.sub(r"\{[^}]*\}", "a0000000-0000-4000-8000-0000000000ff", route.path))
        for route in client.app.routes
        for method in route.methods
    ]
    assert {("GET", "/health"), ("POST", "/v1/broker/requests"), ("POST", "/v1/unifi/requests")} <= set(calls)
    changes = store.connection.total_changes
    # A closed service also does not count a call for a limit, so more than 60 calls get the same reply.
    for method, path in [*calls, ("GET", "/unknown"), ("PUT", "/health"), *[("GET", "/openapi.json")] * 70]:
        assert _refused(client.request(method, path)), (method, path)
    assert store.connection.total_changes == changes


def test_monitoring_pages_answer_only_with_the_token(client, tmp_path) -> None:
    (tmp_path / "closed-by-updater").touch()
    for page in ("/ready", "/metrics"):
        assert client.get(page, headers=MONITORING).status_code == 200
        assert _refused(client.get(page))
        assert _refused(client.get(page, headers={"Authorization": "Bearer wrong"}))
        assert _refused(client.post(page, headers=MONITORING))
    counted = 'privilege_broker_http_replies_total{route="unmatched",method="GET",status="503"} 4'
    assert counted in client.get("/metrics", headers=MONITORING).text


@pytest.mark.parametrize("name", CLOSED_FILES)
def test_each_file_acts_while_the_service_runs(client, tmp_path, name) -> None:
    for _ in range(2):
        assert client.get("/health").status_code == 200
        (tmp_path / name).touch()
        assert _refused(client.get("/health"))
        (tmp_path / name).unlink()
    assert client.get("/health").status_code == 200


def test_both_files_must_be_gone(client, tmp_path) -> None:
    for name in CLOSED_FILES:
        (tmp_path / name).touch()
    for name in CLOSED_FILES:
        assert _refused(client.get("/health"))
        (tmp_path / name).unlink()
    assert client.get("/health").status_code == 200


def test_service_starts_closed(store, tmp_path) -> None:
    """The lifespan still runs, so the service can become ready."""
    (tmp_path / "closed-by-updater").touch()
    with TestClient(_app(store), base_url="https://broker.example.test") as client:
        assert _refused(client.get("/health"))
        assert client.get("/ready", headers=MONITORING).status_code == 200


@pytest.mark.parametrize(
    "make",
    [
        lambda path: path.symlink_to("missing"),
        lambda path: path.symlink_to(path.name),
        lambda path: path.mkdir(),
    ],
    ids=["broken link", "link to itself", "directory"],
)
def test_any_kind_of_file_closes_the_service(client, tmp_path, make) -> None:
    make(tmp_path / "closed")
    assert _refused(client.get("/health"))


@pytest.mark.parametrize("error", [PermissionError, NotADirectoryError, OSError])
def test_a_file_that_cannot_be_examined_closes_the_service(client, monkeypatch, error) -> None:
    def refuse(path):
        raise error

    monkeypatch.setattr("privilege_broker.core.closed.os.lstat", refuse)
    assert _refused(client.get("/health"))


def test_service_without_a_monitoring_token_can_be_closed(store, tmp_path) -> None:
    client = TestClient(_app(store, monitoring_token=None), base_url="https://broker.example.test")
    assert client.get("/health").status_code == 200
    (tmp_path / "closed").touch()
    assert _refused(client.get("/health"))
    assert _refused(client.get("/ready", headers=MONITORING))

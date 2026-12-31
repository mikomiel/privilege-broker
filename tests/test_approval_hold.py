"""The hold after the approval of a sensitive operation: nobody can pick it up, and an admin can still withdraw it."""

from __future__ import annotations

import copy
import html
import json
import re
import sqlite3
import time
from contextlib import closing
from subprocess import CompletedProcess
from types import SimpleNamespace
from uuid import UUID

import pytest
import test_withdrawal
from test_core_migrations import SCHEMAS
from test_e2e_lifecycle import AsgiBrokerClient
from test_operator_ui import DST, PASSKEY_ID, PVE_REQ, SITE, SRC, UNIFI_OP, UNIFI_REQ, _sign_in
from test_pve_pull_routes import NODE_A, _add
from test_pve_state_command import settings  # noqa: F401
from test_security_page import needs_node
from test_unifi import RULE, proposal, reorder_proposal, traffic_list_proposal
from test_unknown_outcomes import WORKER
from test_withdrawal import KEY, _approval_page, _open_app, _pick_up, _row, _run, _url, _withdraw, clock  # noqa: F401

from privilege_broker.core import state_command
from privilege_broker.core.audit import event_totals, list_events
from privilege_broker.core.canonical import b64encode
from privilege_broker.core.migrations import migrate
from privilege_broker.core.pickup import approval_held, hold_end, pve_pickup_deadline
from privilege_broker.core.store import Store
from privilege_broker.pve import bridge, pull, service, worker
from privilege_broker.pve.client import BrokerClientConfig
from privilege_broker.pve.common import Policy
from privilege_broker.pve.state_command import main
from privilege_broker.ui.labels import UniFiDisplayLabels
from privilege_broker.ui.view_models import pve_severity, unifi_severity

NOW = 1_000_000
HOLD = 15
#: The first second in which a pickup is possible. The additional second is for the lost fraction of the approval.
END = NOW + HOLD + 1
MODES = ["ssh", "pull", "unifi"]
TARGET = {"site_id": SITE, "source_zone": SRC, "destination_zone": DST}
HELD = "the approval is on hold, so nobody can pick it up yet"
CONSOLE = "/v1/operator/requests"


def _broker(mode, directory, now, **options):
    store, client = _open_app(directory, **options)
    table = "unifi_broker_requests" if mode == "unifi" else "broker_requests"
    return SimpleNamespace(mode=mode, store=store, client=client, clock=now, path=directory, table=table)


@pytest.fixture(params=MODES)
def broker(request, tmp_path, clock):  # noqa: F811
    made = _broker(request.param, tmp_path, clock, approval_hold_seconds=HOLD)
    with closing(made.store):
        yield made


@pytest.fixture
def ssh(tmp_path, clock):  # noqa: F811
    made = _broker("ssh", tmp_path, clock, approval_hold_seconds=HOLD)
    with closing(made.store):
        yield made


def _in_target(body: dict) -> dict:
    """Move a proposal and its rules to the zones that the policy of the test permits."""
    body = copy.deepcopy(body)
    if "target" in body:
        body["target"] = TARGET
        for change in (body, *body.get("steps", ())):
            for rule in filter(None, (change.get("before"), change.get("after"))):
                for side, zone in (("source", SRC), ("destination", DST)):
                    rule[side] = rule[side] | {"zoneId": zone}
    return body


def _create(broker, action: str = "ct.reboot", body: dict | None = None) -> str:
    if broker.mode == "pull":
        # No route creates a pull request yet.
        return _add(
            broker.store, action, 9001, status="pending", pickup_deadline=None, expires_at=broker.clock[0] + 300,
            created_at=broker.clock[0], mtls_identity="pve-agent", observed_source_ip="192.0.2.20",
        )
    if broker.mode == "unifi":
        body = _in_target(body or proposal("delete"))
        reply = broker.client.post("/v1/unifi/requests", headers=UNIFI_REQ, json=body)
    else:
        body = {"action": action, "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": KEY}
        reply = broker.client.post("/v1/broker/requests", headers=PVE_REQ, json=body)
    assert reply.status_code == 201, reply.text
    return reply.json()["request_id"]


def _approve(broker, request_id: str) -> None:
    url = _url(broker.mode, request_id)
    challenge = broker.client.get(f"{url}/approval/options", headers=UNIFI_OP).json()["challenge"]
    client_data = b64encode(json.dumps({"challenge": challenge}).encode())
    body = {"credential": {"id": PASSKEY_ID, "challenge": challenge, "response": {"clientDataJSON": client_data}}}
    reply = broker.client.post(f"{url}/approval", json=body, headers=UNIFI_OP)
    assert (reply.status_code, reply.json()) == (200, {"status": "approved"}), reply.text


def _approved(broker, *args) -> str:
    request_id = _create(broker, *args)
    _approve(broker, request_id)
    return request_id


def _agent(broker, request_id: str) -> dict:
    reply = broker.client.get(
        _url(broker.mode, request_id), headers=UNIFI_REQ if broker.mode == "unifi" else PVE_REQ
    )
    assert reply.status_code == 200, reply.text
    return reply.json()


def _work(client, mode: str) -> list[str]:
    if mode == "unifi":
        return client.get("/v1/unifi/work", headers=WORKER).json()["request_ids"]
    return [found["request_id"] for found in client.get("/v1/pve/work", headers=NODE_A).json()["candidates"]]


def _events(broker, request_id: str, name: str) -> list[str]:
    return [event["summary"] for event in list_events(broker.store, request_id) if event["event"].endswith(name)]


def _refused_everywhere(client, mode: str, request_id: str) -> None:
    refused = _pick_up(client, mode, request_id)
    assert (refused.status_code, refused.json()["code"]) == (409, "request_state_conflict")
    assert refused.json()["detail"] == HELD
    if mode == "ssh":
        lease = client.get(f"{_url(mode, request_id)}/lease", headers=PVE_REQ)
        assert (lease.status_code, lease.json()["code"], lease.json()["detail"]) == (
            409, "request_state_conflict", HELD
        )
    else:
        assert _work(client, mode) == []


# -- The end of the hold ------------------------------------------------------


def test_nobody_picks_up_before_the_end_of_the_hold(broker) -> None:
    request_id = _approved(broker)
    assert _row(broker, request_id)["hold_until"] == END
    before = _row(broker, request_id)
    # A second process on the same database, and one after a restart with another setting.
    for options in ({"approval_hold_seconds": HOLD}, {"approval_hold_seconds": 0}, {}):
        other = _broker(broker.mode, broker.path, broker.clock, with_passkey=False, **options)
        with closing(other.store):
            for now in (NOW, END - 1):
                broker.clock[0] = now
                _refused_everywhere(broker.client, broker.mode, request_id)
                _refused_everywhere(other.client, broker.mode, request_id)
    assert _row(broker, request_id) == before
    broker.clock[0] = END
    if broker.mode != "ssh":
        assert _work(broker.client, broker.mode) == [request_id]
    assert _pick_up(broker.client, broker.mode, request_id).status_code == 200


def test_a_longer_setting_after_a_restart_does_not_change_a_hold(broker) -> None:
    request_id = _approved(broker)
    broker.clock[0] = END
    other = _broker(broker.mode, broker.path, broker.clock, with_passkey=False, approval_hold_seconds=30)
    with closing(other.store):
        assert _pick_up(other.client, broker.mode, request_id).status_code == 200


def test_the_hold_is_never_shorter_than_the_setting() -> None:
    # The service cuts the fraction of the time. An approval at 100.999 is stored as 100.
    end = hold_end("danger", HOLD, 100)
    assert end - 100.999 >= HOLD
    assert approval_held("approved", end, end - 1, picked_up=False)
    assert not approval_held("approved", end, end, picked_up=False)
    assert not approval_held("approved", end, end - 1, picked_up=True)
    assert not approval_held("approved", None, 0, picked_up=False)


@pytest.mark.parametrize("seconds", [0, 15, 30])
@pytest.mark.parametrize("mode", MODES)
def test_the_setting_gives_the_length(tmp_path, clock, mode, seconds) -> None:  # noqa: F811
    broker = _broker(mode, tmp_path, clock, approval_hold_seconds=seconds)
    with closing(broker.store):
        request_id = _approved(broker)
        row = _row(broker, request_id)
        assert row["hold_until"] == (NOW + seconds + 1 if seconds else None)
        (summary,) = _events(broker, request_id, "request_approved")
        assert summary.endswith(f", on hold until {NOW + seconds + 1}") == bool(seconds)
        if seconds:
            clock[0] = NOW + seconds
            _refused_everywhere(broker.client, mode, request_id)
            clock[0] += 1
        assert _agent(broker, request_id)["status"] == "approved"
        assert _pick_up(broker.client, mode, request_id).status_code == 200


def test_only_info_has_no_hold(ssh) -> None:
    request_id = _approved(ssh, "ct.start")
    assert _row(ssh, request_id)["hold_until"] is None
    assert _pick_up(ssh.client, "ssh", request_id).status_code == 200
    for severity in ("warning", "danger", "other", ""):
        assert hold_end(severity, HOLD, NOW) == END
    assert hold_end("info", HOLD, NOW) is None
    assert pve_severity("ct.unknown") == "warning" == unifi_severity({"operation": "unknown"}, UniFiDisplayLabels())


def _page_view(broker, request_id: str) -> dict:
    page = _approval_page(broker, request_id)
    return json.loads(html.unescape(re.search(r'data-view="([^"]*)"', page)[1]))


def _change(**after) -> dict:
    body = copy.deepcopy(proposal("update"))
    body["after"] |= after
    return body


def _batch(*steps: dict, after_order: dict | None = None) -> dict:
    order = {"beforeSystemDefined": [RULE], "afterSystemDefined": []}
    return {
        "operation": "policy_batch", "target": TARGET, "steps": list(steps), "before_order": order,
        "after_order": after_order, "reason": "r",
    }  # fmt: skip


def _step(change: dict) -> dict:
    return {"op": change["operation"], **{name: change[name] for name in ("policy_id", "before", "after")}}


def _without_source_filter() -> dict:
    """An update that makes an active rule match each address of its source zone."""
    change = _change(enabled=True)
    items = [{"type": "IP_ADDRESS", "value": "192.0.2.7"}]
    addresses = {"type": "IP_ADDRESSES", "matchOpposite": False, "items": items}
    traffic = {"type": "IP_ADDRESS", "ipAddressFilter": addresses}
    change["before"] |= {"enabled": True, "source": change["after"]["source"] | {"trafficFilter": traffic}}
    return change


_ORDER = {"beforeSystemDefined": [], "afterSystemDefined": [RULE]}
_BODIES = {
    "create": (proposal(), "info"),
    "update": (_change(name="Other"), "info"),
    "activation": (_change(enabled=True), "warning"),
    "filter removal": (_without_source_filter(), "warning"),
    "batch filter removal": (_batch(_step(_without_source_filter())), "danger"),
    "delete": (proposal("delete"), "danger"),
    "reorder": (reorder_proposal(), "warning"),
    "list create": (traffic_list_proposal(), "info"),
    "list update": (traffic_list_proposal("traffic_list_update"), "warning"),
    "list delete": (traffic_list_proposal("traffic_list_delete"), "danger"),
    "batch": (_batch(_step(_change(name="Other"))), "info"),
    "batch reorder": (_batch(_step(_change(name="Other")), after_order=_ORDER), "warning"),
    "batch activation": (_batch(_step(_change(enabled=True))), "warning"),
    "batch delete": (_batch(_step(proposal("delete"))), "danger"),
}


@pytest.mark.parametrize("name", _BODIES)
def test_the_page_and_the_hold_use_the_same_severity(tmp_path, clock, monkeypatch, name) -> None:  # noqa: F811
    body, severity = _BODIES[name]
    changes = {"allow_reorder": True, "traffic_list_sites": [UUID(SITE)]}
    build = service.create_broker_app
    monkeypatch.setattr("test_operator_ui.create_broker_app", lambda **options: build(
        **options | {"unifi_policy": options["unifi_policy"].model_copy(update=changes)}))  # fmt: skip
    broker = _broker("unifi", tmp_path, clock, approval_hold_seconds=HOLD)
    with closing(broker.store):
        request_id = _create(broker, "", body)
        view = _page_view(broker, request_id)
        assert view["severity"] == severity
        _sign_in(broker.client)
        (listed,) = broker.client.get("/v1/operator/requests").json()["pending"]
        assert listed["severity"] == severity
        notes = [note["text"] for note in view["callouts"] if "is on hold for 15 seconds" in note["text"]]
        assert (len(notes), view["hold_seconds"]) == ((0, 0) if severity == "info" else (1, HOLD))
        _approve(broker, request_id)
        assert _row(broker, request_id)["hold_until"] == (None if severity == "info" else END)


# -- What an agent sees and can do ----------------------------------------------


def test_the_agent_reads_pending_until_the_end_of_the_hold(broker) -> None:
    request_id = _create(broker)
    waiting = _agent(broker, request_id)
    assert (waiting["status"], "approval_held_until" in waiting) == ("pending", False)
    _approve(broker, request_id)
    broker.clock[0] = END - 1
    held = _agent(broker, request_id)
    deadline = _row(broker, request_id)["pickup_deadline"]
    # An earlier client sees no difference from a pending request, but the deadline.
    assert held == waiting | {"approval_held_until": END, "expires_at": deadline}
    broker.clock[0] = END
    after = _agent(broker, request_id)
    assert (after["status"], after["pickup_state"], after["pickup_deadline"]) == ("approved", "waiting", deadline)
    assert set(after) == set(waiting)


def test_the_unifi_list_agrees_with_the_status(tmp_path, clock) -> None:  # noqa: F811
    broker = _broker("unifi", tmp_path, clock, approval_hold_seconds=HOLD)

    def listed() -> dict[str, list[tuple[str, str]]]:
        def ask(query: str) -> list[tuple[str, str]]:
            reply = broker.client.get(f"/v1/unifi/requests{query}", headers=UNIFI_REQ).json()["requests"]
            return [(item["request_id"], item["status"]) for item in reply]

        return {name: ask(f"?status={name}" if name else "") for name in ("", "pending", "approved", "expired")}

    with closing(broker.store):
        request_id = _approved(broker)
        for now, status in ((END - 1, "pending"), (END, "approved"), (END + 89, "approved"), (END + 90, "expired")):
            clock[0] = now
            found = listed()
            assert found[""] == [(request_id, status)]
            assert [name for name in ("pending", "approved", "expired") if found[name]] == [status]


def test_a_repeated_create_call_reads_pending_during_the_hold(ssh) -> None:
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": KEY}
    headers = PVE_REQ | {"Idempotency-Key": "a0000000-0000-4000-8000-0000000000aa"}
    request_id = ssh.client.post("/v1/broker/requests", headers=headers, json=body).json()["request_id"]
    _approve(ssh, request_id)
    again = ssh.client.post("/v1/broker/requests", headers=headers, json=body)
    assert (again.status_code, again.json()["request_id"], again.json()["status"]) == (200, request_id, "pending")


@pytest.mark.parametrize("mode", ["ssh", "pull"])
def test_the_agent_can_cancel_during_the_hold(tmp_path, clock, mode) -> None:  # noqa: F811
    broker = _broker(mode, tmp_path, clock, approval_hold_seconds=HOLD)
    with closing(broker.store):
        request_id, late = _approved(broker), _approved(broker)
        clock[0] = END - 1
        assert broker.client.post(f"{_url(mode, request_id)}/cancel", headers=PVE_REQ).status_code == 200
        clock[0] = END
        assert broker.client.post(f"{_url(mode, late)}/cancel", headers=PVE_REQ).status_code == 409
        assert _pick_up(broker.client, mode, request_id).status_code == 409
        assert _events(broker, request_id, "request_cancelled") == [
            "cancelled by pve-agent during the hold of the approval"
        ]
        # No page says that an operator withdrew the approval.
        view = _agent(broker, request_id)
        assert (view["status"], view["pickup_state"], view["poll_after_seconds"]) == ("cancelled", None, None)
        assert _page_view(broker, request_id)["pickup_state"] is None


class _Worker:
    """The bridge and the worker of an agent host on the real application."""

    def __init__(self, broker, directory, **options) -> None:
        self.broker, self.ssh = broker, 0
        def call(method, path, json, headers):
            return broker.client.request(method, path, json=json, headers=PVE_REQ | headers)

        self.client = AsgiBrokerClient(SimpleNamespace(request=call))
        self.config = worker.WorkerConfig(directory, ("ops@node-a.example.test",), 22, "/known_hosts", **options)
        self.bridge = bridge.ApprovalBridge(bridge.BridgeConfig(directory, "https://broker.example.test", "demo"))

    def request(self) -> str:
        reply = self.bridge.request_mutation("ct.reboot", 9001, "synthetic", self.client)
        assert reply["status"] == "pending"
        return reply["request_id"]

    def _run_ssh(self, argv, **options):
        self.ssh += 1
        lease = json.loads(options["input"])["lease"]
        assert lease["expires_at"] >= self.broker.clock[0]
        done = {"exit_code": 0, "stdout": "", "stderr": "", "lease_id": lease["lease_id"]}
        return CompletedProcess(argv, 0, json.dumps(done), "")

    def poll(self, request_id: str) -> str:
        worker.process_pending_once(self.client, self.config, now=self.broker.clock[0], ssh_runner=self._run_ssh)
        return self.bridge.read_status(request_id)["status"]


def test_the_worker_completes_a_held_operation(ssh, tmp_path) -> None:
    """The bridge and the worker have the code of 0.16.0. They know nothing about a hold."""
    agent = _Worker(ssh, tmp_path / "agent")
    request_id = agent.request()
    assert agent.poll(request_id) == "pending"
    _approve(ssh, request_id)
    states = []
    for now in range(NOW, END + 5, 5):
        ssh.clock[0] = now
        states.append((now < END, agent.poll(request_id), agent.ssh))
    assert states == [(True, "pending", 0)] * 4 + [(False, "succeeded", 1)]
    assert _agent(ssh, request_id)["execution_state"] == "succeeded"
    assert [call for call in agent.client.calls if "lease" in call or "certificate" in call] == [
        f"GET /v1/broker/requests/{request_id}/lease", f"POST /v1/broker/requests/{request_id}/certificate"
    ]


def test_the_worker_ends_a_request_that_is_withdrawn_during_the_hold(ssh, tmp_path) -> None:
    agent = _Worker(ssh, tmp_path / "agent")
    request_id = agent.request()
    _approve(ssh, request_id)
    assert agent.poll(request_id) == "pending"
    _sign_in(ssh.client)
    assert _withdraw(ssh.client, request_id).status_code == 200
    assert (agent.poll(request_id), agent.ssh) == ("cancelled", 0)


@pytest.mark.parametrize("phase", range(0, 22, 3))
@pytest.mark.parametrize("before", [0, 1])
def test_the_worker_has_time_after_the_longest_hold_of_a_late_approval(tmp_path, clock, before, phase) -> None:  # noqa: F811
    """The approval comes in the last seconds before the decision deadline, and the broker answers late.

    Between two questions are the default interval, a status call at its limit and the call for the contact.
    """
    between = 5 + 15 + 2
    broker = _broker("ssh", tmp_path, clock, approval_hold_seconds=30)
    with closing(broker.store):
        agent = _Worker(broker, tmp_path / "agent")
        assert between == agent.config.poll_interval + BrokerClientConfig.timeout + worker._CONTACT_TIMEOUT
        request_id = agent.request()
        decision = _row(broker, request_id)["expires_at"]
        clock[0] = decision - before
        _approve(broker, request_id)
        row = _row(broker, request_id)
        assert (row["hold_until"], row["pickup_deadline"]) == (decision - before + 31, decision + 60)
        for now in range(decision + phase, decision + 61, between):
            clock[0] = now
            state = agent.poll(request_id)
        assert (state, agent.ssh) == ("succeeded", 1)


# -- The deadlines ------------------------------------------------------------


@pytest.mark.parametrize("seconds", [0, 15, 30])
def test_the_pickup_deadline_of_pve(seconds) -> None:
    decision = NOW + 300
    windows = []
    for approved_at in range(NOW, decision + 1):
        lease = approved_at + 300
        start = hold_end("danger", seconds, approved_at)
        deadline = pve_pickup_deadline(decision, approved_at, lease, start)
        if not seconds:
            assert deadline == max(decision, approved_at + 60)
        # Never later than the last second in which a worker still asks, and inside the lease.
        assert decision <= deadline <= min(decision + 60, lease)
        # The last second is included.
        windows.append(deadline - (start or approved_at) + 1)
    assert min(windows) == {0: 61, 15: 45, 30: 30}[seconds]


@pytest.mark.parametrize("after", [0, 59])
def test_a_unifi_executor_that_asks_each_minute_finds_the_request(tmp_path, clock, after) -> None:  # noqa: F811
    broker = _broker("unifi", tmp_path, clock, approval_hold_seconds=30)
    with closing(broker.store):
        request_id = _create(broker)
        clock[0] += 299
        approved_at = clock[0]
        _approve(broker, request_id)
        assert _row(broker, request_id)["pickup_deadline"] == approved_at + 31 + 90
        # The first call comes one second too early or in the middle of the hold.
        clock[0] = approved_at + 30 - after
        assert _work(broker.client, "unifi") == []
        clock[0] += 60
        assert _work(broker.client, "unifi") == [request_id]
        grant = _pick_up(broker.client, "unifi", request_id).json()["grant"]
        assert (grant["issued_at"], grant["expires_at"]) == (clock[0], clock[0] + 90)


# -- The withdrawal and the pages ----------------------------------------------


@pytest.mark.parametrize("now", [NOW, END - 1])
def test_a_withdrawal_during_the_hold_succeeds(broker, now) -> None:
    request_id = _approved(broker)
    _sign_in(broker.client)
    broker.clock[0] = now
    assert _withdraw(broker.client, request_id).status_code == 200
    broker.clock[0] = END
    assert _pick_up(broker.client, broker.mode, request_id).status_code == 409
    view = _agent(broker, request_id)
    assert (view["status"], view["pickup_state"]) == ("cancelled", "withdrawn")
    assert "approval_held_until" not in view


def test_the_console_shows_the_hold(broker) -> None:
    request_id = _approved(broker)
    _sign_in(broker.client)
    for now, state in ((END - 1, "held"), (END, "waiting")):
        broker.clock[0] = now
        data = broker.client.get(CONSOLE).json()
        (item,) = data["items"]
        assert (item["status"], item["pickup_state"], item["hold_until"]) == ("approved", state, END)
        assert (data["pending"], data["counts"]["pending"]) == ([], 0)
        status = broker.client.get(f"{_url(broker.mode, request_id)}/status", headers=UNIFI_OP).json()
        # A lasting difference would make the page load without end.
        assert status["pickup_state"] == state
        assert _page_view(broker, request_id).items() >= status.items()


@needs_node
def test_the_approval_page_shows_the_hold_and_then_the_pickup(broker) -> None:
    request_id = _approved(broker)
    held = _run(_approval_page(broker, request_id))["shown"][0]
    assert held["usable"] == ["withdraw"]
    assert held["text"]["state"].startswith("Approved, and on hold.")
    # The clock of the harness is the real one, so the synthetic hold has ended for it.
    assert held["text"]["countdown"] == "Hold ended"
    broker.store.connection.execute(f"UPDATE {broker.table} SET hold_until = ?", (int(time.time()) + 10,))
    held_page = _approval_page(broker, request_id)
    broker.clock[0] = END
    broker.store.connection.execute(f"UPDATE {broker.table} SET hold_until = ?", (END,))
    waiting = broker.client.get(f"{_url(broker.mode, request_id)}/status", headers=UNIFI_OP).json()
    result = _run(held_page, ("poll",), ("reply", 200, waiting), ("reply", 200, {}))
    assert result["reloads"] == 1
    after = _run(_approval_page(broker, request_id))["shown"][0]
    assert (after["usable"], after["text"]["state"][:21]) == (["withdraw"], "Approved. Waiting for")


_HELD_STATUS = {"status": "approved", "pickup_state": "held", "report_state": None}


@needs_node
@pytest.mark.parametrize(
    ("seconds", "after", "calls", "reloads"),
    [
        (0, [], [], 0),
        (HOLD, [("reply", 200, {})], ["page"], 1),
        # Two open pages use up the limit of the status route, so the page must not need its answer.
        (HOLD, [("poll",), ("hold",), ("reply", 429, {}), ("reply", 200, {})], ["page", "status"], 1),
        # The usual status calls continue when the page is not available.
        *(
            (HOLD, [fault, ("poll",), ("reply", 200, _HELD_STATUS), ("reply", 200, {})], ["page", "status", "page"], 1)
            for fault in (("reply", 429, {}), ("fail",))
        ),
    ],
    ids=["no-hold", "at-once", "status-limit", "page-limit", "page-failure"],
)
def test_the_approval_page_loads_the_withdrawal_at_once_after_an_approval(
    tmp_path, clock, monkeypatch, seconds, after, calls, reloads  # noqa: F811
) -> None:
    """The interval of 3 seconds would be a large part of a short hold."""
    clock[0] = time.time_ns() // 10**9
    key = "{credentials: {get: async () => ({rawId: 'AA', response: {}})}}"
    assert test_withdrawal._HARNESS.count("timers.delete(id), Node, {})") == 1
    harness = test_withdrawal._HARNESS.replace("timers.delete(id), Node, {})", f"timers.delete(id), Node, {key})")
    monkeypatch.setattr(test_withdrawal, "_HARNESS", harness)
    broker = _broker("ssh", tmp_path, clock, approval_hold_seconds=seconds)
    with closing(broker.store):
        page = _approval_page(broker, _create(broker))
        options = {"challenge": "AA", "allowCredentials": []}
        steps = [("click", "approve"), ("reply", 200, options), ("reply", 200, {"status": "approved"})]
        result = _run(page, *steps, *after)
        assert [call.rpartition("/")[2] for call in result["calls"]] == ["options", "approval", *calls]
        assert result["reloads"] == reloads
        # A failure of the page is no failure of the approval, so its text stays.
        assert result["shown"][3 + (len(calls) > 0)]["text"]["state"] == "Approval recorded."


def test_the_page_with_the_withdrawal_does_not_use_the_limit_of_the_status(broker) -> None:
    """Two open pages ask for the status 40 times in a minute, but the limit is 30."""
    request_id = _create(broker)
    status = f"{_url(broker.mode, request_id)}/status"
    assert [broker.client.get(status, headers=UNIFI_OP).status_code for _ in range(31)] == [200] * 30 + [429]
    _approve(broker, request_id)
    assert _page_view(broker, request_id)["pickup_state"] == "held"


@needs_node
def test_the_console_has_the_control_during_the_hold(broker) -> None:
    _approved(broker)
    _sign_in(broker.client)
    page = broker.client.get("/").text
    assert len(_run(page)["shown"][0]["buttons"]) == 1
    assert "On hold until " in page


# -- The state, the maintenance and the storage --------------------------------


def test_a_held_request_is_in_progress_and_does_not_expire(broker) -> None:
    request_id = _approved(broker)
    unifi_count = (0, 1) if broker.mode == "unifi" else (1, 0)
    deadline = _row(broker, request_id)["pickup_deadline"]
    assert state_command.in_progress(broker.path / "broker.sqlite3", NOW) == unifi_count
    broker.store.expire_requests(END - 1)
    service.request_expiry_job(broker.store)(END - 1)
    assert _row(broker, request_id)["status"] == "approved"
    broker.store.expire_requests(deadline + 1)
    service.request_expiry_job(broker.store)(deadline + 1)
    assert _row(broker, request_id)["status"] == "expired"
    totals = event_totals(broker.store)
    prefix = "unifi_" if broker.mode == "unifi" else ""
    assert (totals[f"{prefix}request_approved"], totals[f"{prefix}approval_not_picked_up"]) == (1, 1)
    assert state_command.in_progress(broker.path / "broker.sqlite3", deadline + 1) == (0, 0)


def test_an_approval_from_before_the_upgrade_has_no_hold(tmp_path) -> None:
    path = tmp_path / "broker.sqlite3"
    with closing(sqlite3.connect(path)) as old:
        old.executescript((SCHEMAS / "step-16.sql").read_text(encoding="utf-8") + "PRAGMA user_version = 16;")
    with closing(service.BrokerStore(path)) as store:
        store.connection.execute("PRAGMA user_version = 16")
        request_id = _add(store, target=9001)
        migrate(store)
        row = store.get_broker_request(request_id, NOW)
        assert (row["hold_until"], row["pickup_state"]) == (None, "waiting")
        plan = store.connection.execute(f"EXPLAIN QUERY PLAN {pull._WORK_SQL}", (NOW,)).fetchall()
        assert any("idx_broker_requests_pull_work" in step["detail"] for step in plan)


# -- The setting ----------------------------------------------------------------


@pytest.mark.parametrize(("value", "seconds"), [(None, 15), ("", 15), ("0", 0), ("15", 15), ("30", 30)])
def test_the_setting_and_its_default(settings, monkeypatch, capsys, value, seconds) -> None:  # noqa: F811
    if value is not None:
        monkeypatch.setenv("PVE_BROKER_APPROVAL_HOLD_SECONDS", value)
    assert service.read_settings()[1]["approval_hold_seconds"] == seconds
    assert main(["check-config"]) == 0


@pytest.mark.parametrize("value", ["-1", "31", "1.5", "015", "+5", "1_5", "true", "synthetic-secret"])
def test_a_wrong_setting_stops_the_start(settings, monkeypatch, capsys, value) -> None:  # noqa: F811
    monkeypatch.setenv("PVE_BROKER_APPROVAL_HOLD_SECONDS", value)
    assert main(["check-config"]) == 1
    text = "PVE_BROKER_APPROVAL_HOLD_SECONDS is invalid: it must be a plain integer from 0 to 30"
    assert capsys.readouterr().err == f"privilege-broker-state: {text}\n"


@pytest.mark.parametrize("value", [-1, 31, True, "15"])
def test_the_factory_refuses_a_wrong_hold_before_it_opens_the_database(tmp_path, value) -> None:
    with closing(Store(tmp_path / "broker.sqlite3")) as store:
        with pytest.raises(ValueError, match="from 0 to 30"):
            service.create_broker_app(
                store, service.LeaseSigner.generate(), policy=Policy({}, 7), approval_hold_seconds=value
            )
        assert store.connection.total_changes == 0

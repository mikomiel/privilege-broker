"""An operator withdraws an approval until its pickup. The withdrawal and the pickup exclude each other."""

from __future__ import annotations

import json
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from html.parser import HTMLParser
from threading import Event
from types import SimpleNamespace

import pytest
from test_operator_ui import (
    ORIGIN,
    PASSKEY_ID,
    PVE_REQ,
    UNIFI_OP,
    UNIFI_REQ,
    _create_unifi_create,
    _make_app,
    _sign_in,
    _ssh_pubkey,
)
from test_pve_pull_routes import NODE_A, _add
from test_pve_refusals import _Signer
from test_security_page import needs_node
from test_unknown_outcomes import WORKER

from privilege_broker import unifi
from privilege_broker.core import withdrawal
from privilege_broker.core.audit import event_totals, list_events
from privilege_broker.core.canonical import b64encode
from privilege_broker.core.identity import TrustedProxyMtlsExtractor
from privilege_broker.pve import pull, service
from privilege_broker.pve.service import BrokerPasskey

NOW = 1_000_000
MODES = ["ssh", "pull", "unifi"]
#: The last second in which a pickup is possible, from the deadline on. SSH has another boundary than the claims.
LAST_SECOND = {"ssh": 0, "pull": -1, "unifi": -1}
KEY = _ssh_pubkey()
UNKNOWN_ID = "a0000000-0000-4000-8000-0000000000ff"
PICKED_UP = "the approval was already picked up, so the operation can already run"
WITHDRAWN = "An operator withdrew the approval before the pickup."


def _open_app(directory, **options):
    executors = TrustedProxyMtlsExtractor({"pve-node-a": "192.0.2.21"})
    return _make_app(directory, cert_signer=_Signer(), executor_extractor=executors, **options)


@pytest.fixture
def clock(monkeypatch):
    value = [NOW]
    monkeypatch.setattr(time, "time", lambda: value[0])
    return value


@pytest.fixture(params=MODES)
def broker(request, tmp_path, clock):
    store, client = _open_app(tmp_path)
    with closing(store):
        yield SimpleNamespace(
            mode=request.param, store=store, client=client, clock=clock, path=tmp_path,
            table="unifi_broker_requests" if request.param == "unifi" else "broker_requests",
            event="unifi_approval_withdrawn" if request.param == "unifi" else "approval_withdrawn",
        )


def _create(client, mode: str) -> str:
    if mode == "unifi":
        return _create_unifi_create(client)
    body = {"action": "ct.reboot", "ct_id": 9001, "reason": "r", "requester": "demo", "ssh_public_key": KEY}
    return client.post("/v1/broker/requests", headers=PVE_REQ, json=body).json()["request_id"]


def _url(mode: str, request_id: str) -> str:
    return f"/v1/{'unifi' if mode == 'unifi' else 'broker'}/requests/{request_id}"


def _approved(broker) -> str:
    if broker.mode == "pull":
        # No route creates a pull request yet.
        return _add(broker.store, target=9001, mtls_identity="pve-agent", observed_source_ip="192.0.2.20")
    request_id = _create(broker.client, broker.mode)
    url = _url(broker.mode, request_id)
    challenge = broker.client.get(f"{url}/approval/options", headers=UNIFI_OP).json()["challenge"]
    client_data = b64encode(json.dumps({"challenge": challenge}).encode())
    body = {"credential": {"id": PASSKEY_ID, "challenge": challenge, "response": {"clientDataJSON": client_data}}}
    assert broker.client.post(f"{url}/approval", json=body, headers=UNIFI_OP).status_code == 200
    return request_id


def _row(broker, request_id: str) -> dict:
    query = f"SELECT * FROM {broker.table} WHERE request_id = ?"
    return dict(broker.store.connection.execute(query, (request_id,)).fetchone())


def _pick_up(client, mode: str, request_id: str):
    if mode == "ssh":
        return client.post(
            f"/v1/broker/requests/{request_id}/certificate", headers=PVE_REQ, json={"ssh_public_key": KEY}
        )
    if mode == "pull":
        return client.post(f"/v1/pve/requests/{request_id}/claim", headers=NODE_A)
    return client.post(f"/v1/unifi/requests/{request_id}/claim", headers=WORKER)


def _withdraw(client, request_id: str, origin: str | None = ORIGIN, **headers):
    headers = headers if origin is None else {"origin": origin} | headers
    return client.post(f"/v1/operator/requests/{request_id}/withdrawal", headers=headers)


def _check(reply, status: int, code: str, detail: str | None = None) -> None:
    assert (reply.status_code, reply.json()["code"]) == (status, code), reply.text
    if detail:
        assert reply.json()["detail"] == detail


def _withdrawals(broker, request_id: str) -> list[str]:
    return [event["summary"] for event in list_events(broker.store, request_id) if event["event"] == broker.event]


def test_a_withdrawal_changes_only_the_status_and_names_the_operator(broker) -> None:
    request_id = _approved(broker)
    _sign_in(broker.client)
    before = _row(broker, request_id)
    reply = _withdraw(broker.client, request_id)
    assert (reply.status_code, reply.json()) == (200, {"request_id": request_id, "status": "cancelled"})
    assert reply.headers["cache-control"] == "no-store"
    assert _row(broker, request_id) == before | {"status": "cancelled"}
    assert _withdrawals(broker, request_id) == ["operator operator-alice withdrew the approval"]
    assert event_totals(broker.store)[broker.event] == 1


def test_an_approval_of_an_early_release_is_shown_as_withdrawn(broker) -> None:
    request_id = _approved(broker)
    broker.store.connection.execute(
        f"UPDATE {broker.table} SET pickup_deadline = NULL WHERE request_id = ?", (request_id,)
    )
    _sign_in(broker.client)
    assert _withdraw(broker.client, request_id).status_code == 200
    (item,) = broker.client.get("/v1/operator/requests").json()["items"]
    assert (item["status"], item["pickup_state"]) == ("cancelled", "withdrawn")


def test_no_path_gives_authority_after_a_withdrawal(broker) -> None:
    client, request_id = broker.client, _approved(broker)
    url = _url(broker.mode, request_id)
    if broker.mode == "ssh":
        # A lease that the worker already has is no pickup.
        assert client.get(f"{url}/lease", headers=PVE_REQ).status_code == 200
    _sign_in(client)
    assert _withdraw(client, request_id).status_code == 200
    stored = _row(broker, request_id)
    _check(_pick_up(client, broker.mode, request_id), 409, "request_state_conflict")
    lease = client.get(f"/v1/broker/requests/{request_id}/lease", headers=PVE_REQ)
    if broker.mode == "ssh":
        _check(lease, 409, "request_state_conflict", "request is not approved")
        _check(_pick_up(client, "pull", request_id), 409, "execution_mode_mismatch")
    elif broker.mode == "pull":
        _check(lease, 409, "execution_mode_mismatch")
        _check(_pick_up(client, "ssh", request_id), 409, "execution_mode_mismatch")
        assert client.get("/v1/pve/work", headers=NODE_A).json() == {"candidates": [], "recover_ids": []}
        _check(client.get(f"/v1/pve/requests/{request_id}/recovery", headers=NODE_A), 409, "request_state_conflict")
    else:
        assert client.get("/v1/unifi/work", headers=WORKER).json() == {"request_ids": [], "recover_ids": []}
        _check(client.get(f"{url}/recovery", headers=WORKER), 409, "request_state_conflict")
    # A new approval of the same request is not possible.
    _check(client.get(f"{url}/approval/options", headers=UNIFI_OP), 409, "request_state_conflict")
    assert _row(broker, request_id) == stored


def test_a_picked_up_approval_cannot_be_withdrawn(broker) -> None:
    request_id = _approved(broker)
    assert _pick_up(broker.client, broker.mode, request_id).status_code == 200
    before = _row(broker, request_id)
    _sign_in(broker.client)
    for later in (0, 3600):
        broker.clock[0] = NOW + later
        _check(_withdraw(broker.client, request_id), 409, "request_state_conflict", PICKED_UP)
    assert _row(broker, request_id) == before
    assert _withdrawals(broker, request_id) == []


def test_the_withdrawal_and_the_pickup_have_the_same_last_second(broker) -> None:
    withdrawn, picked_up, late = (_approved(broker) for _ in range(3))
    deadline = _row(broker, late)["pickup_deadline"]
    broker.clock[0] = deadline + LAST_SECOND[broker.mode]
    _sign_in(broker.client)
    assert _withdraw(broker.client, withdrawn).status_code == 200
    assert _pick_up(broker.client, broker.mode, picked_up).status_code == 200
    broker.clock[0] += 1
    _check(_withdraw(broker.client, late), 409, "request_expired", "request has expired")
    assert _pick_up(broker.client, broker.mode, late).status_code == 409
    assert _withdrawals(broker, late) == []


def test_a_refusal_after_the_deadline_stores_the_expiry_of_a_pve_request(broker) -> None:
    if broker.mode == "unifi":
        pytest.skip("only the maintenance stores the expiry of a UniFi request")
    request_id = _approved(broker)
    _sign_in(broker.client)
    broker.clock[0] = _row(broker, request_id)["pickup_deadline"] + 1
    _check(_withdraw(broker.client, request_id), 409, "request_expired")
    # A clock that moves back does not make the approval usable again.
    broker.clock[0] = NOW
    assert _row(broker, request_id)["status"] == "expired"
    assert _pick_up(broker.client, broker.mode, request_id).status_code == 409


def test_a_repeated_withdrawal_is_refused_as_a_repeated_cancellation(broker) -> None:
    request_id = _approved(broker)
    _sign_in(broker.client)
    assert _withdraw(broker.client, request_id).status_code == 200
    _check(_withdraw(broker.client, request_id), 409, "request_state_conflict", "the request is already cancelled")
    assert len(_withdrawals(broker, request_id)) == 1


@pytest.mark.parametrize("status", ["pending", "denied"])
def test_only_an_approval_can_be_withdrawn(broker, status) -> None:
    request_id = _approved(broker)
    broker.store.connection.execute(f"UPDATE {broker.table} SET status = ?", (status,))
    _sign_in(broker.client)
    text = "the request has no approval that can be withdrawn"
    _check(_withdraw(broker.client, request_id), 409, "request_state_conflict", text)
    assert _row(broker, request_id)["status"] == status


def test_an_unknown_request(broker) -> None:
    _sign_in(broker.client)
    _check(_withdraw(broker.client, UNKNOWN_ID), 404, "request_not_found", "request not found")
    assert _withdraw(broker.client, "no-id").status_code == 422


def test_another_admin_can_withdraw(broker, monkeypatch) -> None:
    request_id = _approved(broker)
    broker.store.add_passkey(BrokerPasskey(b64encode(b"second"), "operator-bob", b"pk-bytes", 1))
    monkeypatch.setattr("test_operator_ui.PASSKEY_ID", b64encode(b"second"))
    _sign_in(broker.client)
    assert _withdraw(broker.client, request_id).status_code == 200
    assert _withdrawals(broker, request_id) == ["operator operator-bob withdrew the approval"]


def test_the_session_and_the_origin_are_necessary(broker) -> None:
    client, request_id = broker.client, _approved(broker)
    before = _row(broker, request_id)
    _check(_withdraw(client, request_id), 401, "authentication_required")
    # No identity of an agent or an executor is a session, and also not the token of the UniFi operator proxy.
    for headers in (PVE_REQ, UNIFI_REQ, NODE_A, WORKER, UNIFI_OP):
        _check(_withdraw(client, request_id, **headers), 401, "authentication_required")
    _sign_in(client)
    for origin in (None, "null", "https://other.example.test"):
        _check(_withdraw(client, request_id, origin), 403, "access_denied")
    # The session of a revoked passkey is over.
    broker.store.connection.execute("UPDATE broker_passkey_records SET revoked_at = 1")
    _check(_withdraw(client, request_id), 401, "authentication_required")
    assert _row(broker, request_id) == before


def test_a_session_that_ends_during_the_wait_for_the_writer_cannot_withdraw(broker) -> None:
    request_id = _approved(broker)
    _sign_in(broker.client)
    before = _row(broker, request_id)
    other_store, _ = _open_app(broker.path, with_passkey=False)
    with closing(other_store), ThreadPoolExecutor(1) as threads:
        with other_store.transaction():
            other_store.connection.execute("UPDATE broker_passkey_records SET revoked_at = 1")
            reply = threads.submit(_withdraw, broker.client, request_id)
            Event().wait(0.3)
            assert not reply.done()
        _check(reply.result(10), 401, "authentication_required")
    assert _row(broker, request_id) == before
    assert _withdrawals(broker, request_id) == []


def _pickup_module(mode: str):
    return {"ssh": service, "pull": pull, "unifi": unifi}[mode]


@pytest.mark.parametrize("first", ["withdrawal", "pickup"])
def test_only_the_first_of_two_concurrent_calls_succeeds(broker, monkeypatch, first) -> None:
    """The first call waits before its commit until the second one, on another connection, waits for the writer."""
    request_id = _approved(broker)
    _sign_in(broker.client)
    changed, commit = Event(), Event()
    module = withdrawal if first == "withdrawal" else _pickup_module(broker.mode)
    write = module.append_event

    def write_and_wait(*args, **kwargs):
        write(*args, **kwargs)
        changed.set()
        assert commit.wait(10)

    other_store, other = _open_app(broker.path, with_passkey=False)
    other.cookies = broker.client.cookies
    calls = {
        "withdrawal": lambda client: _withdraw(client, request_id),
        "pickup": lambda client: _pick_up(client, broker.mode, request_id),
    }
    second = calls["pickup" if first == "withdrawal" else "withdrawal"]
    with closing(other_store), ThreadPoolExecutor(2) as threads:
        monkeypatch.setattr(module, "append_event", write_and_wait)
        winner = threads.submit(calls[first], broker.client)
        assert changed.wait(10)
        monkeypatch.setattr(module, "append_event", write)
        loser = threads.submit(second, other)
        Event().wait(0.3)
        assert not loser.done()
        commit.set()
        assert winner.result(10).status_code == 200
        _check(loser.result(10), 409, "request_state_conflict")
    withdrawn = first == "withdrawal"
    assert _row(broker, request_id)["status"] == ("cancelled" if withdrawn else "approved")
    assert len(_withdrawals(broker, request_id)) == withdrawn


def test_an_agent_and_an_operator_can_tell_a_withdrawal_from_a_cancellation(broker) -> None:
    client, request_id = broker.client, _approved(broker)
    _sign_in(client)
    assert _withdraw(client, request_id).status_code == 200
    url = _url(broker.mode, request_id)
    agent = client.get(url, headers=UNIFI_REQ if broker.mode == "unifi" else PVE_REQ).json()
    item = client.get("/v1/operator/requests?status=cancelled").json()["items"][0]
    page = client.get(f"{url}/status", headers=UNIFI_OP).json()
    for shown in (agent, item, page):
        assert (shown["status"], shown["pickup_state"]) == ("cancelled", "withdrawn")
    assert (agent["execution_state"], agent["poll_after_seconds"]) == ("not_executed", None)
    if broker.mode == "ssh":
        pending = _create(client, "ssh")
        assert client.post(f"{_url('ssh', pending)}/cancel", headers=PVE_REQ).status_code == 200
        reply = client.get(_url("ssh", pending), headers=PVE_REQ).json()
        assert (reply["status"], reply["pickup_state"]) == ("cancelled", None)


@pytest.mark.parametrize("created_at", ["created_at", "NULL"])
def test_the_unifi_retention_deletes_an_old_withdrawn_request(tmp_path, clock, created_at) -> None:
    store, client = _open_app(tmp_path)
    with closing(store):
        broker = SimpleNamespace(mode="unifi", store=store, client=client)
        old = _approved(broker)
        _sign_in(client)
        assert _withdraw(client, old).status_code == 200
        # An earlier release that ran again after an upgrade writes no creation time.
        store.connection.execute(f"UPDATE unifi_broker_requests SET created_at = {created_at}")
        ended = NOW + 90
        assert unifi._prune_terminal_requests(store, ended + 3599, 3600) == 0
        assert unifi._prune_terminal_requests(store, ended + 3600, 3600) == 1
        plan = store.connection.execute(f"EXPLAIN QUERY PLAN {unifi._PRUNE_WITHDRAWN_SQL}", (1, 1, 1)).fetchall()
        searches = [row["detail"] for row in plan if "unifi_broker_requests" in row["detail"]]
        assert len(searches) == 2
        assert all("SEARCH" in detail and "idx_unifi_requests_created" in detail for detail in searches)


# -- The pages, in Node.js -------------------------------------------------

# Each fetch stays open until a step answers it, the oldest one first. "hold" puts it behind the others.
# "poll" runs the intervals of the page.
_HARNESS = """
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
class Node {
  constructor(tag, id = '', classes = '') {
    Object.assign(this, {tag, id, children: [], own: '', dataset: {}, style: {}, attributes: {}, disabled: false});
    const names = new Set(classes.split(' '));
    this.classList = {
      add: name => names.add(name), remove: name => names.delete(name), contains: name => names.has(name),
      toggle: (name, on) => { if (on) names.add(name); else names.delete(name); }
    };
  }
  set textContent(text) { this.own = String(text); this.children = []; }
  get textContent() { return this.own; }
  setAttribute(name, value) { this.attributes[name] = value; }
  append(...nodes) { this.children.push(...nodes); }
  all() { return [this, ...this.children.flatMap(child => child.all())]; }
}
const elements = Object.fromEntries(input.ids.map(([id, classes]) => [id, new Node('', id, classes)]));
const document = {
  getElementById: id => { if (!elements[id]) throw new Error(`no element ${id}`); return elements[id]; },
  createElement: tag => new Node(tag),
  createTextNode: text => { const node = new Node('#text'); node.own = text; return node; },
  querySelectorAll: () => [],
  hidden: false,
  body: {dataset: input.dataset}
};
let reloads = 0;
const questions = [];
let answer = true;
const window = {
  confirm: text => { questions.push(text); return answer; },
  location: {href: 'https://broker.example.test/page', reload: () => { reloads += 1; }}
};
const open = [];
const calls = [];
const fetch = (url, options = {}) => new Promise((resolve, reject) => {
  calls.push(`${options.method || 'GET'} ${url}`);
  open.push({resolve, reject});
});
const timers = new Map();
let last = 0;
const setInterval_ = callback => { timers.set(++last, callback); return last; };
const names = ['document', 'window', 'fetch', 'setTimeout', 'setInterval', 'clearInterval', 'Node', 'navigator'];
new Function(...names, input.script)(
  document, window, fetch, () => {}, setInterval_, id => timers.delete(id), Node, {});
const settle = () => new Promise(resolve => setTimeout(resolve, 5));
const nodes = () => Object.values(elements).flatMap(node => node.all());
let bubbled = 0;
const actions = {
  click: text => {
    const button = nodes().find(node => node.id === text || (node.own === text && node.onclick));
    let stopped = false;
    if (!button.disabled) button.onclick({stopPropagation: () => { stopped = true; }});
    if (!stopped) bubbled += 1;
  },
  dismiss: text => { answer = false; actions.click(text); answer = true; },
  poll: () => [...timers.values()].forEach(callback => callback()),
  reply: (status, body) => open.shift().resolve(new Response(JSON.stringify(body), {status})),
  hold: () => open.push(open.shift()),
  fail: () => open.shift().reject(new TypeError('Failed to fetch'))
};
(async () => {
  const shown = [];
  for (const [action, ...values] of [['start'], ...input.steps]) {
    if (action !== 'start') actions[action](...values);
    await settle();
    shown.push({
      text: Object.fromEntries(Object.entries(elements).map(([id, node]) => [id, node.own])),
      usable: ['approve', 'deny', 'withdraw'].filter(
        id => elements[id] && !elements[id].disabled && !elements[id].classList.contains('hidden')),
      buttons: nodes().filter(node => node.tag === 'button' && node.own === 'Withdraw approval')
        .map(node => node.attributes['aria-label'])
    });
  }
  console.log(JSON.stringify({shown, calls, questions, reloads, bubbled}));
})();
"""


class _Page(HTMLParser):
    def __init__(self, page: str) -> None:
        super().__init__()
        self.ids: list[tuple[str, str]] = []
        self.dataset: dict[str, str] = {}
        self.feed(page)

    def handle_starttag(self, tag, attrs) -> None:
        values = dict(attrs)
        if "id" in values:
            self.ids.append((values["id"], values.get("class") or ""))
        if tag == "body":
            for name, value in values.items():
                key = re.sub(r"-(.)", lambda match: match[1].upper(), name.removeprefix("data-"))
                self.dataset[key] = value


def _run(page: str, *steps) -> dict:
    parsed = _Page(page)
    script = page.partition("<script")[2].partition(">")[2].partition("</script>")[0]
    data = {"script": script, "ids": parsed.ids, "dataset": parsed.dataset, "steps": steps}
    result = subprocess.run(
        ["node", "-e", _HARNESS], input=json.dumps(data), capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _approval_page(broker, request_id: str) -> str:
    reply = broker.client.get(f"{_url(broker.mode, request_id)}/approval", headers=UNIFI_OP)
    assert reply.status_code == 200
    return reply.text


@needs_node
def test_the_approval_page_withdraws_after_a_confirmation(broker) -> None:
    request_id = _approved(broker)
    page = _approval_page(broker, request_id)
    _sign_in(broker.client)
    done = _withdraw(broker.client, request_id)
    result = _run(page, ("dismiss", "withdraw"), ("click", "withdraw"), ("reply", 200, done.json()))
    start, dismissed, sending, end = result["shown"]
    assert start["usable"] == dismissed["usable"] == ["withdraw"]
    assert (sending["usable"], sending["text"]["state"]) == ([], "Sending the withdrawal...")
    assert result["calls"] == [f"POST /v1/operator/requests/{request_id}/withdrawal"]
    assert result["questions"] == ["Withdraw this approval? The operation then needs a new request."] * 2
    assert (end["usable"], end["text"]["status-pill"]) == ([], "cancelled")
    assert end["text"]["state"] == f"{WITHDRAWN} No action will run."
    # The page shows the same after a new load, without the control.
    again = _run(_approval_page(broker, request_id))["shown"][0]
    assert (again["usable"], again["text"]["state"]) == ([], f"{WITHDRAWN} No action will run.")


@needs_node
def test_the_approval_page_says_that_the_operation_can_already_run(broker) -> None:
    request_id = _approved(broker)
    page = _approval_page(broker, request_id)
    assert _pick_up(broker.client, broker.mode, request_id).status_code == 200
    _sign_in(broker.client)
    refused = _withdraw(broker.client, request_id)
    status = broker.client.get(f"{_url(broker.mode, request_id)}/status", headers=UNIFI_OP)
    result = _run(
        page, ("click", "withdraw"), ("reply", 409, refused.json()), ("poll",), ("reply", 200, status.json()),
        ("reply", 200, {}),
    )
    assert result["shown"][2]["text"]["state"] == f"Not withdrawn: {PICKED_UP}."
    assert result["shown"][2]["usable"] == []
    assert result["reloads"] == 1
    again = _run(_approval_page(broker, request_id))["shown"][0]
    assert again["usable"] == []
    assert "The operation can already run." in again["text"]["state"]


@needs_node
@pytest.mark.parametrize(
    ("status", "body", "text"),
    [
        (401, {"detail": "operator authentication required"}, 'sign in under "All requests" first'),
        (429, {}, "too many attempts, wait one minute"),
        (403, {"detail": "valid origin header is required"}, "valid origin header is required"),
    ],
)
def test_the_approval_page_permits_another_attempt_after_a_refusal(broker, status, body, text) -> None:
    result = _run(_approval_page(broker, _approved(broker)), ("click", "withdraw"), ("reply", status, body))
    end = result["shown"][-1]
    assert end["text"]["state"] == f'Not withdrawn: {text}. Click "Withdraw approval" to try again.'
    assert end["usable"] == ["withdraw"]


@needs_node
@pytest.mark.parametrize("lost", [("fail",), ("reply", 500, {})])
def test_the_approval_page_reads_the_state_after_a_lost_answer(broker, lost) -> None:
    request_id = _approved(broker)
    page = _approval_page(broker, request_id)
    url = f"{_url(broker.mode, request_id)}/status"
    waiting = broker.client.get(url, headers=UNIFI_OP).json()
    result = _run(page, ("click", "withdraw"), lost, ("poll",), ("reply", 200, waiting))
    unknown, after = result["shown"][2], result["shown"][-1]
    assert (unknown["usable"], unknown["text"]["state"][:36]) == ([], "The result of this attempt is not kn")
    assert after["usable"] == ["withdraw"]
    assert "the approval still waits for the pickup" in after["text"]["state"]


@needs_node
@pytest.mark.parametrize("state", ["pending", "expired"])
def test_the_approval_page_has_the_control_only_while_the_approval_waits(broker, state) -> None:
    request_id = _approved(broker)
    if state == "pending":
        broker.store.connection.execute(f"UPDATE {broker.table} SET status = 'pending', pickup_deadline = NULL")
    else:
        broker.clock[0] = _row(broker, request_id)["pickup_deadline"] + 1
    assert "withdraw" not in _run(_approval_page(broker, request_id))["shown"][0]["usable"]


@needs_node
def test_the_pages_have_the_control_for_an_approval_of_an_early_release(broker) -> None:
    request_id = _approved(broker)
    broker.store.connection.execute(f"UPDATE {broker.table} SET pickup_deadline = NULL")
    assert _run(_approval_page(broker, request_id))["shown"][0]["usable"] == ["withdraw"]
    _sign_in(broker.client)
    (label,) = _run(broker.client.get("/").text)["shown"][0]["buttons"]
    assert label.startswith("Withdraw approval: ")
    # The pickup is possible without a deadline too, and ends the control.
    assert _pick_up(broker.client, broker.mode, request_id).status_code == 200
    assert _run(_approval_page(broker, request_id))["shown"][0]["usable"] == []
    assert _run(broker.client.get("/").text)["shown"][0]["buttons"] == []


@needs_node
def test_the_console_withdraws_only_a_waiting_approval(broker) -> None:
    client = broker.client
    used, request_id = _approved(broker), _approved(broker)
    assert _pick_up(client, broker.mode, used).status_code == 200
    _sign_in(client)
    page = client.get("/").text
    assert re.search(r'<div id="withdraw-msg" [^>]*role="status"', page)
    refused = {"detail": PICKED_UP}
    done = _withdraw(client, request_id).json()
    data = client.get("/v1/operator/requests").json()
    result = _run(
        page, ("dismiss", "Withdraw approval"), ("click", "Withdraw approval"), ("reply", 409, refused),
        ("reply", 429, {}), ("click", "Withdraw approval"), ("reply", 200, done), ("reply", 200, data),
    )
    start, dismissed, _, failed = result["shown"][:4]
    (label,) = start["buttons"]
    name = label.removeprefix("Withdraw approval: ")
    assert ("Allow Test" if broker.mode == "unifi" else "CT 9001") in name
    assert dismissed["buttons"] == [label]
    assert set(result["questions"]) == {f"Withdraw the approval of {name}? The operation then needs a new request."}
    assert failed["text"]["withdraw-msg"] == PICKED_UP
    withdrawal = f"POST /v1/operator/requests/{request_id}/withdrawal"
    assert [call for call in result["calls"] if call.startswith("POST")] == [withdrawal] * 2
    end = result["shown"][-1]
    assert (end["buttons"], end["text"]["withdraw-msg"]) == ([], "")
    # A click on the button does not open the approval page.
    assert (result["bubbled"], result["reloads"]) == (0, 0)


@needs_node
def test_the_console_loads_again_without_a_session(broker) -> None:
    _approved(broker)
    _sign_in(broker.client)
    result = _run(broker.client.get("/").text, ("click", "Withdraw approval"), ("reply", 401, {}))
    assert result["reloads"] == 1


@needs_node
def test_a_refresh_during_the_call_permits_no_second_call(broker) -> None:
    _approved(broker)
    _sign_in(broker.client)
    waiting = broker.client.get("/v1/operator/requests").json()
    result = _run(
        broker.client.get("/").text, ("click", "Withdraw approval"), ("click", "refresh-btn"), ("hold",),
        ("reply", 200, waiting), ("click", "Withdraw approval"), ("fail",), ("click", "Withdraw approval"),
    )
    shown = result["shown"]
    (label,) = shown[4]["buttons"]
    # The click on the new button does nothing until the end of the call. Then another attempt is possible.
    assert [len(step["text"]["withdraw-msg"]) > 0 for step in shown] == [False] * 6 + [True, False]
    assert len(result["questions"]) == 2
    name = label.removeprefix("Withdraw approval: ")
    text = f"The broker did not answer for {name}. Look at its state in the list before you try again."
    assert shown[6]["text"]["withdraw-msg"] == text

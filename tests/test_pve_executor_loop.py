"""Tests for the sequential pull-executor loop, recovery, migration and sd_notify."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from types import SimpleNamespace

import pytest

from privilege_broker.core.canonical import canonical_json, sha256
from privilege_broker.core.signing import SigningKey
from privilege_broker.pve.common import Policy
from privilege_broker.pve.executor import ExecutionStore, accept_grant
from privilege_broker.pve.executor_backend import PveApiError, TaskOutcome
from privilege_broker.pve.executor_client import (
    BrokerRefusedError,
    Candidate,
    ClaimOutcomeUnknownError,
    NotSentError,
    Work,
)
from privilege_broker.pve.executor_loop import run_forever, run_once, sd_notify
from privilege_broker.pve.grant import PveGrant, sign_grant

KEY = SigningKey.generate()
PUB = KEY.private_key.public_key()
POLICY = Policy(grants={"ct.reboot": frozenset({7001})}, snapshot_retention_days=7, version=3)
NOW, REQ = 1_800_000_000, "00000000-0000-4000-8000-000000000001"
UPID = "UPID:node-a:0001:0002:0003:vzreboot:7001:executor@pve:"
PROPOSAL = {"schema": "pve-proposal-v1", "action": "ct.reboot", "target_kind": "ct", "target_id": 7001, "params": {}}
OK_RESULT = SimpleNamespace(upid=UPID, snapshot_name=None, remaining_expired=0)


def _reply(executor: str) -> bytes:
    grant = PveGrant(
        request_id=REQ, approval_id=REQ, request_digest="d" * 64, executor=executor,
        arguments_digest=sha256(canonical_json(PROPOSAL).encode()), policy_version=3,
        issued_at=NOW, expires_at=NOW + 90,
    )
    return json.dumps(sign_grant(grant, KEY).to_envelope() | {"proposal": PROPOSAL}).encode()


def _candidate() -> Candidate:
    return Candidate(REQ, "ct.reboot", "ct", 7001, sha256(canonical_json(PROPOSAL).encode()), NOW + 90)


class _Client:
    def __init__(
        self, work: Work | Exception, reply: bytes | Exception, proposal=PROPOSAL, *, result_errors=()
    ) -> None:
        self.work_item, self.reply, self.proposal = work, reply, proposal
        self.result_errors, self.claimed, self.results = list(result_errors), [], []

    def work(self) -> Work:
        if isinstance(self.work_item, Exception):
            raise self.work_item
        return self.work_item

    def claim(self, request_id: str) -> bytes:
        self.claimed.append(request_id)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply

    def recovery(self, request_id: str) -> tuple[dict, bool]:
        if isinstance(self.proposal, Exception):
            raise self.proposal
        return self.proposal, True

    def result(self, request_id: str, state: str, code: str) -> None:
        if self.result_errors:
            raise self.result_errors.pop(0)
        self.results.append((request_id, state, code))


class _Backend:
    def __init__(self, locality: list[bool | Exception], *, res: object = OK_RESULT, on_local=None) -> None:
        self.locality, self.res, self.on_local = list(locality), res, on_local
        self.dispatched, self.reconciled = [], []
        self.poll_args = self.read_back_args = None

    def is_local(self, node: str, target_kind: str, target_id: int) -> bool:
        if self.on_local:
            self.on_local()
        item = self.locality.pop(0) if self.locality else False
        if isinstance(item, Exception):
            raise item
        return item

    def dispatch(self, action: str, target_id: int, req_id: str, retention_days: int) -> object:
        self.dispatched.append((action, target_id, req_id))
        if isinstance(self.res, Exception):
            raise self.res
        return self.res

    def poll_task(self, upid: str, deadline: float, *, remaining_expired: int = 0) -> TaskOutcome:
        self.poll_args = (upid, remaining_expired)
        return TaskOutcome("SUCCEEDED", "PRUNED_PARTIAL" if remaining_expired else "TASK_OK")

    def reconcile_task(self, upid: str, *, action: str, remaining_expired: int | None = None) -> TaskOutcome:
        self.reconciled.append((upid, action))
        if action == "ct.snapshot_prune" and remaining_expired is None:
            return TaskOutcome("UNCERTAIN", "PRUNE_RECOVERY_UNKNOWN")
        return TaskOutcome("SUCCEEDED", "TASK_OK")

    def read_back(self, action: str, target_id: int, *, snapshot_name: str | None = None) -> bool:
        self.read_back_args = (action, target_id, snapshot_name)
        return True


def _run(tmp_path: Path, name: str, client: _Client, backend: _Backend, node: str, clock_fn=lambda: NOW, prep=None):
    with ExecutionStore(tmp_path / f"{name}.db") as store:
        if prep:
            prep(store)
        run_once(
            client=client, backend=backend, store=store, policy=POLICY,
            executor_id=node, public_key=PUB, node=node, timeout=5.0, clock=clock_fn,
        )


def test_two_executors_migration_and_locality_errors(tmp_path: Path) -> None:
    cases = [
        ("a", _Client(Work((_candidate(),), ()), _reply("node-a")), _Backend([False]), "node-a"),
        ("p", _Client(Work((_candidate(),), ()), _reply("node-a")), _Backend([PveApiError("d")]), "node-a"),
        ("b", _Client(Work((_candidate(),), ()), _reply("node-b")), _Backend([True, True]), "node-b"),
        ("m", _Client(Work((_candidate(),), ()), _reply("node-b")), _Backend([True, False]), "node-b"),
        ("u", _Client(Work((_candidate(),), ()), _reply("node-b")), _Backend([True, PveApiError("d")]), "node-b"),
    ]
    for name, c, b, node in cases:
        _run(tmp_path, name, c, b, node)
    (ca, ba), (cp, bp), (cb, bb), (cm, bm), (cu, bu) = ((r[1], r[2]) for r in cases)
    assert ca.claimed == cp.claimed == ba.dispatched == bp.dispatched == bm.dispatched == bu.dispatched == []
    assert cb.claimed == [REQ] and len(bb.dispatched) == 1 and cb.results == [(REQ, "SUCCEEDED", "TASK_OK")]
    assert cm.results == [(REQ, "REFUSED", "TARGET_MOVED")]
    assert cu.results == [(REQ, "UNCERTAIN", "LOCALITY_UNAVAILABLE")]


def test_crash_recovery_and_dispatch_result_passthrough(tmp_path: Path) -> None:
    acc = accept_grant(_reply("node-a"), public_key=PUB, executor="node-a", request_id=REQ, policy=POLICY, now=NOW)
    later, prep_d = (lambda: NOW + 90), (lambda s: (s.claim(acc, NOW), s.dispatched(REQ, UPID, NOW)))
    c1, b1 = _Client(Work((), (REQ,)), _reply("node-a")), _Backend([True])
    c2, b2 = _Client(Work((), (REQ,)), _reply("node-a")), _Backend([True])
    c3, b3 = _Client(Work((), (REQ,)), _reply("node-a"), PROPOSAL | {"action": "ct.snapshot_prune"}), _Backend([True])
    _run(tmp_path, "before", c1, b1, "node-a", later, lambda s: s.claim(acc, NOW))
    _run(tmp_path, "after", c2, b2, "node-a", later, prep_d)
    _run(tmp_path, "prune", c3, b3, "node-a", later, prep_d)
    assert b1.dispatched == b2.dispatched == b3.dispatched == []
    assert c1.results == [(REQ, "UNCERTAIN", "NO_UPID_AFTER_CLAIM")]
    assert (b2.reconciled, c2.results) == ([(UPID, "ct.reboot")], [(REQ, "SUCCEEDED", "TASK_OK")])
    assert b3.reconciled == [(UPID, "ct.snapshot_prune")]
    assert c3.results == [(REQ, "UNCERTAIN", "PRUNE_RECOVERY_UNKNOWN")]
    partial = SimpleNamespace(upid=UPID, snapshot_name="broker-aaaaaaaaaaaa", remaining_expired=2)
    cp, bp = _Client(Work((_candidate(),), ()), _reply("node-a")), _Backend([True, True], res=partial)
    _run(tmp_path, "partial", cp, bp, "node-a")
    assert bp.poll_args == (UPID, 2) and bp.read_back_args == ("ct.reboot", 7001, "broker-aaaaaaaaaaaa")
    assert cp.results == [(REQ, "SUCCEEDED", "PRUNED_PARTIAL")]
    ticks, d_err = iter([NOW, NOW, NOW + 90, NOW + 90]), PveApiError("x")
    ce, be = _Client(Work((_candidate(),), ()), _reply("node-a")), _Backend([True, True])
    cl, bl = _Client(Work((_candidate(),), ()), ClaimOutcomeUnknownError("lost")), _Backend([True])
    cd, bd = _Client(Work((_candidate(),), ()), _reply("node-a")), _Backend([True, True], res=d_err)
    _run(tmp_path, "e", ce, be, "node-a", lambda: next(ticks))
    _run(tmp_path, "l", cl, bl, "node-a")
    _run(tmp_path, "d", cd, bd, "node-a")
    assert be.dispatched == bl.dispatched == cl.results == []
    assert ce.results == [(REQ, "FAILED", "EXPIRED")] and cd.results == [(REQ, "UNCERTAIN", "DISPATCH_UNKNOWN")]
    now_box, probes = [NOW], []
    csl, bsl = _Client(Work((_candidate(),), ()), _reply("node-a")), _Backend(
        [True, True], on_local=lambda: (probes.append(1), now_box.__setitem__(0, NOW + 90) if len(probes) == 2 else 0)
    )
    _run(tmp_path, "sl", csl, bsl, "node-a", lambda: now_box[0])
    assert bsl.dispatched == [] and csl.results == [(REQ, "FAILED", "EXPIRED")] and len(probes) == 2
    t_gap = iter([NOW, NOW + 90])
    cg, bg = _Client(Work((_candidate(),), ()), _reply("node-a"), result_errors=[NotSentError("x")]), _Backend([True])
    c_rec = _Client(Work((), (REQ,)), _reply("node-a"))
    with ExecutionStore(tmp_path / "gap.db") as sg:
        run_once(client=cg, backend=bg, store=sg, policy=POLICY, executor_id="node-a",
                 public_key=PUB, node="node-a", timeout=5.0, clock=lambda: next(t_gap))
        row = sg.recover(REQ, NOW + 90)
        assert row is not None and (row["state"], row["result_code"]) == ("FAILED", "EXPIRED")
        run_once(client=c_rec, backend=_Backend([]), store=sg, policy=POLICY, executor_id="node-a",
                 public_key=PUB, node="node-a", timeout=5.0, clock=lambda: NOW + 90)
    assert bg.dispatched == cg.results == [] and c_rec.results == [(REQ, "FAILED", "EXPIRED")]
    c_bad = _Client(Work((_candidate(),), ()), _reply("other-node"), result_errors=[NotSentError("x")])
    c_bad_rec = _Client(Work((), (REQ,)), _reply("node-a"))
    with ExecutionStore(tmp_path / "bad.db") as sb:
        run_once(client=c_bad, backend=_Backend([True]), store=sb, policy=POLICY, executor_id="node-a",
                 public_key=PUB, node="node-a", timeout=5.0, clock=lambda: NOW)
        row = sb.recover(REQ, NOW + 90)
        assert row is not None and (row["state"], row["result_code"]) == ("REFUSED", "GRANT_INVALID")
        run_once(client=c_bad_rec, backend=_Backend([]), store=sb, policy=POLICY, executor_id="node-a",
                 public_key=PUB, node="node-a", timeout=5.0, clock=lambda: NOW + 90)
        dup = _Client(Work((_candidate(),), ()), _reply("other-node"))
        run_once(client=dup, backend=_Backend([True]), store=sb, policy=POLICY, executor_id="node-a",
                 public_key=PUB, node="node-a", timeout=5.0, clock=lambda: NOW + 91)
        row_after = sb.recover(REQ, NOW + 91)
    assert c_bad.results == dup.results == [] and c_bad_rec.results == [(REQ, "REFUSED", "GRANT_INVALID")]
    assert row_after is not None and (row_after["state"], row_after["result_code"]) == ("REFUSED", "GRANT_INVALID")
    bad_rec = [
        ("dm", BrokerRefusedError(409, "digest_mismatch"), lambda s: s.claim(acc, NOW), "NO_UPID_AFTER_CLAIM"),
        ("dmd", BrokerRefusedError(409, "digest_mismatch"), prep_d, "DIGEST_MISMATCH"),
        ("vm", PROPOSAL | {"action": "vm.reboot"}, prep_d, "UNSUPPORTED_ACTION"),
    ]
    for name, prop, prep, code in bad_rec:
        cr, br = _Client(Work((), (REQ,)), _reply("node-a"), prop), _Backend([])
        _run(tmp_path, name, cr, br, "node-a", later, prep)
        assert cr.results == [(REQ, "UNCERTAIN", code)] and br.reconciled == []


def test_run_forever_sd_notify_and_error_handling(tmp_path: Path) -> None:
    with ExecutionStore(tmp_path / "err.db") as store:
        kw = dict(client=_Client(NotSentError("x"), b""), backend=_Backend([]), store=store,
                  policy=POLICY, executor_id="node-a", public_key=PUB, node="node-a", timeout=5.0)
        assert run_once(**kw) is False
        with pytest.raises(NotSentError):
            run_once(**kw, raise_on_error=True)
    cs, bs = _Client(Work((_candidate(), _candidate()), ()), _reply("node-a")), _Backend([True, True])
    with ExecutionStore(tmp_path / "stop.db") as store:
        run_once(client=cs, backend=bs, store=store, policy=POLICY, executor_id="node-a",
                 public_key=PUB, node="node-a", timeout=5.0, stopping=lambda: True)
    assert cs.claimed == bs.dispatched == []
    sock_path, events, calls, waits = tmp_path / "notify.sock", [], [False, False, True], []
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
        receiver.bind(str(sock_path))
        receiver.settimeout(1.0)
        assert sd_notify("READY=1", environ={"NOTIFY_SOCKET": str(sock_path)}) is True
        assert receiver.recv(64) == b"READY=1"
    assert sd_notify("READY=1", environ={}) is False
    with ExecutionStore(tmp_path / "loop.db") as store:
        run_forever(
            poll_interval=0.01, stopping=lambda: calls.pop(0) if calls else True,
            notify=lambda m: events.append(m) or True, wait_stop=lambda s: waits.append(s) or True,
            client=_Client(Work((), ()), _reply("node-a")), backend=_Backend([]),
            store=store, policy=POLICY, executor_id="node-a", public_key=PUB, node="node-a", timeout=5.0,
        )
    assert events == ["READY=1", "WATCHDOG=1", "STOPPING=1"] and waits == [0.01]

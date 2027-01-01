"""Sequential poll, recovery and dispatch loop for the API-only PVE pull executor.

Zero inbound ports, zero SSH, zero ``server``-extra dependencies. Every grant is
re-checked locally before dispatch, every UPID is persisted before polling, and
recovery never re-dispatches a write.
"""

from __future__ import annotations

import os
import socket
import time
from collections.abc import Callable, Mapping
from contextlib import suppress
from typing import Any

from .common import TYPED_ACTIONS, Policy
from .executor import ExecutionStore, accept_grant
from .executor_backend import PveApiBackend, PveApiError, TaskOutcome
from .executor_client import BrokerRefusedError, Candidate, ExecutorCallError, ExecutorClient
from .grant import GrantError

_TERMINAL = frozenset({"SUCCEEDED", "FAILED", "REFUSED", "UNCERTAIN"})


def sd_notify(message: str, *, environ: Mapping[str, str] = os.environ) -> bool:
    """Send one systemd readiness/watchdog datagram when ``NOTIFY_SOCKET`` is set."""
    address = environ.get("NOTIFY_SOCKET", "")
    if not address or address[0] not in ("/", "@"):
        return False
    target = "\0" + address[1:] if address[0] == "@" else address
    with suppress(OSError), socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.connect(target)
        sock.sendall(message.encode("ascii"))
        return True
    return False


def _finish(client: ExecutorClient, store: ExecutionStore, req_id: str, state: str, code: str, now: int) -> None:
    store.finish(req_id, state, code, now)
    with suppress(ExecutorCallError):
        client.result(req_id, state, code)


def _recover_one(req_id: str, *, client: ExecutorClient, backend: PveApiBackend, store: ExecutionStore, clock) -> None:
    proposal: dict[str, Any] | None = None
    try:
        proposal, _ = client.recovery(req_id)
    except BrokerRefusedError as err:
        if (err.status, err.code) != (409, "digest_mismatch"):
            return
    except ExecutorCallError:
        return
    row = store.recover(req_id, int(clock()))
    if row is None:
        with suppress(ExecutorCallError):
            client.result(req_id, "UNCERTAIN", "NO_UPID_AFTER_CLAIM")
        return
    state = row["state"]
    if state in _TERMINAL:
        with suppress(ExecutorCallError):
            client.result(req_id, state, row["result_code"])
    elif state == "DISPATCHED":
        if proposal is None:
            _finish(client, store, req_id, "UNCERTAIN", "DIGEST_MISMATCH", int(clock()))
            return
        action = proposal["action"]
        if action not in TYPED_ACTIONS:
            _finish(client, store, req_id, "UNCERTAIN", "UNSUPPORTED_ACTION", int(clock()))
            return
        outcome = backend.reconcile_task(row["upid"], action=action)
        if outcome.code != "TASK_STILL_RUNNING":
            _finish(client, store, req_id, outcome.state, outcome.code, int(clock()))


def _run_candidate(
    candidate: Candidate, *, client: ExecutorClient, backend: PveApiBackend, store: ExecutionStore,
    policy: Policy, executor_id: str, public_key: Any, node: str, timeout: float, clock: Callable[[], float],
) -> None:
    request_id = candidate.request_id
    if not policy.allows_mutation(candidate.target_kind, candidate.action, candidate.target_id):
        return
    try:
        if not backend.is_local(node, candidate.target_kind, candidate.target_id):
            return
        raw = client.claim(request_id)
    except (PveApiError, ExecutorCallError):
        return
    try:
        accepted = accept_grant(
            raw, public_key=public_key, executor=executor_id,
            request_id=request_id, policy=policy, now=int(clock()),
        )
    except GrantError:
        if store.record_terminal(request_id, "REFUSED", "GRANT_INVALID", int(clock()), executor=executor_id):
            with suppress(ExecutorCallError):
                client.result(request_id, "REFUSED", "GRANT_INVALID")
        return
    claim_now = int(clock())
    if not store.claim(accepted, claim_now):
        if claim_now >= accepted.grant.expires_at:
            grant = accepted.grant
            if store.record_terminal(
                request_id, "FAILED", "EXPIRED", claim_now,
                arguments_digest=grant.arguments_digest, executor=grant.executor,
                issued_at=grant.issued_at, expires_at=grant.expires_at,
            ):
                with suppress(ExecutorCallError):
                    client.result(request_id, "FAILED", "EXPIRED")
        return
    # Re-read clock after local claim and before dispatch (zero tolerance).
    now = int(clock())
    if now >= accepted.grant.expires_at:
        _finish(client, store, request_id, "FAILED", "EXPIRED", now)
        return
    try:
        local_now = backend.is_local(node, accepted.target_kind, accepted.target_id)
    except PveApiError:
        _finish(client, store, request_id, "UNCERTAIN", "LOCALITY_UNAVAILABLE", int(clock()))
        return
    if not local_now:
        _finish(client, store, request_id, "REFUSED", "TARGET_MOVED", int(clock()))
        return
    now = int(clock())
    if now >= accepted.grant.expires_at:
        _finish(client, store, request_id, "FAILED", "EXPIRED", now)
        return
    try:
        result = backend.dispatch(accepted.action, accepted.target_id, request_id, policy.snapshot_retention_days)
    except PveApiError:
        _finish(client, store, request_id, "UNCERTAIN", "DISPATCH_UNKNOWN", int(clock()))
        return
    except ValueError:
        _finish(client, store, request_id, "REFUSED", "DISPATCH_REFUSED", int(clock()))
        return
    if result is None:
        _finish(client, store, request_id, "SUCCEEDED", "NO_EXPIRED_SNAPSHOTS", int(clock()))
        return
    store.dispatched(request_id, result.upid, int(clock()))
    outcome = backend.poll_task(result.upid, time.monotonic() + timeout, remaining_expired=result.remaining_expired)
    if outcome.state == "SUCCEEDED":
        if not backend.read_back(accepted.action, accepted.target_id, snapshot_name=result.snapshot_name):
            outcome = TaskOutcome("UNCERTAIN", "READ_BACK_FAILED")
    _finish(client, store, request_id, outcome.state, outcome.code, int(clock()))


def run_once(
    *, client: ExecutorClient, backend: PveApiBackend, store: ExecutionStore, policy: Policy,
    executor_id: str, public_key: Any, node: str, timeout: float, clock: Callable[[], float] = time.time,
    stopping: Callable[[], bool] = lambda: False, raise_on_error: bool = False,
) -> bool:
    """Run one recovery and candidate poll cycle; return whether ``work()`` succeeded."""
    try:
        work = client.work()
    except ExecutorCallError:
        if raise_on_error:
            raise
        return False
    for request_id in work.recover_ids:
        if stopping():
            return True
        _recover_one(request_id, client=client, backend=backend, store=store, clock=clock)
    for candidate in work.candidates:
        if stopping():
            return True
        _run_candidate(
            candidate, client=client, backend=backend, store=store, policy=policy,
            executor_id=executor_id, public_key=public_key, node=node, timeout=timeout, clock=clock,
        )
    return True


def run_forever(
    *, poll_interval: float, stopping: Callable[[], bool], notify: Callable[[str], bool] = sd_notify,
    sleep=time.sleep, wait_stop: Callable[[float], bool] | None = None, **cycle_kwargs: Any,
) -> None:
    """Poll sequentially until *stopping()* is true, sending systemd notifications."""
    notify("READY=1")
    try:
        while not stopping():
            run_once(**cycle_kwargs, stopping=stopping)
            notify("WATCHDOG=1")
            if not stopping():
                wait_stop(poll_interval) if wait_stop is not None else sleep(poll_interval)
    finally:
        notify("STOPPING=1")

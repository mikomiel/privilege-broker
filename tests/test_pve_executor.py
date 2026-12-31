"""The offline core of a pull executor: the check of a claim reply and the durable record of one dispatch."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest
from test_pve_pull_routes import KEY, NODE_A, POLICY, _add, _claim, broker  # noqa: F401
from test_pve_result import NOW, clock  # noqa: F401

from privilege_broker.core.canonical import b64encode, canonical_json, sha256
from privilege_broker.core.signing import SigningKey
from privilege_broker.pve.common import Policy
from privilege_broker.pve.executor import AcceptedGrant, ExecutionStore, accept_grant
from privilege_broker.pve.grant import GrantError, PveGrant, sign_grant

REQUEST = "00000000-0000-4000-8000-000000000001"
UPID = "UPID:node-a:0001:0002:0003:vzreboot:7001:executor@pve:"
PROPOSAL = {"schema": "pve-proposal-v1", "action": "ct.reboot", "target_kind": "ct", "target_id": 7001, "params": {}}


def _grant(proposal: dict = PROPOSAL, **changes) -> PveGrant:
    fields = {
        "request_id": REQUEST, "approval_id": REQUEST, "request_digest": "d" * 64, "executor": "pve-node-a",
        "arguments_digest": sha256(canonical_json(proposal).encode()), "policy_version": 3,
        "issued_at": NOW, "expires_at": NOW + 90,
    }
    return PveGrant(**fields | changes)


def _reply(proposal: dict = PROPOSAL, key: SigningKey = KEY, **changes) -> dict:
    return sign_grant(_grant(proposal, **changes), key).to_envelope() | {"proposal": proposal}


def _accept(reply: dict | bytes, **changes) -> AcceptedGrant:
    options = {
        "public_key": KEY.private_key.public_key(), "executor": "pve-node-a", "request_id": REQUEST,
        "policy": POLICY, "now": NOW,
    }
    return accept_grant(reply if isinstance(reply, bytes) else json.dumps(reply).encode(), **options | changes)


def _refusal(reply: dict | bytes, **changes) -> str:
    with pytest.raises(GrantError) as caught:
        _accept(reply, **changes)
    return caught.value.reason.value


@pytest.mark.parametrize(("action", "target"), [("ct.reboot", 7001), ("vm.start", 8001)])
def test_the_executor_accepts_a_reply_of_the_broker(broker, action: str, target: int) -> None:  # noqa: F811
    store, client = broker
    request_id = _add(store, action, target)
    reply = _claim(client, request_id, NODE_A | {"X-PVE-Executor-Capabilities": "ct.lifecycle,vm.lifecycle"})
    assert reply.status_code == 200
    accepted = _accept(reply.content, request_id=request_id)
    assert (accepted.action, accepted.target_kind, accepted.target_id) == (action, action[:2], target)
    assert (accepted.grant.request_id, accepted.grant.expires_at) == (request_id, NOW + 90)
    assert _refusal(reply.content, request_id=REQUEST) == "wrong_request"
    assert _refusal(reply.content, request_id=None) == "wrong_request"


def test_the_grant_is_valid_from_its_first_to_before_its_last_second() -> None:
    reply = _reply()
    assert _accept(reply, now=NOW) == _accept(reply, now=NOW + 89)
    assert _refusal(reply, now=NOW - 1) == "not_yet_valid"
    assert _refusal(reply, now=NOW + 90) == "expired"


def test_a_grant_for_another_use_is_refused() -> None:
    assert _refusal(_reply(key=SigningKey.generate())) == "bad_signature"
    for name, value in (("request_digest", "e" * 64), ("approval_id", "other"), ("expires_at", NOW + 80)):
        reply = _reply()
        reply["grant"][name] = value
        assert _refusal(reply) == "bad_signature"
    assert _refusal(_reply(executor="pve-node-b")) == "wrong_executor"
    assert _refusal(_reply(policy_version=2)) == "wrong_policy"
    long = _reply()
    long["grant"]["expires_at"] = NOW + 91
    # The broker code refuses to sign this one, so sign it here: the reason must not be the signature.
    long["signature"] = b64encode(KEY.sign(canonical_json(long["grant"]).encode()))
    assert _refusal(long) == "lifetime"


@pytest.mark.parametrize("change", [{"target_id": 7002}, {"action": "ct.snapshot"}])
def test_a_changed_operation_does_not_match_its_digest(change: dict) -> None:
    policy = Policy(dict.fromkeys(("ct.reboot", "ct.snapshot"), frozenset({7001, 7002})), 7, version=3)
    reply = _reply()
    reply["proposal"] = PROPOSAL | change
    assert _refusal(reply, policy=policy) == "digest_mismatch"


def test_the_local_policy_and_the_closed_actions_decide() -> None:
    guests = frozenset({7001})
    wide = {"ct.reboot": guests, "ct.exec": guests, "ct.other": guests}
    policy = Policy(wide, 7, version=3, vm_grants={"ct.reboot": guests})
    _accept(_reply(), policy=policy)
    for change in ({"action": "ct.exec"}, {"action": "ct.other"}, {"target_kind": "vm"}, {"target_kind": "node"}):
        assert _refusal(_reply(PROPOSAL | change), policy=policy) == "unsupported_operation"
    assert _refusal(_reply(PROPOSAL | {"target_id": 7002})) == "policy_refused"
    assert _refusal(_reply(), policy=Policy(wide, 7, version=3, denied_ct=guests)) == "policy_refused"


FORMS = (
    {"target_id": True}, {"target_id": 7001.0}, {"target_id": "7001"}, {"target_id": 0}, {"action": ["ct.reboot"]},
    {"target_kind": None}, {"params": {"force": 1}}, {"params": []}, {"schema": "pve-proposal-v2"},
    {"pre_state_digest": "e" * 64},
)


def test_a_reply_of_another_form_is_refused_also_with_a_valid_signature() -> None:
    good = _reply()
    text = json.dumps(good)
    broken = [_reply(PROPOSAL | change) for change in FORMS] + [
        good | {"more": 1}, {name: good[name] for name in ("grant", "signature")}, good | {"signature": None},
        good | {"signature": good["signature"] + "="}, good | {"grant": good["grant"] | {"more": 1}},
        good | {"grant": None}, good | {"proposal": []}, b"", b"[]", b"\xff", b"[" * 100_000,
        text.replace('"action"', '"action": "ct.stop", "action"').encode(),
        text.replace('"executor"', '"executor": "pve-node-b", "executor"').encode(),
        text.replace('"proposal"', '"proposal": {}, "proposal"').encode(),
    ]
    for name in ("issued_at", "expires_at", "policy_version"):
        for value in (True, "3", 3.0, None):
            broken.append(good | {"grant": good["grant"] | {name: value}})
    assert [_refusal(reply) for reply in broken] == ["malformed"] * len(broken)


@pytest.fixture
def database(tmp_path) -> Path:
    return tmp_path / "state" / "executions.sqlite3"


ACCEPTED = AcceptedGrant(_grant(), "ct.reboot", "ct", 7001)


def _record(state: str, upid: str | None, code: str | None, updated_at: int) -> dict:
    return {
        "request_id": REQUEST, "arguments_digest": ACCEPTED.grant.arguments_digest, "executor": "pve-node-a",
        "issued_at": NOW, "expires_at": NOW + 90, "state": state, "upid": upid, "result_code": code,
        "updated_at": updated_at,
    }


def test_the_steps_are_stored_privately_and_a_replay_gets_no_dispatch(database) -> None:
    with ExecutionStore(database) as store:
        assert store.synchronous_level == 2
        assert store.recover(REQUEST, NOW) is None
        with pytest.raises(ValueError, match="does not permit"):
            store.dispatched(REQUEST, UPID, NOW)
        assert store.claim(ACCEPTED, NOW)
        modes = {path.name: path.stat().st_mode & 0o777 for path in (database.parent, *database.parent.iterdir())}
        assert modes.pop("state") == 0o700 and list(modes.values()) == [0o600] * 3
        assert store.recover(REQUEST, NOW + 89) == _record("CLAIMED", None, None, NOW)
        store.dispatched(REQUEST, UPID, NOW + 1)
        with pytest.raises(ValueError, match="does not permit"):
            store.dispatched(REQUEST, UPID + "2", NOW + 1)
        store.finish(REQUEST, "SUCCEEDED", "OK", NOW + 2)
        with pytest.raises(ValueError, match="does not permit"):
            store.finish(REQUEST, "FAILED", "TASK_FAILED", NOW + 3)
    with ExecutionStore(database) as store:
        assert not store.claim(ACCEPTED, NOW + 4)
        assert store.recover(REQUEST, NOW + 500) == _record("SUCCEEDED", UPID, "OK", NOW + 2)


def test_a_claim_outside_the_validity_of_the_grant_stores_nothing(database) -> None:
    with ExecutionStore(database) as store:
        assert not store.claim(ACCEPTED, NOW - 1) and not store.claim(ACCEPTED, NOW + 90)
        assert store.recover(REQUEST, NOW) is None
        assert store.claim(ACCEPTED, NOW + 89)


def test_a_step_with_an_invalid_value_stores_nothing(database) -> None:
    with ExecutionStore(database) as store:
        store.claim(ACCEPTED, NOW)
        for upid in ("", "task", "UPID:", UPID + "\n", "UPID:" + "a" * 251):
            with pytest.raises(ValueError, match="task ID"):
                store.dispatched(REQUEST, upid, NOW)
        for state, code in (("CLAIMED", "OK"), ("succeeded", "OK"), ("FAILED", "bad code"), ("FAILED", "OK\n")):
            with pytest.raises(ValueError, match="state or code"):
                store.finish(REQUEST, state, code, NOW)
        assert store.recover(REQUEST, NOW) == _record("CLAIMED", None, None, NOW)


def _process(database: Path, code: str) -> subprocess.Popen:
    setup = f"""
import os, signal, sys
from dataclasses import replace
from pathlib import Path
from privilege_broker.pve.executor import AcceptedGrant, ExecutionStore
from privilege_broker.pve.grant import PveGrant
grant = PveGrant(**{_grant().to_claims()!r})
accepted = AcceptedGrant(grant, "ct.reboot", "ct", 7001)
store = ExecutionStore(Path({str(database)!r}))
"""
    return subprocess.Popen(
        [sys.executable, "-c", setup + code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        cwd=Path(__file__).parents[1],
    )


def test_two_processes_that_claim_the_same_ids_get_each_one_once(database) -> None:
    code = """
print("ready", flush=True)
sys.stdin.readline()
for number in range(50):
    print(int(store.claim(replace(accepted, grant=replace(grant, request_id=str(number))), grant.issued_at)))
"""
    processes = [_process(database, code) for _ in range(2)]
    assert [process.stdout.readline() for process in processes] == ["ready\n"] * 2
    for process in processes:
        process.stdin.write("go\n")
        process.stdin.flush()
    wins = [process.communicate(timeout=30)[0].split() for process in processes]
    assert [process.returncode for process in processes] == [0, 0]
    assert [int(first) + int(second) for first, second in zip(*wins, strict=True)] == [1] * 50


@pytest.mark.parametrize("dispatched", [False, True])
def test_a_killed_process_leaves_no_second_dispatch(database, dispatched: bool) -> None:
    step = f"store.dispatched({REQUEST!r}, {UPID!r}, {NOW})\n" if dispatched else ""
    process = _process(database, f"assert store.claim(accepted, {NOW})\n{step}os.kill(os.getpid(), signal.SIGKILL)")
    process.communicate(timeout=30)
    assert process.returncode == -signal.SIGKILL
    with ExecutionStore(database) as store:
        assert not store.claim(ACCEPTED, NOW + 1)
        found = store.recover(REQUEST, NOW + 90)
        if dispatched:
            assert found == _record("DISPATCHED", UPID, None, NOW)
            store.finish(REQUEST, "SUCCEEDED", "OK", NOW + 91)
        else:
            assert found == _record("UNCERTAIN", None, "NO_UPID_AFTER_CLAIM", NOW + 90)
            with pytest.raises(ValueError, match="does not permit"):
                store.dispatched(REQUEST, UPID, NOW + 91)
        assert not store.claim(ACCEPTED, NOW + 92)


@pytest.mark.parametrize("case", ["group", "directory", "link", "wal link", "fifo", "owner"])
def test_an_unsafe_file_is_refused(database, monkeypatch, case: str) -> None:
    ExecutionStore(database).close()
    other = database.with_name("other")
    if case == "group":
        database.chmod(0o640)
    elif case == "directory":
        database.parent.chmod(0o750)
    elif case == "link":
        database.rename(other)
        database.symlink_to(other)
    elif case == "wal link":
        database.with_name(database.name + "-wal").symlink_to(other)
    elif case == "fifo":
        database.unlink()
        os.mkfifo(database, 0o600)
    else:
        user = os.geteuid() + 1
        monkeypatch.setattr(os, "geteuid", lambda: user)
    with pytest.raises(OSError):
        ExecutionStore(database)

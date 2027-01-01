"""The offline core of a pull executor: check one claim reply, and dispatch it at most once.

``accept_grant`` checks what the broker returned for a claim. ``ExecutionStore`` keeps the durable record. The order
of a caller is: ``accept_grant``, ``claim``, call PVE only if ``claim`` returned true, ``dispatched`` with the task
ID before any wait, ``finish``. After a crash, ``recover`` returns what is known, and nothing permits a second call.

Nothing here opens a connection or calls PVE. ``executor_client`` makes the calls to the broker.
``executor_command`` runs ``privilege-broker-pve-executor`` on top of this core.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.canonical import canonical_json, sha256, unique_names
from ..core.signing import VerifyingKey
from .common import TYPED_ACTIONS, VM_MUTATION_ACTIONS, Policy
from .dispatcher import DurableStore, _require_regular_owner
from .grant import GrantError, GrantRefusal, PveGrant, verify_grant

PROPOSAL_SCHEMA = "pve-proposal-v1"

_ACTIONS = {"ct": TYPED_ACTIONS, "vm": VM_MUTATION_ACTIONS}
_REPLY_KEYS = frozenset({"grant", "signature", "proposal"})
_PROPOSAL_KEYS = frozenset({"schema", "action", "target_kind", "target_id", "params"})
_RESULT_STATES = frozenset({"SUCCEEDED", "FAILED", "REFUSED", "UNCERTAIN"})
# The broker accepts only this form of a code.
_CODE_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\Z")
# Keep aligned with privilege_broker.pve.results.CONFLICTING_REPORTS; results.py needs the server extra.
_CONFLICTING_REPORTS = "CONFLICTING_REPORTS"
_UPID_RE = re.compile(r"\AUPID:[\x21-\x7e]{1,250}\Z")


@dataclass(frozen=True)
class AcceptedGrant:
    """A verified grant and the operation that it permits. Get one only from :func:`accept_grant`."""

    grant: PveGrant
    action: str
    target_kind: str
    target_id: int


def check_proposal(proposal: Any) -> dict[str, Any]:
    """Return a proposal of the one supported form, or raise ``ValueError``. This gives no authority."""
    if not isinstance(proposal, dict) or proposal.keys() != _PROPOSAL_KEYS:
        raise ValueError("proposal keys are not exact")
    if proposal["schema"] != PROPOSAL_SCHEMA or proposal["params"] != {}:
        raise ValueError("proposal schema or parameters are not supported")
    if not isinstance(proposal["action"], str) or not isinstance(proposal["target_kind"], str):
        raise ValueError("proposal action and target_kind must be strings")
    if type(proposal["target_id"]) is not int or proposal["target_id"] < 1:
        raise ValueError("proposal target_id must be a positive integer")
    return proposal


def _parse_reply(reply: bytes) -> tuple[PveGrant, dict[str, Any]]:
    data = json.loads(reply.decode("utf-8"), object_pairs_hook=unique_names)
    if not isinstance(data, dict) or data.keys() != _REPLY_KEYS:
        raise ValueError("claim reply keys are not exact")
    if not isinstance(data["signature"], str):
        raise ValueError("claim reply signature must be a string")
    proposal = check_proposal(data["proposal"])
    return PveGrant.from_claims(data["grant"], data["signature"]), proposal


def accept_grant(
    reply: bytes, *, public_key: VerifyingKey, executor: str, request_id: str, policy: Policy, now: int
) -> AcceptedGrant:
    """Return the operation that the claim *reply* permits now, or raise ``GrantError`` with the reason.

    *public_key* is the pinned key of the broker. *now* is the clock of this node, and there is no tolerance:
    the grant is valid for ``issued_at <= now < expires_at``. The reply has only the digest of the request that the
    person approved and not the request, so this cannot recompute ``request_digest``.
    """
    # verify_grant skips a binding that is None.
    if not isinstance(request_id, str):
        raise GrantError(GrantRefusal.WRONG_REQUEST, "the requested request ID must be a string")
    try:
        grant, proposal = _parse_reply(reply)
        verify_grant(
            grant, public_key, expected_executor=executor, expected_policy_version=policy.version, now=now,
            expected_request_id=request_id,
            expected_arguments_digest=sha256(canonical_json(proposal).encode("ascii")),
        )
    except GrantError:
        raise
    except (ValueError, RecursionError) as exc:
        raise GrantError(GrantRefusal.MALFORMED, "the claim reply is malformed") from exc
    action, kind, target = proposal["action"], proposal["target_kind"], proposal["target_id"]
    if action not in _ACTIONS.get(kind, frozenset()):
        raise GrantError(GrantRefusal.UNSUPPORTED_OPERATION, "the executor does not support this operation")
    if not policy.allows_mutation(kind, action, target):
        raise GrantError(GrantRefusal.POLICY_REFUSED, "the local policy does not permit this operation")
    return AcceptedGrant(grant, action, kind, target)


def _require_private(info: os.stat_result) -> None:
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise PermissionError(errno.EACCES, "the execution store must be private to this account")


class ExecutionStore(DurableStore):
    """One dispatch for each request ID, ever, on this node.

    ``CLAIMED`` becomes ``DISPATCHED`` with the task ID, and either becomes one final result. Each step is on the disk
    when its method returns, and a step that does not fit the stored state raises ``ValueError``. Rows are never
    deleted. The file must be on a local filesystem, in a directory that only this account can use.
    """

    def __init__(self, db_path: Path) -> None:
        db_path = Path(db_path)
        db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_private(os.stat(db_path.parent))
        for path in (db_path, *(db_path.with_name(db_path.name + suffix) for suffix in ("-wal", "-shm"))):
            # lstat, because closing a second descriptor of the file would end the SQLite locks of this process.
            with suppress(FileNotFoundError):
                info = os.lstat(path)
                _require_regular_owner(info)
                _require_private(info)
        super().__init__(db_path)

    def _create_tables(self, deadline: float) -> None:
        self._wait_for_the_next_statement(deadline)
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS executions (
              request_id TEXT PRIMARY KEY,
              arguments_digest TEXT NOT NULL,
              executor TEXT NOT NULL,
              issued_at INTEGER NOT NULL,
              expires_at INTEGER NOT NULL,
              state TEXT NOT NULL,
              upid TEXT,
              result_code TEXT,
              updated_at INTEGER NOT NULL
            )
            """
        )

    def claim(self, accepted: AcceptedGrant, now: int) -> bool:
        """Return true for at most one call for each request ID, and only while the grant is valid at *now*.

        Only that caller may dispatch. Outside the validity of the grant, this stores nothing. The call can wait for
        the database, so the caller must read its clock again before the dispatch. If the grant ended in the meantime,
        it must not dispatch, and stores ``REFUSED`` with ``finish``.
        """
        grant = accepted.grant
        if not grant.issued_at <= now < grant.expires_at:
            return False
        cursor = self._connection.execute(
            "INSERT INTO executions "
            "(request_id, arguments_digest, executor, issued_at, expires_at, state, updated_at) "
            "VALUES (?, ?, ?, ?, ?, 'CLAIMED', ?) ON CONFLICT (request_id) DO NOTHING",
            (grant.request_id, grant.arguments_digest, grant.executor, grant.issued_at, grant.expires_at, now),
        )
        return cursor.rowcount == 1

    def _step(self, request_id: str, change: str, values: tuple[Any, ...], states: str) -> None:
        cursor = self._connection.execute(
            f"UPDATE executions SET {change} WHERE request_id = ? AND state IN ({states})", (*values, request_id)
        )
        if cursor.rowcount != 1:
            raise ValueError("the stored execution does not permit this step")

    def dispatched(self, request_id: str, upid: str, now: int) -> None:
        """Store the ID of the PVE task that runs the operation."""
        if not _UPID_RE.match(upid):
            raise ValueError("the PVE task ID is invalid")
        self._step(request_id, "state = 'DISPATCHED', upid = ?, updated_at = ?", (upid, now), "'CLAIMED'")

    def finish(self, request_id: str, state: str, code: str, now: int) -> None:
        """Store the only result: ``SUCCEEDED``, ``FAILED``, ``REFUSED`` or ``UNCERTAIN``, with a short code."""
        if state not in _RESULT_STATES or not _CODE_RE.match(code) or code == _CONFLICTING_REPORTS:
            raise ValueError("the result state or code is invalid")
        change = "state = ?, result_code = ?, updated_at = ?"
        self._step(request_id, change, (state, code, now), "'CLAIMED', 'DISPATCHED'")

    def record_terminal(
        self, request_id: str, state: str, code: str, now: int, *,
        arguments_digest: str = "", executor: str = "", issued_at: int = 0, expires_at: int = 0,
    ) -> bool:
        """Persist a terminal no-dispatch row once so retries report the same outcome."""
        if state not in _RESULT_STATES or not _CODE_RE.match(code) or code == _CONFLICTING_REPORTS:
            raise ValueError("the result state or code is invalid")
        cursor = self._connection.execute(
            "INSERT INTO executions "
            "(request_id, arguments_digest, executor, issued_at, expires_at, state, result_code, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (request_id) DO NOTHING",
            (request_id, arguments_digest, executor, issued_at, expires_at, state, code, now),
        )
        return cursor.rowcount == 1

    def recover(self, request_id: str, now: int) -> dict[str, Any] | None:
        """Return the record, or ``None`` if this node never claimed the request.

        A claim without a task ID becomes ``UNCERTAIN`` when its grant ended. Before that, the process that claimed it
        can still run. This does not test that the process ended, so run one executor for each store.
        For ``DISPATCHED``, the caller asks PVE for the task and then calls :meth:`finish`.
        """
        self._connection.execute(
            "UPDATE executions SET state = 'UNCERTAIN', result_code = 'NO_UPID_AFTER_CLAIM', updated_at = ? "
            "WHERE request_id = ? AND state = 'CLAIMED' AND expires_at <= ?",
            (now, request_id, now),
        )
        row = self._connection.execute("SELECT * FROM executions WHERE request_id = ?", (request_id,)).fetchone()
        return dict(row) if row else None

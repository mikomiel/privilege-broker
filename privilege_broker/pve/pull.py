"""Pull execution of approved PVE requests: an executor finds work and claims it once.

A claim gives one signed ``pve-grant-v1`` with the proposal, and the broker never gives a second one. After a
lost reply, the executor must not claim again.

Not there yet: ``/recovery`` and ``/result`` for the executor, the creation of pull requests, the withdrawal of an
approval, and the executor program. Until then, no route creates a request that an executor can claim.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from threading import Lock
from typing import TYPE_CHECKING, Any, NoReturn
from uuid import UUID

from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse
from slowapi import Limiter

from ..core.audit import append_event
from ..core.canonical import canonical_json, sha256, unique_names
from ..core.codes import Code, RefusedError
from ..core.identity import MtlsIdentityExtractor, VerifiedClient
from ..core.limits import agent_limit, bind_identity
from ..core.pickup import PVE_NOT_PICKED_UP_SQL, pve_is_pull, pve_pull_grant_deadline
from ..core.refusals import Refusal
from ..core.signing import SigningKey
from ..core.version import PVE_EXECUTOR_COMPONENTS, ComponentVersions
from .common import Policy
from .grant import PveGrant, sign_grant

if TYPE_CHECKING:
    from .service import BrokerStore

CAPABILITIES_HEADER = "X-PVE-Executor-Capabilities"
_LIFECYCLE = ("start", "stop", "reboot", "shutdown")
_SNAPSHOT = ("snapshot", "snapshot_prune")
#: The closed list of tokens, each with its actions. No action needs ``node.service`` yet.
CAPABILITY_ACTIONS: Mapping[str, frozenset[str]] = {
    "ct.lifecycle": frozenset(f"ct.{verb}" for verb in _LIFECYCLE),
    "ct.snapshot": frozenset(f"ct.{verb}" for verb in _SNAPSHOT),
    "vm.lifecycle": frozenset(f"vm.{verb}" for verb in _LIFECYCLE),
    "vm.snapshot": frozenset(f"vm.{verb}" for verb in _SNAPSHOT),
    "node.service": frozenset(),
}

_WORK_LIMIT = 20
#: Without a limit, because the policy and the capabilities filter the rows after the query.
_WORK_SQL = f"""
    SELECT request_id, action, ct_id, target_kind, target_id, arguments_digest, expires_at FROM broker_requests
    WHERE execution_mode = 'pull' AND status = 'approved' AND {PVE_NOT_PICKED_UP_SQL}
      AND arguments_digest IS NOT NULL AND expires_at > ?
    ORDER BY expires_at, request_id
"""
_RECOVER_SQL = f"""
    SELECT request_id FROM broker_requests
    WHERE execution_mode = 'pull' AND claimed_by = ? AND claimed_at IS NOT NULL
      AND result_state IS NULL AND grant_expires_at <= ?
    ORDER BY claimed_at, request_id LIMIT {_WORK_LIMIT}
"""
_CLAIM_SQL = """
    UPDATE broker_requests
    SET claimed_at = :now, claimed_by = :executor, grant_expires_at = :grant_expires_at, expires_at = :grant_expires_at
    WHERE request_id = :request_id AND execution_mode = 'pull' AND status = 'approved' AND claimed_at IS NULL
      AND COALESCE(certificate_fetched, 0) = 0 AND expires_at > :now
"""


class ClaimOutcomes:
    """The outcomes of the claim calls of executors since the start of the process."""

    _BY_CODE = {Code.REQUEST_STATE_CONFLICT: "conflict", Code.REQUEST_EXPIRED: "expired"}

    def __init__(self) -> None:
        self._lock = Lock()
        self._totals = dict.fromkeys(("claimed", "conflict", "expired", "refused"), 0)

    def add(self, refusal: Code | None) -> None:
        """Count one call by the code of its refusal, or as a claim without one."""
        outcome = "claimed" if refusal is None else self._BY_CODE.get(refusal, "refused")
        with self._lock:
            self._totals[outcome] += 1

    def samples(self) -> list[tuple[Mapping[str, str], int]]:
        with self._lock:
            return [({"outcome": outcome}, total) for outcome, total in self._totals.items()]


def _capable_actions(request: Request) -> frozenset[str]:
    """Return the actions that the executor says it supports. This only filters and never gives authority."""
    values = request.headers.getlist(CAPABILITIES_HEADER) or ["ct.lifecycle"]
    tokens = [token.strip() for token in values[0].split(",")]
    if len(values) > 1 or any(token not in CAPABILITY_ACTIONS for token in tokens):
        raise Refusal(400, Code.INVALID_REQUEST, "invalid PVE executor capabilities header")
    return frozenset().union(*(CAPABILITY_ACTIONS[token] for token in tokens))


def _operation(row: Mapping[str, Any]) -> dict[str, Any]:
    """Return the action and the target of a stored request."""
    return {
        "action": row["action"],
        "target_kind": row["target_kind"] or "ct",
        "target_id": row["ct_id"] if row["target_id"] is None else row["target_id"],
    }


def _stored_proposal(row: Mapping[str, Any], operation: Mapping[str, Any]) -> dict[str, Any]:
    """Return the proposal if it has its stored digest and is for the *operation* that the policy check used."""
    try:
        proposal = json.loads(row["proposal_json"] or "", object_pairs_hook=unique_names)
    except (ValueError, RecursionError):
        proposal = None
    if (
        not isinstance(proposal, dict)
        or sha256(canonical_json(proposal).encode("ascii")) != row["arguments_digest"]
        or any(proposal.get(name) != value for name, value in operation.items())
    ):
        raise Refusal(409, Code.DIGEST_MISMATCH, "stored proposal does not match its digest or its request")
    return proposal


def _claim(
    store: BrokerStore, signer: SigningKey, policy: Policy, request_id: str, executor: str, actions: frozenset[str]
) -> JSONResponse:
    """Reserve the request for *executor* and return its only grant. A refusal or an error stores no claim."""
    with store.transaction():
        # The wait for the writer can outlast the deadline, so read the clock after it.
        now = int(time.time())
        try:
            row = store.get_broker_request(request_id, now)
        except RefusedError as exc:
            raise Refusal(404, exc.code, str(exc)) from None
        if not pve_is_pull(row):
            raise Refusal(409, Code.EXECUTION_MODE_MISMATCH, "this request is not for an executor")
        expired = row["status"] == "expired"
        if not expired:
            operation = _operation(row)
            if not policy.allows_mutation(**operation):
                raise Refusal(409, Code.POLICY_REFUSED, "the operate policy does not permit this operation")
            if operation["action"] not in actions:
                raise Refusal(409, Code.CAPABILITY_MISSING, "executor does not advertise required capability")
            proposal = _stored_proposal(row, operation)
            deadline = pve_pull_grant_deadline(row["expires_at"], now, pickup_deadline=row["pickup_deadline"])
            claimed = store.connection.execute(
                _CLAIM_SQL,
                {"now": now, "executor": executor, "grant_expires_at": deadline, "request_id": request_id},
            )
            if claimed.rowcount != 1:
                raise Refusal(409, Code.REQUEST_STATE_CONFLICT, "execution authorization is unavailable")
            summary = f"executor {executor}, arguments digest {row['arguments_digest']}"
            append_event(store, request_id, "pve_execution_claimed", summary, now)
            # Inside the transaction, so that an error of the signer rolls back the claim and its event.
            grant = sign_grant(
                PveGrant(
                    request_id=request_id, approval_id=request_id, request_digest=row["digest"],
                    arguments_digest=row["arguments_digest"], executor=executor, policy_version=policy.version,
                    issued_at=now, expires_at=deadline,
                ),
                signer,
            )
            try:
                # Also inside: a proposal that JSON cannot carry unchanged must not use up the only grant.
                reply = JSONResponse(grant.to_envelope() | {"proposal": proposal})
            except (ValueError, RecursionError):
                raise Refusal(409, Code.DIGEST_MISMATCH, "stored proposal is not valid JSON for a reply") from None
    if expired:
        # After the commit: the read above stored the expiry and its event.
        raise Refusal(409, Code.REQUEST_EXPIRED, "request has expired")
    return reply


def install_pull_routes(
    app: FastAPI, store: BrokerStore, signer: SigningKey, policy: Policy, extractor: MtlsIdentityExtractor,
    limiter: Limiter, refuse: Callable[[Request, str], NoReturn], component_versions: ComponentVersions,
    outcomes: ClaimOutcomes,
) -> None:
    """Add the routes for the executors that *extractor* knows."""

    async def executor_client(request: Request) -> VerifiedClient:
        """Refuse each other caller before the route reads a request or counts the call for its identity."""
        try:
            client = extractor.extract(request)
        except PermissionError:
            refuse(request, "PVE executor is not authorized")
        bind_identity(request, client)
        return client

    executor_only = Depends(executor_client)

    def note_version(client: VerifiedClient, request: Request) -> None:
        component_versions.note(client.identity, request.headers, allowed_components=PVE_EXECUTOR_COMPONENTS)

    @app.get("/v1/pve/work")
    @agent_limit(limiter, "120/minute")
    def pve_work(request: Request, response: Response, client: VerifiedClient = executor_only) -> dict[str, Any]:
        actions = _capable_actions(request)
        candidates: list[dict[str, Any]] = []
        with store.lock:
            now = int(time.time())
            for row in store.connection.execute(_WORK_SQL, (now,)):
                operation = _operation(row)
                if operation["action"] in actions and policy.allows_mutation(**operation):
                    stored = {name: row[name] for name in ("request_id", "arguments_digest", "expires_at")}
                    candidates.append(stored | operation)
                    if len(candidates) == _WORK_LIMIT:
                        break
            recover = store.connection.execute(_RECOVER_SQL, (client.identity, now)).fetchall()
        note_version(client, request)
        return {"candidates": candidates, "recover_ids": [row["request_id"] for row in recover]}

    @app.post("/v1/pve/requests/{request_id}/claim")
    @agent_limit(limiter, "120/minute")
    def pve_claim(request_id: UUID, request: Request, client: VerifiedClient = executor_only) -> JSONResponse:
        try:
            reply = _claim(store, signer, policy, str(request_id), client.identity, _capable_actions(request))
        except Refusal as exc:
            outcomes.add(exc.code)
            raise
        outcomes.add(None)
        note_version(client, request)
        return reply

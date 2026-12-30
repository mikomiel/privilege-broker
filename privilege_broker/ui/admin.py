"""Security page: the admins, their passkeys and sessions, and changes that a passkey confirms.

The routes exist only while the deployment enables them. A session can read and
propose. Only ``core.admins`` applies a change.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Sequence
from importlib.resources import files
from typing import TYPE_CHECKING, Any

from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict

from ..core.admins import apply_change, propose_change, revision
from ..core.algorithms import REPLACEMENT_RECOMMENDED, algorithm_name, describe_algorithms
from ..core.canonical import sha256
from ..core.ceremony import AssertionVerifier, CeremonyError
from ..core.codes import Code, RefusedError
from ..core.limits import identity_key
from ..core.passkeys import (
    ACTIVE_SESSIONS,
    CHALLENGE_TTL_SECONDS,
    STORED_PASSKEYS,
    BrokerPasskey,
    PasskeyStore,
    RegistrationVerifier,
)
from ..core.refusals import Refusal
from ..core.registrations import RegistrationKey, accept_registration, open_addition, open_invitations
from ..core.request_body import JsonObject
from ..core.text import visible_text
from ..identity_notices import IdentityNotices, describe_change, target_name
from .pages import html_page
from .session import NO_STORE_HEADERS, OperatorSessions, passkey_options

if TYPE_CHECKING:
    from slowapi import Limiter

LATEST_CHANGES = 20

_APPROVALS_STAY = "An approval that is already given stays valid until its deadline, or until an admin withdraws it."

#: The only kinds that these routes accept, each with the title and the effect that the admin confirms.
_KINDS = {
    "admin.rename": ("Change your admin name", "Your identity, passkeys and earlier records stay the same."),
    "passkey.rename": ("Rename a passkey", "The passkey continues to work."),
    "passkey.add": ("Add a passkey", "The new passkey can sign in and approve requests with your name."),
    "passkey.revoke": (
        "Revoke a passkey",
        f"The passkey can never be used again, and its sessions end. {_APPROVALS_STAY}",
    ),
    "invitation.create": (
        "Invite an admin",
        "You get a link for 24 hours. It gives only the right to register a passkey. After that, an admin must "
        "confirm this passkey, and then the person has the same rights as you.",
    ),
    "invitation.cancel": ("Cancel an invitation", "The link and a passkey that it registered can no longer be used."),
    "admin.add": (
        "Confirm a new admin",
        "The person can sign in and approve each request, and invite and remove admins, the same as you.",
    ),
    "admin.remove": (
        "Remove an admin",
        "All passkeys, sessions and open invitations of the admin end. Only a new invitation or the broker host can "
        f"give access again. {_APPROVALS_STAY}",
    ),
    "session.end": ("End one session", _APPROVALS_STAY),
    "admin.sign-out": ("End all sessions of one admin", _APPROVALS_STAY),
    "session.end-all": ("End all sessions of all admins", _APPROVALS_STAY),
}

#: Releases up to 0.6.2 cannot verify ES384.
_ES384_ONLY = (
    "Release 0.6.2 and earlier cannot use a passkey with ES384. Before a rollback to such a release, "
    "an admin needs a passkey with another algorithm."
)

_SECURITY_HTML_TEMPLATE = files(__package__).joinpath("templates/security.html").read_text(encoding="utf-8")


class ProposedChange(BaseModel):
    """The kind and the values of a change. ``core.admins`` checks the values."""

    model_config = ConfigDict(extra="forbid")
    kind: str
    params: JsonObject


class ChangeAssertion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    credential: JsonObject


class NewPasskey(ChangeAssertion):
    registration_id: str


def install_admin_ui(
    app: FastAPI,
    store: PasskeyStore,
    verifier: AssertionVerifier,
    limiter: Limiter,
    notices: IdentityNotices,
    *,
    rp_id: str,
    origin: str,
    operator_only: Sequence[Any],
    registration_verifier: RegistrationVerifier,
    registration_options: Callable[[RegistrationKey], dict[str, Any]],
    algorithms: Sequence[int],
) -> None:
    """Install ``/security`` and its routes.

    *operator_only* refuses the identity of an agent. *algorithms* are those of an added or invited passkey.
    """
    sessions = OperatorSessions(store, origin)

    @app.get("/security", response_class=HTMLResponse, dependencies=operator_only)
    @limiter.limit("60/minute", key_func=identity_key)
    def security_page(request: Request) -> HTMLResponse:
        # The page is the same for each caller. Its script gets the data, or shows how to sign in.
        return html_page(_SECURITY_HTML_TEMPLATE, {})

    @app.get("/v1/operator/security", dependencies=operator_only)
    @limiter.limit("60/minute", key_func=identity_key)
    def security_state(request: Request) -> JSONResponse:
        return JSONResponse(_overview(store, sessions.require(request)), headers=NO_STORE_HEADERS)

    @app.post("/v1/operator/passkeys/options", dependencies=operator_only)
    @limiter.limit("20/minute", key_func=identity_key)
    def new_passkey_options(request: Request) -> JSONResponse:
        sessions.require_origin(request)
        session = sessions.require(request)
        try:
            with store.transaction():
                key = open_addition(store, session["session_id"], algorithms, int(time.time()))
            options = registration_options(key)
        except RefusedError as exc:
            raise _refusal(exc) from None
        return JSONResponse(
            {"registration_id": key.registration_id, "options": options}, headers=NO_STORE_HEADERS
        )

    @app.post("/v1/operator/passkeys/complete", dependencies=operator_only)
    @limiter.limit("10/minute", key_func=identity_key)
    def complete_new_passkey(body: NewPasskey, request: Request) -> JSONResponse:
        # The result is a candidate without authority. Only the change ``passkey.add`` gives it.
        sessions.require_origin(request)
        session = sessions.require(request)
        key = RegistrationKey(body.registration_id, session["session_id"])
        try:
            accept_registration(store, key, body.credential, registration_verifier)
        except RefusedError as exc:
            raise _refusal(exc) from None
        return JSONResponse({"status": "registered"}, headers=NO_STORE_HEADERS)

    @app.post("/v1/operator/changes", dependencies=operator_only)
    @limiter.limit("20/minute", key_func=identity_key)
    def propose(body: ProposedChange, request: Request) -> JSONResponse:
        sessions.require_origin(request)
        session = sessions.require(request)
        try:
            params = body.params
            if body.kind not in _KINDS or "algorithms" in params:
                raise CeremonyError("identity change is not valid", Code.INVALID_REQUEST)
            if body.kind == "invitation.create":
                params = params | {"algorithms": ",".join(str(int(number)) for number in algorithms)}
            proposal = propose_change(store, session["session_id"], body.kind, params, origin=origin)
        except RefusedError as exc:
            raise _refusal(exc) from None
        document = json.loads(proposal.document)
        return JSONResponse(
            {
                "change_id": proposal.change_id,
                "summary": _summary(store, document),
                "digest": sha256(proposal.document.encode()),
                "expires_at": document["expires_at"],
                "options": passkey_options(
                    rp_id, proposal.challenge, proposal.passkeys, lifetime_seconds=CHALLENGE_TTL_SECONDS
                ),
            },
            headers=NO_STORE_HEADERS,
        )

    @app.post("/v1/operator/changes/{change_id}/apply", dependencies=operator_only)
    @limiter.limit("5/minute", key_func=identity_key)
    def apply(
        change_id: str, body: ChangeAssertion, request: Request, background_tasks: BackgroundTasks
    ) -> JSONResponse:
        sessions.require_origin(request)
        session = sessions.require(request)
        try:
            number, token = apply_change(store, session["session_id"], change_id, body.credential, verifier)
        except RefusedError as exc:
            raise _refusal(exc) from None
        background_tasks.add_task(notices.send_first, number)
        signed_out = sessions.current(request) is None
        # The only time that anything shows this link. The fragment never goes to a server or into its log.
        link = {} if token is None else {"link": f"{origin}/v1/broker/register#{token}"}
        response = JSONResponse({"revision": number, "signed_out": signed_out} | link, headers=NO_STORE_HEADERS)
        if signed_out:
            sessions.delete_cookie(response)
        return response


def _refusal(exc: RefusedError) -> Refusal:
    return Refusal(401 if exc.code is Code.AUTHENTICATION_REQUIRED else 409, exc.code, str(exc))


def _summary(store: PasskeyStore, document: dict[str, Any]) -> dict[str, Any]:
    """Describe the stored document, never the request. Each value of the change has its own line."""
    title, effect = _KINDS[document["kind"]]
    params = document["params"]
    details = [("Confirmed by", target_name(store, "admin", document["actor"])[0])]
    # Reverse order, so that the passkey comes before its new name.
    invited = document["kind"].startswith("invitation.") or document["kind"] == "admin.add"
    for name in sorted(params, reverse=True):
        details += _details(store, "invited" if invited and name == "name" else name, params[name])
    own_session = document["kind"] == "session.end-all" or (
        params.get("session") == document["session"] or params.get("admin") == document["actor"]
    )
    if document["kind"] == "passkey.revoke":
        own_session = params["passkey"] == _session_passkey(store, document["session"])
        algorithm, others = _algorithms(store, params["passkey"])
        details += [("Admin", target_name(store, "passkey", params["passkey"])[1]), ("Algorithm", algorithm)]
        if algorithm != "ES384" and others == {"ES384"}:
            effect = f"{effect} {_ES384_ONLY}"
    elif document["kind"] == "admin.remove":
        details += _ending(store, params["admin"])
        left = {algorithm_name(key.public_key) for key in store.list_passkeys() if key.admin_id != params["admin"]}
        if left == {"ES384"}:
            effect = f"{effect} {_ES384_ONLY}"
    elif params.get("algorithm") == "ES384":
        effect = f"{effect} {_ES384_ONLY}"
    return {
        "title": title,
        "details": [{"label": label, "value": visible_text(value or "unknown")} for label, value in details],
        "effect": f"This also ends your present session. {effect}" if own_session else effect,
    }


def _details(store: PasskeyStore, name: str, value: str) -> list[tuple[str, str | None]]:
    """Describe one value of a change. The rows can be gone meanwhile, and then the broker refuses the change."""
    match name:
        case "name":
            return [("New name", value)]
        case "invited":
            return [("New admin", value)]
        case "invitation":
            by = [row["invited_by"] for row in open_invitations(store, int(time.time())) if row[0] == value]
            return [("Invitation", value[:8]), ("Invited by", by[0] if by else None)]
        case "algorithms":
            return [("Permitted algorithms", describe_algorithms(int(number) for number in value.split(",")))]
        case "registration":
            return [("Registration", value[:8])]
        case "candidate":
            return [("Key fingerprint", value[:16])]
        case "algorithm":
            return [("Algorithm", value)]
        case "admin":
            return [("Admin", target_name(store, "admin", value)[0])]
        case "passkey":
            return [("Passkey", target_name(store, "passkey", value)[0]), ("Passkey reference", value[:16])]
        case "session":
            with store.lock:
                row = store.connection.execute(f"{ACTIVE_SESSIONS} WHERE s.session_id = ?", (value,)).fetchone()
            if row is None:
                return [("Session", value[:8])]
            passkey, admin = target_name(store, "passkey", _reference(row["credential_id"]))
            started = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(row["created_at"]))
            return [("Session", value[:8]), ("Admin", admin), ("Passkey", passkey), ("Signed in", started)]
    raise NotImplementedError(f"the page cannot show the value {name}")


def _ending(store: PasskeyStore, admin_id: str) -> list[tuple[str, str]]:
    """Count what ends together with an admin."""
    now = int(time.time())
    with store.lock:
        execute = store.connection.execute
        sessions = execute(f"{ACTIVE_SESSIONS} WHERE s.admin_id = ? AND s.expires_at > ?", (admin_id, now)).fetchall()
        invitations = execute(
            "SELECT 1 FROM broker_registrations WHERE purpose = 'invitation' AND created_by = ? AND expires_at >= ?",
            (admin_id, now),
        ).fetchall()
        passkeys = [key for key in store.list_passkeys() if key.admin_id == admin_id]
    return [
        ("Passkeys that end", str(len(passkeys))),
        ("Sessions that end", str(len(sessions))),
        ("Open invitations that end", str(len(invitations))),
    ]


def _session_passkey(store: PasskeyStore, session_id: str) -> str | None:
    """Return the reference of the passkey that opened a session."""
    with store.lock:
        row = store.connection.execute(f"{ACTIVE_SESSIONS} WHERE s.session_id = ?", (session_id,)).fetchone()
    return None if row is None else _reference(row["credential_id"])


def _algorithms(store: PasskeyStore, reference: str) -> tuple[str | None, set[str]]:
    """Return the algorithm of an active passkey, and those of the other passkeys of its admin."""
    passkeys = store.list_passkeys()
    for passkey in passkeys:
        if passkey.reference == reference:
            others = [key for key in passkeys if key.admin_id == passkey.admin_id and key != passkey]
            return algorithm_name(passkey.public_key), {algorithm_name(key.public_key) for key in others}
    return None, set()


def _reference(credential_id: str) -> str:
    return BrokerPasskey(credential_id, "", b"", 0).reference


def _shown(value: str | None) -> str | None:
    return None if value is None else visible_text(value)


def _overview(store: PasskeyStore, session: dict[str, Any]) -> dict[str, Any]:
    """Return what the page shows. A removed admin and a revoked passkey are only in the latest changes."""
    execute = store.connection.execute
    with store.lock:
        admins = execute(
            "SELECT a.admin_id, a.display_name, a.created_at, "
            # A name of an admin has a prefix, so it cannot look like the host or the bootstrap.
            "COALESCE('admin ' || c.display_name, a.created_by) AS created_by "
            "FROM broker_admins a LEFT JOIN broker_admins c ON c.admin_id = a.created_by "
            "WHERE a.removed_at IS NULL ORDER BY a.display_name"
        ).fetchall()
        invitations = open_invitations(store, int(time.time()))
        passkeys = execute(STORED_PASSKEYS).fetchall()
        sessions = execute(
            f"{ACTIVE_SESSIONS} WHERE s.expires_at > ? ORDER BY s.created_at DESC", (int(time.time()),)
        ).fetchall()
        events = execute(
            "SELECT * FROM broker_identity_events ORDER BY sequence DESC LIMIT ?", (LATEST_CHANGES,)
        ).fetchall()
        changes = [describe_change(store, row) | {"notice": row["notice"]} for row in events]
        number = revision(store)
    passkey_names = {row["credential_id"]: row["name"] for row in passkeys}
    algorithms = {row["credential_id"]: algorithm_name(row["public_key"]) for row in passkeys}
    return {
        "revision": number,
        # The page shows each change under the title that its confirmation had.
        "titles": {kind: title for kind, (title, _) in _KINDS.items()},
        "admins": [
            {
                "admin_id": row["admin_id"],
                "name": visible_text(row["display_name"]),
                "created_at": row["created_at"],
                "created_by": _shown(row["created_by"]),
                "current": row["admin_id"] == session["admin_id"],
            }
            for row in admins
        ],
        "invitations": [
            {
                "invitation": row["registration_id"],
                "name": visible_text(row["name"]),
                "invited_by": _shown(row["invited_by"]),
                "registered": bool(row["registered"]),
                "expires_at": row["expires_at"],
            }
            for row in invitations
        ],
        "passkeys": [
            {
                "reference": _reference(row["credential_id"]),
                "name": _shown(row["name"]),
                "admin": visible_text(row["operator"]),
                # Without an active admin, the passkey gives no authority here.
                "active": row["admin_id"] is not None,
                "own": row["admin_id"] == session["admin_id"],
                "algorithm": algorithms[row["credential_id"]],
                "replacement_recommended": algorithms[row["credential_id"]] in REPLACEMENT_RECOMMENDED,
                "created_at": row["created_at"],
                "last_used_at": row["last_used_at"],
            }
            for row in passkeys
        ],
        "sessions": [
            {
                "session_id": row["session_id"],
                "admin": visible_text(row["operator"]),
                "passkey": _shown(passkey_names.get(row["credential_id"])),
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
                "current": row["session_id"] == session["session_id"],
            }
            for row in sessions
        ],
        "changes": [
            change | {name: _shown(change[name]) for name in ("actor", "target", "owner")} for change in changes
        ],
    }

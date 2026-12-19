"""Passkey-gated read-only operator console and unified request history API."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
import uuid
from importlib.resources import files
from typing import TYPE_CHECKING, Annotated, Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, StringConstraints
from slowapi.util import get_remote_address
from webauthn import generate_authentication_options
from webauthn.helpers import options_to_json
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from ..pve.authorization import b64decode
from .labels import PveDisplayLabels, UniFiDisplayLabels
from .view_models import (
    build_pve_history_item,
    build_unifi_history_item,
    html_json_attribute,
    render_template,
)

if TYPE_CHECKING:
    from slowapi import Limiter

    from ..pve.service import AssertionVerifier, BrokerStore
    from ..unifi import UniFiPolicy

DEFAULT_OPERATOR_SESSION_TTL_SECONDS = 8 * 3600
MIN_OPERATOR_SESSION_TTL_SECONDS = 300
MAX_OPERATOR_SESSION_TTL_SECONDS = 86_400
OPERATOR_CHALLENGE_TTL_SECONDS = 120
_MAX_ACTIVE_CHALLENGES = 100
_VALID_PROVIDERS = frozenset({"all", "pve", "unifi"})
_VALID_STATUSES = frozenset({"all", "pending", "approved", "denied", "expired", "cancelled"})
_NO_STORE_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}

_INDEX_HTML_TEMPLATE = files(__package__).joinpath("templates/index.html").read_text(encoding="utf-8")
APPROVAL_HTML_TEMPLATE = files(__package__).joinpath("templates/approval.html").read_text(encoding="utf-8")


class OperatorAssertion(BaseModel):
    """WebAuthn assertion submitted to start a read-only operator session."""

    model_config = ConfigDict(extra="forbid")
    challenge_id: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
    credential: dict[str, Any]


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _strip_internal(item: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in item.items() if key != "search_text"}


def validate_session_ttl(value: int) -> int:
    """Validate an operator session TTL in seconds."""
    if (
        type(value) is not int
        or not MIN_OPERATOR_SESSION_TTL_SECONDS <= value <= MAX_OPERATOR_SESSION_TTL_SECONDS
    ):
        raise ValueError(
            f"operator session TTL must be an integer between "
            f"{MIN_OPERATOR_SESSION_TTL_SECONDS} and {MAX_OPERATOR_SESSION_TTL_SECONDS}"
        )
    return value


def install_operator_ui(
    app: FastAPI,
    store: BrokerStore,
    verifier: AssertionVerifier,
    limiter: Limiter,
    *,
    rp_id: str,
    origin: str,
    pve_labels: PveDisplayLabels,
    unifi_policy: UniFiPolicy | None,
    session_ttl_seconds: int = DEFAULT_OPERATOR_SESSION_TTL_SECONDS,
) -> None:
    """Install the passkey-gated operator console at ``/`` and ``/v1/operator/*``."""
    session_ttl = validate_session_ttl(session_ttl_seconds)
    secure_cookie = origin.startswith("https://")
    cookie_name = "__Host-broker_session" if secure_cookie else "broker_session"
    unifi_labels = unifi_policy.labels if unifi_policy is not None else UniFiDisplayLabels()
    providers = ["pve", "unifi"] if unifi_policy is not None else ["pve"]
    table = store.connection

    with store._lock, store._transaction():
        table.execute(
            """
            CREATE TABLE IF NOT EXISTS broker_operator_challenges (
                challenge_id TEXT PRIMARY KEY,
                challenge BLOB NOT NULL,
                expires_at INTEGER NOT NULL
            )
            """
        )
        table.execute(
            """
            CREATE TABLE IF NOT EXISTS broker_operator_sessions (
                token_hash TEXT PRIMARY KEY,
                operator TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            )
            """
        )

    def _require_origin(request: Request) -> None:
        if request.headers.get("origin") != origin:
            raise HTTPException(status_code=403, detail="valid origin header is required")

    def _current_session(request: Request, now: int) -> dict[str, Any] | None:
        raw_token = request.cookies.get(cookie_name)
        if not raw_token:
            return None
        token_hash = _hash_token(raw_token)
        with store._lock:
            row = table.execute(
                """
                SELECT operator, created_at, expires_at FROM broker_operator_sessions
                WHERE token_hash = ? AND expires_at > ?
                """,
                (token_hash, now),
            ).fetchone()
        return dict(row) if row is not None else None

    def _query_history(
        *,
        provider: str,
        status: str,
        q: str,
        limit: int,
        offset: int,
        now: int,
    ) -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        with store._lock:
            pve_rows = table.execute(
                """
                SELECT request_id, action, ct_id, reason, requester, mtls_identity,
                       status, expires_at, approved_by, certificate_fetched, created_at
                FROM broker_requests
                ORDER BY created_at DESC, request_id DESC
                """
            ).fetchall()
            unifi_rows = (
                table.execute(
                    """
                    SELECT request_id, proposal, requester, status, expires_at,
                           approved_by, claimed_at, result, created_at
                    FROM unifi_broker_requests
                    ORDER BY created_at DESC, request_id DESC
                    """
                ).fetchall()
                if unifi_policy is not None
                else []
            )
        for row in pve_rows:
            items.append(build_pve_history_item(row, pve_labels, now))
        for row in unifi_rows:
            items.append(build_unifi_history_item(row, unifi_labels, now))

        pve_count = sum(1 for item in items if item["provider"] == "pve")
        unifi_count = sum(1 for item in items if item["provider"] == "unifi")
        pending = sorted(
            (item for item in items if item["status"] == "pending"),
            key=lambda entry: (entry["expires_at"], entry["request_id"]),
        )
        counts = {
            "all": len(items),
            "pending": len(pending),
            "pve": pve_count,
            "unifi": unifi_count,
        }

        query = q.lower()
        filtered = [
            item
            for item in items
            if (provider == "all" or item["provider"] == provider)
            and (status == "all" or item["status"] == status)
            and (not query or query in item["search_text"])
        ]
        filtered.sort(key=lambda entry: (entry["created_at"], entry["request_id"]), reverse=True)
        total = len(filtered)
        page = filtered[offset : offset + limit]

        return {
            "pending": [_strip_internal(item) for item in pending],
            "items": [_strip_internal(item) for item in page],
            "total": total,
            "limit": limit,
            "offset": offset,
            "counts": counts,
        }

    @app.get("/", response_class=HTMLResponse)
    @limiter.limit("60/minute", key_func=get_remote_address)
    def operator_index(request: Request) -> HTMLResponse:
        now = int(time.time())
        session = _current_session(request, now)
        if session is None:
            payload: dict[str, Any] = {
                "authenticated": False,
                "has_passkey": store.has_passkey(),
                "providers": providers,
            }
        else:
            payload = {
                "authenticated": True,
                "operator": session["operator"],
                "expires_at": session["expires_at"],
                "providers": providers,
                "initial_data": _query_history(
                    provider="all",
                    status="all",
                    q="",
                    limit=25,
                    offset=0,
                    now=now,
                ),
            }
        body = render_template(_INDEX_HTML_TEMPLATE, {"__SESSION__": html_json_attribute(payload)})
        return HTMLResponse(body, headers=_NO_STORE_HEADERS)

    @app.post("/v1/operator/session/options")
    @limiter.limit("20/minute", key_func=get_remote_address)
    def operator_session_options(request: Request) -> JSONResponse:
        _require_origin(request)
        now = int(time.time())
        challenge = secrets.token_bytes(32)
        challenge_id = str(uuid.uuid4())
        with store._lock, store._transaction():
            passkeys = store.list_passkeys()
            if not passkeys:
                raise HTTPException(status_code=409, detail="no registered passkeys")
            table.execute("DELETE FROM broker_operator_challenges WHERE expires_at <= ?", (now,))
            active = table.execute("SELECT COUNT(*) FROM broker_operator_challenges").fetchone()[0]
            if active >= _MAX_ACTIVE_CHALLENGES:
                overflow = active - _MAX_ACTIVE_CHALLENGES + 1
                table.execute(
                    """
                    DELETE FROM broker_operator_challenges
                    WHERE challenge_id IN (
                        SELECT challenge_id FROM broker_operator_challenges
                        ORDER BY expires_at ASC, challenge_id ASC LIMIT ?
                    )
                    """,
                    (overflow,),
                )
            table.execute(
                "INSERT INTO broker_operator_challenges (challenge_id, challenge, expires_at) VALUES (?, ?, ?)",
                (challenge_id, challenge, now + OPERATOR_CHALLENGE_TTL_SECONDS),
            )
        options = generate_authentication_options(
            rp_id=rp_id,
            challenge=challenge,
            allow_credentials=[PublicKeyCredentialDescriptor(id=b64decode(key.credential_id)) for key in passkeys],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return JSONResponse(
            {"challenge_id": challenge_id, "options": json.loads(options_to_json(options))},
            headers=_NO_STORE_HEADERS,
        )

    @app.post("/v1/operator/session")
    @limiter.limit("10/minute", key_func=get_remote_address)
    def operator_session_create(body: OperatorAssertion, request: Request) -> JSONResponse:
        _require_origin(request)
        now = int(time.time())
        credential_id = body.credential.get("id")
        if not isinstance(credential_id, str):
            raise HTTPException(status_code=409, detail="credential ID is invalid")

        # Consume the challenge atomically in its own transaction so a failed
        # verification or replay cannot retry the same challenge.
        with store._lock, store._transaction():
            table.execute("DELETE FROM broker_operator_challenges WHERE expires_at <= ?", (now,))
            row = table.execute(
                "SELECT challenge, expires_at FROM broker_operator_challenges WHERE challenge_id = ?",
                (body.challenge_id,),
            ).fetchone()
            if row is not None:
                table.execute(
                    "DELETE FROM broker_operator_challenges WHERE challenge_id = ?",
                    (body.challenge_id,),
                )
        if row is None or row["expires_at"] < now:
            raise HTTPException(status_code=409, detail="challenge is expired or missing")

        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_token(raw_token)

        with store._lock, store._transaction():
            passkey = next((key for key in store.list_passkeys() if key.credential_id == credential_id), None)
            if passkey is None:
                raise HTTPException(status_code=409, detail="credential is not registered")
            try:
                operator, new_sign_count = verifier.verify(body.credential, row["challenge"], passkey)
            except ValueError:
                raise HTTPException(status_code=409, detail="passkey verification failed") from None
            if operator != passkey.operator:
                raise HTTPException(status_code=409, detail="credential operator mismatch")
            now = int(time.time())
            expires_at = now + session_ttl
            table.execute(
                "UPDATE broker_passkeys SET sign_count = ? WHERE credential_id = ?",
                (new_sign_count, passkey.credential_id),
            )
            table.execute("DELETE FROM broker_operator_sessions WHERE expires_at <= ?", (now,))
            table.execute(
                """
                INSERT INTO broker_operator_sessions (token_hash, operator, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (token_hash, operator, now, expires_at),
            )
            store._audit(
                "operator-session",
                "operator_session_created",
                f"operator {operator} signed in (read-only console)",
                now,
            )

        response = JSONResponse(
            {"authenticated": True, "operator": operator, "expires_at": expires_at},
            headers=_NO_STORE_HEADERS,
        )
        response.set_cookie(
            key=cookie_name,
            value=raw_token,
            max_age=session_ttl,
            path="/",
            secure=secure_cookie,
            httponly=True,
            samesite="strict",
        )
        return response

    @app.post("/v1/operator/logout")
    @limiter.limit("20/minute", key_func=get_remote_address)
    def operator_logout(request: Request) -> JSONResponse:
        _require_origin(request)
        raw_token = request.cookies.get(cookie_name)
        if raw_token:
            with store._lock, store._transaction():
                table.execute(
                    "DELETE FROM broker_operator_sessions WHERE token_hash = ?",
                    (_hash_token(raw_token),),
                )
        response = JSONResponse({"authenticated": False}, headers=_NO_STORE_HEADERS)
        response.delete_cookie(
            key=cookie_name,
            path="/",
            secure=secure_cookie,
            httponly=True,
            samesite="strict",
        )
        return response

    @app.get("/v1/operator/requests")
    @limiter.limit("60/minute", key_func=get_remote_address)
    def operator_requests(
        request: Request,
        provider: str = "all",
        status: str = "all",
        q: str = "",
        limit: int = 25,
        offset: int = 0,
    ) -> JSONResponse:
        now = int(time.time())
        session = _current_session(request, now)
        if session is None:
            raise HTTPException(status_code=401, detail="operator authentication required")
        if provider not in _VALID_PROVIDERS:
            raise HTTPException(status_code=400, detail="invalid provider filter")
        if status not in _VALID_STATUSES:
            raise HTTPException(status_code=400, detail="invalid status filter")
        cleaned_q = q.strip()
        if len(cleaned_q) > 100:
            raise HTTPException(status_code=400, detail="search query exceeds 100 characters")
        if not 1 <= limit <= 100:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 100")
        if offset < 0:
            raise HTTPException(status_code=400, detail="offset must be non-negative")
        if provider == "unifi" and unifi_policy is None:
            return JSONResponse(
                {
                    "pending": [],
                    "items": [],
                    "total": 0,
                    "limit": limit,
                    "offset": offset,
                    "counts": _query_history(
                        provider="all", status="all", q="", limit=1, offset=0, now=now
                    )["counts"],
                },
                headers=_NO_STORE_HEADERS,
            )
        data = _query_history(
            provider=provider,
            status=status,
            q=cleaned_q,
            limit=limit,
            offset=offset,
            now=now,
        )
        return JSONResponse(data, headers=_NO_STORE_HEADERS)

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
from webauthn import generate_authentication_options
from webauthn.helpers import options_to_json
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from ..core.limits import client_address_key
from ..core.pickup import pickup_view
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
_PENDING_INBOX_LIMIT = 100
_PVE_EFF_STATUS = (
    "CASE WHEN expires_at < ? AND "
    "(status = 'pending' OR (status = 'approved' AND COALESCE(certificate_fetched, 0) = 0)) "
    "THEN 'expired' ELSE status END"
)
_UNIFI_EFF_STATUS = (
    "CASE WHEN claimed_at IS NULL AND status IN ('pending', 'approved') AND expires_at <= ? "
    "THEN 'expired' ELSE status END"
)
_PVE_HISTORY_COLS = (
    "request_id, action, ct_id, reason, requester, mtls_identity, "
    "status, expires_at, approved_by, certificate_fetched, created_at, pickup_deadline"
)
_UNIFI_HISTORY_COLS = (
    "request_id, proposal, requester, status, expires_at, approved_by, claimed_at, result, created_at, pickup_deadline"
)
_PVE_SEARCH_EXPR = (
    "instr(lower(request_id || ' ' || action || ' ct ' || ct_id || ' ' || "
    "reason || ' ' || requester || ' ' || mtls_identity || ' ' || COALESCE(approved_by, '')), ?) > 0"
)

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
    pve_grant_ttl_seconds: int,
    unifi_request_ttl_seconds: int,
    unifi_grant_ttl_seconds: int,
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

    def _pve_item(row: Any, now: int) -> dict[str, Any]:
        item = build_pve_history_item(row, pve_labels, now, grant_ttl_seconds=pve_grant_ttl_seconds)
        return item | pickup_view(item["status"], row["pickup_deadline"], picked_up=bool(row["certificate_fetched"]))

    def _unifi_item(row: Any, now: int) -> dict[str, Any]:
        item = build_unifi_history_item(
            row,
            unifi_labels,
            now,
            request_ttl_seconds=unifi_request_ttl_seconds,
            grant_ttl_seconds=unifi_grant_ttl_seconds,
        )
        return item | pickup_view(item["status"], row["pickup_deadline"], picked_up=row["claimed_at"] is not None)

    def _where_clause(clauses: list[str]) -> str:
        return f"WHERE {' AND '.join(clauses)}" if clauses else ""

    def _pve_search_predicate(query: str) -> tuple[str | None, list[Any]]:
        if not query or query in "pve":
            return None, []
        matching_ct_ids = [ct_id for ct_id, lbl in pve_labels.containers.items() if query in lbl.lower()]
        if matching_ct_ids:
            placeholders = ", ".join("?" for _ in matching_ct_ids)
            return f"({_PVE_SEARCH_EXPR} OR ct_id IN ({placeholders}))", [query, *matching_ct_ids]
        return _PVE_SEARCH_EXPR, [query]

    def _fetch_by_ids(table_name: str, cols: str, ids: list[str]) -> dict[str, Any]:
        if not ids:
            return {}
        placeholders = ", ".join("?" for _ in ids)
        rows = table.execute(
            f"SELECT {cols} FROM {table_name} WHERE request_id IN ({placeholders})",
            ids,
        ).fetchall()
        return {str(row["request_id"]): row for row in rows}

    def _query_history(
        *,
        provider: str,
        status: str,
        q: str,
        limit: int,
        offset: int,
        now: int,
    ) -> dict[str, Any]:
        query = q.lower()
        has_unifi = unifi_policy is not None

        with store._lock:
            pve_all, pve_pending_cnt = table.execute(
                f"SELECT COUNT(*), COALESCE(SUM(CASE WHEN {_PVE_EFF_STATUS} = 'pending' THEN 1 ELSE 0 END), 0) "
                "FROM broker_requests",
                (now,),
            ).fetchone()
            if has_unifi:
                unifi_all, unifi_pending_cnt = table.execute(
                    f"SELECT COUNT(*), COALESCE(SUM(CASE WHEN {_UNIFI_EFF_STATUS} = 'pending' THEN 1 ELSE 0 END), 0) "
                    "FROM unifi_broker_requests",
                    (now,),
                ).fetchone()
            else:
                unifi_all, unifi_pending_cnt = 0, 0
            counts = {
                "all": int(pve_all) + int(unifi_all),
                "pending": int(pve_pending_cnt) + int(unifi_pending_cnt),
                "pve": int(pve_all),
                "unifi": int(unifi_all),
            }

            pve_pending_rows = table.execute(
                f"SELECT {_PVE_HISTORY_COLS} FROM broker_requests "
                "WHERE status = 'pending' AND expires_at >= ? "
                "ORDER BY expires_at ASC, request_id ASC LIMIT ?",
                (now, _PENDING_INBOX_LIMIT),
            ).fetchall()
            unifi_pending_rows = (
                table.execute(
                    f"SELECT {_UNIFI_HISTORY_COLS} FROM unifi_broker_requests "
                    "WHERE status = 'pending' AND expires_at > ? "
                    "ORDER BY expires_at ASC, request_id ASC LIMIT ?",
                    (now, _PENDING_INBOX_LIMIT),
                ).fetchall()
                if has_unifi
                else []
            )
            pending = sorted(
                [_pve_item(row, now) for row in pve_pending_rows]
                + [_unifi_item(row, now) for row in unifi_pending_rows],
                key=lambda entry: (entry["expires_at"], entry["request_id"]),
            )[:_PENDING_INBOX_LIMIT]

            pve_clauses: list[str] = []
            pve_params: list[Any] = []
            if status != "all":
                pve_clauses.append(f"({_PVE_EFF_STATUS}) = ?")
                pve_params.extend([now, status])

            unifi_clauses: list[str] = []
            unifi_params: list[Any] = []
            if status != "all":
                unifi_clauses.append(f"({_UNIFI_EFF_STATUS}) = ?")
                unifi_params.extend([now, status])

            page_items: list[dict[str, Any]] = []
            if not query:
                pve_where = _where_clause(pve_clauses)
                unifi_where = _where_clause(unifi_clauses)
                if provider == "pve" or not has_unifi:
                    total = int(
                        table.execute(
                            f"SELECT COUNT(*) FROM broker_requests {pve_where}", pve_params
                        ).fetchone()[0]
                    )
                    rows = table.execute(
                        f"SELECT {_PVE_HISTORY_COLS} FROM broker_requests {pve_where} "
                        "ORDER BY created_at DESC, request_id ASC LIMIT ? OFFSET ?",
                        [*pve_params, limit, offset],
                    ).fetchall()
                    page_items = [_pve_item(row, now) for row in rows]
                elif provider == "unifi":
                    total = int(
                        table.execute(
                            f"SELECT COUNT(*) FROM unifi_broker_requests {unifi_where}", unifi_params
                        ).fetchone()[0]
                    )
                    rows = table.execute(
                        f"SELECT {_UNIFI_HISTORY_COLS} FROM unifi_broker_requests {unifi_where} "
                        "ORDER BY created_at DESC, request_id ASC LIMIT ? OFFSET ?",
                        [*unifi_params, limit, offset],
                    ).fetchall()
                    page_items = [_unifi_item(row, now) for row in rows]
                else:
                    pve_total = int(
                        table.execute(
                            f"SELECT COUNT(*) FROM broker_requests {pve_where}", pve_params
                        ).fetchone()[0]
                    )
                    unifi_total = int(
                        table.execute(
                            f"SELECT COUNT(*) FROM unifi_broker_requests {unifi_where}", unifi_params
                        ).fetchone()[0]
                    )
                    total = pve_total + unifi_total
                    key_rows = table.execute(
                        f"""
                        SELECT provider, request_id, created_at FROM (
                            SELECT 'pve' AS provider, request_id, created_at FROM broker_requests {pve_where}
                            UNION ALL
                            SELECT 'unifi' AS provider, request_id, created_at FROM unifi_broker_requests {unifi_where}
                        )
                        ORDER BY created_at DESC, request_id ASC
                        LIMIT ? OFFSET ?
                        """,
                        [*pve_params, *unifi_params, limit, offset],
                    ).fetchall()
                    pve_ids = [str(row["request_id"]) for row in key_rows if row["provider"] == "pve"]
                    unifi_ids = [str(row["request_id"]) for row in key_rows if row["provider"] == "unifi"]
                    pve_map = _fetch_by_ids("broker_requests", _PVE_HISTORY_COLS, pve_ids)
                    unifi_map = _fetch_by_ids("unifi_broker_requests", _UNIFI_HISTORY_COLS, unifi_ids)
                    for key_row in key_rows:
                        rid = str(key_row["request_id"])
                        if key_row["provider"] == "pve" and rid in pve_map:
                            page_items.append(_pve_item(pve_map[rid], now))
                        elif key_row["provider"] == "unifi" and rid in unifi_map:
                            page_items.append(_unifi_item(unifi_map[rid], now))
            else:
                search_clause, search_params = _pve_search_predicate(query)
                if search_clause is not None:
                    pve_clauses.append(search_clause)
                    pve_params.extend(search_params)
                pve_where = _where_clause(pve_clauses)
                unifi_where = _where_clause(unifi_clauses)
                if provider == "pve" or not has_unifi:
                    total = int(
                        table.execute(
                            f"SELECT COUNT(*) FROM broker_requests {pve_where}", pve_params
                        ).fetchone()[0]
                    )
                    rows = table.execute(
                        f"SELECT {_PVE_HISTORY_COLS} FROM broker_requests {pve_where} "
                        "ORDER BY created_at DESC, request_id ASC LIMIT ? OFFSET ?",
                        [*pve_params, limit, offset],
                    ).fetchall()
                    page_items = [_pve_item(row, now) for row in rows]
                elif provider == "unifi":
                    unifi_rows = table.execute(
                        f"SELECT {_UNIFI_HISTORY_COLS} FROM unifi_broker_requests {unifi_where} "
                        "ORDER BY created_at DESC, request_id ASC",
                        unifi_params,
                    ).fetchall()
                    matched_unifi = [
                        item
                        for row in unifi_rows
                        if query in (item := _unifi_item(row, now))["search_text"]
                    ]
                    total = len(matched_unifi)
                    page_items = matched_unifi[offset : offset + limit]
                else:
                    pve_rows = table.execute(
                        f"SELECT {_PVE_HISTORY_COLS} FROM broker_requests {pve_where} "
                        "ORDER BY created_at DESC, request_id ASC",
                        pve_params,
                    ).fetchall()
                    unifi_rows = table.execute(
                        f"SELECT {_UNIFI_HISTORY_COLS} FROM unifi_broker_requests {unifi_where} "
                        "ORDER BY created_at DESC, request_id ASC",
                        unifi_params,
                    ).fetchall()
                    matched = [_pve_item(row, now) for row in pve_rows]
                    for row in unifi_rows:
                        item = _unifi_item(row, now)
                        if query in item["search_text"]:
                            matched.append(item)
                    matched.sort(key=lambda entry: (-entry["created_at"], entry["request_id"]))
                    total = len(matched)
                    page_items = matched[offset : offset + limit]

        return {
            "pending": [_strip_internal(item) for item in pending],
            "items": [_strip_internal(item) for item in page_items],
            "total": total,
            "limit": limit,
            "offset": offset,
            "counts": counts,
        }

    @app.get("/", response_class=HTMLResponse)
    @limiter.limit("60/minute", key_func=client_address_key)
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
    @limiter.limit("20/minute", key_func=client_address_key)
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
    @limiter.limit("10/minute", key_func=client_address_key)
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
    @limiter.limit("20/minute", key_func=client_address_key)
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
    @limiter.limit("60/minute", key_func=client_address_key)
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

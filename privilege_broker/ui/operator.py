"""Passkey-gated operator console and unified request history API. It gives no authority."""

from __future__ import annotations

import html
import secrets
import time
import uuid
from contextlib import suppress
from importlib.resources import files
from typing import TYPE_CHECKING, Annotated, Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, StringConstraints

from ..core.audit import append_event
from ..core.ceremony import CeremonyError, Purpose, begin, decision
from ..core.codes import Code, RefusedError
from ..core.outcomes import close_case
from ..core.pickup import (
    PVE_EFFECTIVE_STATUS_SQL,
    UNIFI_EFFECTIVE_STATUS_SQL,
    approval_held,
    pickup_view,
    pve_picked_up,
)
from ..core.refusals import Refusal
from ..core.request_body import JsonObject
from ..core.version import ComponentVersions, package_version
from ..core.withdrawal import withdraw_approval
from .labels import PveDisplayLabels, UniFiDisplayLabels
from .pages import html_page
from .session import NO_STORE_HEADERS, OperatorSessions, hash_token, passkey_options
from .view_models import (
    build_pve_history_item,
    build_unifi_history_item,
    html_json_attribute,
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
_SIGN_IN_SUBJECT = "operator-session"
_VALID_PROVIDERS = frozenset({"all", "pve", "unifi"})
_VALID_STATUSES = frozenset({"all", "pending", "approved", "denied", "expired", "cancelled"})
_PENDING_INBOX_LIMIT = 100
_OPEN_CASES_LIMIT = 100
_PVE_HISTORY_COLS = (
    "request_id, action, ct_id, reason, requester, mtls_identity, "
    "status, expires_at, approved_by, certificate_fetched, created_at, pickup_deadline, "
    "result_state, result_code, reported_at, report_expected, outcome_unknown_at, "
    "execution_mode, claimed_at, grant_expires_at, hold_until"
)
_UNIFI_HISTORY_COLS = (
    "request_id, proposal, requester, status, expires_at, approved_by, claimed_at, result, created_at, "
    "pickup_deadline, outcome_unknown_at, hold_until"
)
_PVE_SEARCH_EXPR = (
    "instr(python_lower(request_id || ' ' || action || ' ct ' || ct_id || ' ' || "
    "reason || ' ' || requester || ' ' || mtls_identity || ' ' || COALESCE(approved_by, '') || ' ' || "
    "COALESCE(result_code, '')), ?) > 0"
)

_INDEX_HTML_TEMPLATE = files(__package__).joinpath("templates/index.html").read_text(encoding="utf-8")
APPROVAL_HTML_TEMPLATE = files(__package__).joinpath("templates/approval.html").read_text(encoding="utf-8")


class OperatorAssertion(BaseModel):
    """WebAuthn assertion submitted to start an operator session."""

    model_config = ConfigDict(extra="forbid")
    challenge_id: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
    credential: JsonObject


def _strip_internal(item: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in item.items() if key != "search_text"}


def _component_list(versions: ComponentVersions) -> str:
    """Return the versions that the components reported, as HTML for a signed-in admin."""
    rows = "".join(
        f"<li>{html.escape(identity)}: {html.escape(component)} {html.escape(reported)}, "
        f"last call {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(seen))}</li>"
        for identity, component, reported, seen in versions.entries()
    )
    return (
        '<details class="refresh-note"><summary>Components</summary>'
        "<p>Reported by each component and not verified. After a restart of the service, "
        "a component is missing until its next call. Load the page again to update the list.</p>"
        f"<ul>{rows or '<li>No call since the start of the service</li>'}</ul></details>"
    )


def validate_session_ttl(value: int) -> int:
    """Validate an operator session TTL in seconds."""
    if type(value) is not int or not MIN_OPERATOR_SESSION_TTL_SECONDS <= value <= MAX_OPERATOR_SESSION_TTL_SECONDS:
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
    security_page: bool = False,
    component_versions: ComponentVersions,
) -> None:
    """Install the passkey-gated operator console at ``/`` and ``/v1/operator/*``."""
    session_ttl = validate_session_ttl(session_ttl_seconds)
    sessions = OperatorSessions(store, origin)
    unifi_labels = unifi_policy.labels if unifi_policy is not None else UniFiDisplayLabels()
    providers = ["pve", "unifi"] if unifi_policy is not None else ["pve"]
    table = store.connection

    def _with_pickup(item: dict[str, Any], row: Any, now: int, *, picked_up: bool) -> dict[str, Any]:
        held = approval_held(item["status"], row["hold_until"], now, picked_up=picked_up)
        pickup = pickup_view(item["status"], row["pickup_deadline"], picked_up=picked_up, held=held)
        return item | pickup | {"hold_until": row["hold_until"]}

    def _pve_item(row: Any, now: int) -> dict[str, Any]:
        item = build_pve_history_item(row, pve_labels, now, grant_ttl_seconds=pve_grant_ttl_seconds)
        return _with_pickup(item, row, now, picked_up=pve_picked_up(row))

    def _unifi_item(row: Any, now: int) -> dict[str, Any]:
        item = build_unifi_history_item(
            row,
            unifi_labels,
            now,
            request_ttl_seconds=unifi_request_ttl_seconds,
            grant_ttl_seconds=unifi_grant_ttl_seconds,
        )
        return _with_pickup(item, row, now, picked_up=row["claimed_at"] is not None)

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
        # UniFi search text exists only in the built item, so these searches filter and page in Python.
        search_in_python = bool(query) and has_unifi and provider != "pve"

        # One lock section reads every row, so that counts and lists agree. Items are built after it.
        with store.lock:
            pve_all, pve_pending_cnt = table.execute(
                "SELECT COUNT(*), "
                f"COALESCE(SUM(CASE WHEN {PVE_EFFECTIVE_STATUS_SQL} = 'pending' THEN 1 ELSE 0 END), 0) "
                "FROM broker_requests",
                (now,),
            ).fetchone()
            if has_unifi:
                unifi_all, unifi_pending_cnt = table.execute(
                    "SELECT COUNT(*), "
                    f"COALESCE(SUM(CASE WHEN {UNIFI_EFFECTIVE_STATUS_SQL} = 'pending' THEN 1 ELSE 0 END), 0) "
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
                f"WHERE status = 'pending' AND expires_at >= ? AND {PVE_EFFECTIVE_STATUS_SQL} = 'pending' "
                "ORDER BY expires_at ASC, request_id ASC LIMIT ?",
                (now, now, _PENDING_INBOX_LIMIT),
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
            # Also without a UniFi policy, because the alert does not depend on it. The newest case comes first.
            unknown_rows = [
                (item, row)
                for table_name, cols, item in (
                    ("broker_requests", _PVE_HISTORY_COLS, _pve_item),
                    ("unifi_broker_requests", _UNIFI_HISTORY_COLS, _unifi_item),
                )
                for row in table.execute(
                    f"SELECT {cols} FROM {table_name} "
                    "WHERE outcome_unknown_at IS NOT NULL AND outcome_checked_at IS NULL "
                    "ORDER BY outcome_unknown_at DESC, request_id ASC LIMIT ?",
                    (_OPEN_CASES_LIMIT,),
                ).fetchall()
            ]

            pve_clauses: list[str] = []
            pve_params: list[Any] = []
            if status != "all":
                pve_clauses.append(f"({PVE_EFFECTIVE_STATUS_SQL}) = ?")
                pve_params.extend([now, status])

            unifi_clauses: list[str] = []
            unifi_params: list[Any] = []
            if status != "all":
                unifi_clauses.append(f"({UNIFI_EFFECTIVE_STATUS_SQL}) = ?")
                unifi_params.extend([now, status])

            page_rows: list[tuple[Any, Any]] = []  # (item builder, row)
            if not query:
                pve_where = _where_clause(pve_clauses)
                unifi_where = _where_clause(unifi_clauses)
                if provider == "pve" or not has_unifi:
                    total = int(
                        table.execute(f"SELECT COUNT(*) FROM broker_requests {pve_where}", pve_params).fetchone()[0]
                    )
                    rows = table.execute(
                        f"SELECT {_PVE_HISTORY_COLS} FROM broker_requests {pve_where} "
                        "ORDER BY created_at DESC, request_id ASC LIMIT ? OFFSET ?",
                        [*pve_params, limit, offset],
                    ).fetchall()
                    page_rows = [(_pve_item, row) for row in rows]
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
                    page_rows = [(_unifi_item, row) for row in rows]
                else:
                    pve_total = int(
                        table.execute(f"SELECT COUNT(*) FROM broker_requests {pve_where}", pve_params).fetchone()[0]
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
                            page_rows.append((_pve_item, pve_map[rid]))
                        elif key_row["provider"] == "unifi" and rid in unifi_map:
                            page_rows.append((_unifi_item, unifi_map[rid]))
            else:
                search_clause, search_params = _pve_search_predicate(query)
                if search_clause is not None:
                    pve_clauses.append(search_clause)
                    pve_params.extend(search_params)
                pve_where = _where_clause(pve_clauses)
                unifi_where = _where_clause(unifi_clauses)
                if provider == "pve" or not has_unifi:
                    total = int(
                        table.execute(f"SELECT COUNT(*) FROM broker_requests {pve_where}", pve_params).fetchone()[0]
                    )
                    rows = table.execute(
                        f"SELECT {_PVE_HISTORY_COLS} FROM broker_requests {pve_where} "
                        "ORDER BY created_at DESC, request_id ASC LIMIT ? OFFSET ?",
                        [*pve_params, limit, offset],
                    ).fetchall()
                    page_rows = [(_pve_item, row) for row in rows]
                else:
                    for name, table_name, cols, item, where, params in (
                        ("pve", "broker_requests", _PVE_HISTORY_COLS, _pve_item, pve_where, pve_params),
                        (
                            "unifi",
                            "unifi_broker_requests",
                            _UNIFI_HISTORY_COLS,
                            _unifi_item,
                            unifi_where,
                            unifi_params,
                        ),
                    ):
                        if provider in ("all", name):
                            rows = table.execute(
                                f"SELECT {cols} FROM {table_name} {where} ORDER BY created_at DESC, request_id ASC",
                                params,
                            ).fetchall()
                            page_rows.extend((item, row) for row in rows)

        pending = sorted(
            [_pve_item(row, now) for row in pve_pending_rows] + [_unifi_item(row, now) for row in unifi_pending_rows],
            key=lambda entry: (entry["expires_at"], entry["request_id"]),
        )[:_PENDING_INBOX_LIMIT]
        unknown_outcomes = [
            item(row, now) | {"outcome_unknown_at": row["outcome_unknown_at"]} for item, row in unknown_rows
        ]
        unknown_outcomes.sort(key=lambda entry: (-entry["outcome_unknown_at"], entry["request_id"]))
        del unknown_outcomes[_OPEN_CASES_LIMIT:]

        page_items = [item(row, now) for item, row in page_rows]
        if search_in_python:
            # SQL already matched the PVE rows.
            matched = [item for item in page_items if item["provider"] == "pve" or query in item["search_text"]]
            if provider == "all":
                matched.sort(key=lambda entry: (-entry["created_at"], entry["request_id"]))
            total = len(matched)
            page_items = matched[offset : offset + limit]

        return {
            "pending": [_strip_internal(item) for item in pending],
            "unknown_outcomes": [_strip_internal(item) for item in unknown_outcomes],
            "items": [_strip_internal(item) for item in page_items],
            "total": total,
            "limit": limit,
            "offset": offset,
            "counts": counts,
        }

    @app.get("/", response_class=HTMLResponse)
    @limiter.limit("60/minute")
    def operator_index(request: Request) -> HTMLResponse:
        now = int(time.time())
        session = sessions.current(request)
        if session is None:
            payload: dict[str, Any] = {
                "authenticated": False,
                # A stored passkey without an active admin cannot sign in.
                "has_passkey": bool(store.list_passkeys()),
                "bootstrap_closed": store.bootstrap_closed(),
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
        link = '<a class="ghost-btn" href="/security">Security</a>' if security_page and session else ""
        # Only a signed-in admin sees which versions run.
        running = ""
        if session:
            running = f'<div class="refresh-note">Version {package_version()}</div>'
            running += _component_list(component_versions)
        return html_page(
            _INDEX_HTML_TEMPLATE,
            {"__SESSION__": html_json_attribute(payload), "__SECURITY_LINK__": link, "__VERSION__": running},
        )

    @app.post("/v1/operator/session/options")
    @limiter.limit("20/minute")
    def operator_session_options(request: Request) -> JSONResponse:
        sessions.require_origin(request)
        now = int(time.time())
        with store.transaction():
            passkeys = store.list_passkeys()
            if not passkeys:
                raise Refusal(409, Code.NO_PASSKEY, "no registered passkeys")
            challenge_id, challenge = begin(
                store,
                Purpose.SIGN_IN,
                _SIGN_IN_SUBJECT,
                "",
                now=now,
                expires_at=now + OPERATOR_CHALLENGE_TTL_SECONDS,
                limit=_MAX_ACTIVE_CHALLENGES,
            )
        return JSONResponse(
            {
                "challenge_id": challenge_id,
                "options": passkey_options(
                    rp_id, challenge, passkeys, lifetime_seconds=OPERATOR_CHALLENGE_TTL_SECONDS
                ),
            },
            headers=NO_STORE_HEADERS,
        )

    @app.post("/v1/operator/session")
    @limiter.limit("10/minute")
    def operator_session_create(body: OperatorAssertion, request: Request) -> JSONResponse:
        sessions.require_origin(request)
        raw_token = secrets.token_urlsafe(32)
        try:
            with decision(
                store, Purpose.SIGN_IN, _SIGN_IN_SUBJECT, body.credential, ceremony_id=body.challenge_id
            ) as ceremony:
                passkey = ceremony.verify(store, body.credential, "", verifier)
                now = int(time.time())
                expires_at = now + session_ttl
                table.execute("DELETE FROM broker_operator_sessions WHERE expires_at <= ?", (now,))
                table.execute(
                    """
                    INSERT INTO broker_operator_sessions
                        (token_hash, operator, created_at, expires_at, session_id, admin_id, credential_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        hash_token(raw_token),
                        passkey.operator,
                        now,
                        expires_at,
                        str(uuid.uuid4()),
                        passkey.admin_id,
                        passkey.credential_id,
                    ),
                )
                append_event(
                    store,
                    _SIGN_IN_SUBJECT,
                    "operator_session_created",
                    f"operator {passkey.operator} signed in to the console",
                    now,
                )
        except CeremonyError as exc:
            raise Refusal(409, exc.code, str(exc)) from None

        response = JSONResponse(
            {"authenticated": True, "operator": passkey.operator, "expires_at": expires_at},
            headers=NO_STORE_HEADERS,
        )
        sessions.set_cookie(response, raw_token, session_ttl)
        return response

    @app.post("/v1/operator/logout")
    @limiter.limit("20/minute")
    def operator_logout(request: Request) -> JSONResponse:
        sessions.require_origin(request)
        raw_token = request.cookies.get(sessions.cookie_name)
        if raw_token:
            with store.transaction():
                table.execute(
                    "DELETE FROM broker_operator_sessions WHERE token_hash = ?",
                    (hash_token(raw_token),),
                )
        response = JSONResponse({"authenticated": False}, headers=NO_STORE_HEADERS)
        sessions.delete_cookie(response)
        return response

    @app.get("/v1/operator/requests")
    @limiter.limit("60/minute")
    def operator_requests(
        request: Request,
        provider: str = "all",
        status: str = "all",
        q: str = "",
        limit: int = 25,
        offset: int = 0,
    ) -> JSONResponse:
        now = int(time.time())
        sessions.require(request)
        if provider not in _VALID_PROVIDERS:
            raise Refusal(400, Code.INVALID_REQUEST, "invalid provider filter")
        if status not in _VALID_STATUSES:
            raise Refusal(400, Code.INVALID_REQUEST, "invalid status filter")
        cleaned_q = q.strip()
        if len(cleaned_q) > 100:
            raise Refusal(400, Code.INVALID_REQUEST, "search query exceeds 100 characters")
        if not 1 <= limit <= 100:
            raise Refusal(400, Code.INVALID_REQUEST, "limit must be between 1 and 100")
        if offset < 0:
            raise Refusal(400, Code.INVALID_REQUEST, "offset must be non-negative")
        if provider == "unifi" and unifi_policy is None:
            data = _query_history(provider="all", status="all", q="", limit=1, offset=0, now=now)
            empty = {"pending": [], "items": [], "total": 0, "limit": limit, "offset": offset}
            return JSONResponse(data | empty, headers=NO_STORE_HEADERS)
        data = _query_history(
            provider=provider,
            status=status,
            q=cleaned_q,
            limit=limit,
            offset=offset,
            now=now,
        )
        return JSONResponse(data, headers=NO_STORE_HEADERS)

    @app.post("/v1/operator/requests/{request_id}/checked")
    @limiter.limit("60/minute")
    def operator_outcome_checked(request_id: uuid.UUID, request: Request) -> JSONResponse:
        """Close an unknown outcome. This changes no result and permits no operation."""
        sessions.require_origin(request)
        session = sessions.require(request)
        key = str(request_id)
        now = int(time.time())
        with store.transaction():
            if not close_case(store, key, session["admin_id"], session["operator"], now):
                tables = ("broker_requests", "unifi_broker_requests")
                if not any(_fetch_by_ids(name, "request_id", [key]) for name in tables):
                    raise Refusal(404, Code.REQUEST_NOT_FOUND, "request not found")
                raise Refusal(409, Code.REQUEST_STATE_CONFLICT, "the request has no open unknown outcome")
        return JSONResponse({"request_id": key, "outcome_checked_at": now}, headers=NO_STORE_HEADERS)

    @app.post("/v1/operator/requests/{request_id}/withdrawal")
    @limiter.limit("60/minute")
    def operator_withdraw_approval(request_id: uuid.UUID, request: Request) -> JSONResponse:
        """Withdraw an approval that nobody picked up. Each admin can do this, not only the one who approved."""
        sessions.require_origin(request)
        sessions.require(request)
        key = str(request_id)
        try:
            with store.transaction():
                # The wait for the writer can outlast the session and the deadline, so read both after it.
                session = sessions.require(request)
                now = int(time.time())
                withdraw_approval(store, key, session["operator"], now)
        except RefusedError as exc:
            # As for each refused decision, this read stores the expiry of a PVE request.
            with suppress(RefusedError):
                store.get_broker_request(key, now)
            status = 404 if exc.code is Code.REQUEST_NOT_FOUND else 409
            raise Refusal(status, exc.code, str(exc)) from None
        return JSONResponse({"request_id": key, "status": "cancelled"}, headers=NO_STORE_HEADERS)

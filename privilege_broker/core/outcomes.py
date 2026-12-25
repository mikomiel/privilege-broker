"""Unknown outcomes of both providers: one case for each request, and only an operator closes it.

A case gives no authority and changes no result.
"""

from __future__ import annotations

from typing import Literal

from .audit import append_event
from .maintenance import Job
from .store import Store

Provider = Literal["pve", "unifi"]

_TABLES: dict[Provider, str] = {"pve": "broker_requests", "unifi": "unifi_broker_requests"}
_BATCH_ROWS = 100


def open_case(store: Store, provider: Provider, request_id: str, summary: str, now: int) -> None:
    """Mark the request and write the event, only once for each request. The caller has a transaction."""
    opened = store.connection.execute(
        f"UPDATE {_TABLES[provider]} SET outcome_unknown_at = ? WHERE request_id = ? AND outcome_unknown_at IS NULL",
        (now, request_id),
    ).rowcount
    if not opened:
        return
    if provider == "pve":
        append_event(store, request_id, "pve_execution_uncertain", summary, now)
    else:
        append_event(store, request_id, "unifi_execution_uncertain", summary, now)


def close_case(store: Store, request_id: str, admin_id: str, operator: str, now: int) -> bool:
    """Close the open case of this request, or return False. The caller has a transaction."""
    for provider, table in _TABLES.items():
        closed = store.connection.execute(
            f"UPDATE {table} SET outcome_checked_at = ?, outcome_checked_by = ? "
            "WHERE request_id = ? AND outcome_unknown_at IS NOT NULL AND outcome_checked_at IS NULL",
            (now, admin_id, request_id),
        ).rowcount
        if closed:
            summary = f"operator {operator} checked the target"
            if provider == "pve":
                append_event(store, request_id, "pve_outcome_checked", summary, now)
            else:
                append_event(store, request_id, "unifi_outcome_checked", summary, now)
            return True
    return False


def open_cases_job(store: Store, provider: Provider, sql: str, **values: int) -> Job:
    """Open one batch of cases in each step.

    *sql* finds at most ``:batch`` requests at the time ``:now``, each with the summary of its event.
    """

    def open_cases(now: int) -> bool:
        with store.transaction():
            rows = store.connection.execute(sql, {**values, "now": now, "batch": _BATCH_ROWS}).fetchall()
            for row in rows:
                open_case(store, provider, row["request_id"], row["summary"], now)
        return len(rows) == _BATCH_ROWS

    return open_cases

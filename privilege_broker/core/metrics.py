"""Metrics in the Prometheus text format.

Every label comes from a fixed list in the source, except the version of the
installed package, which has only characters that need no escape. No name,
reason, target, identity or address of a request can thus become a part of the output.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping

from starlette.responses import Response

from .audit import EVENTS, event_totals
from .maintenance import Maintenance
from .monitoring import NOT_REQUIRED, OK, Readiness, free_bytes
from .replies import HttpReplies
from .store import Store
from .version import ComponentVersions, package_version

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
#: A name that only another release writes. The name itself is not shown.
OTHER_EVENT = "other"
#: After a readiness check, so that both end within the usual 10 seconds of a scrape.
LOCK_WAIT_SECONDS = 1.0

_Sample = tuple[Mapping[str, str], int]


def metrics_reply(
    store: Store,
    readiness: Readiness,
    replies: HttpReplies,
    maintenance: Maintenance,
    components: ComponentVersions | None = None,
    pve_claims: Iterable[_Sample] | None = None,
    pve_results: Iterable[_Sample] | None = None,
) -> Response:
    """Write all metrics. Without an answer of the database, the event totals are left out."""
    lines = _metric(
        "privilege_broker_build_info",
        "gauge",
        "Always 1. The label gives the version of the installed package.",
        [({"version": package_version()}, 1)],
    )
    lines += _metric(
        "privilege_broker_ready",
        "gauge",
        "1 if the readiness check passes or is not required, or 0.",
        [({"check": name}, int(code in (OK, NOT_REQUIRED))) for name, code in readiness.codes().items()],
    )
    free = free_bytes(store.directory)
    if free is not None:
        lines += _metric(
            "privilege_broker_database_free_bytes",
            "gauge",
            "Free bytes on the file system of the database.",
            [({}, free)],
        )
    lines += _metric(
        "privilege_broker_http_replies_total",
        "counter",
        "HTTP replies since the start of the process.",
        replies.samples(),
    )
    lines += _metric(
        "privilege_broker_maintenance_last_success_timestamp_seconds",
        "gauge",
        "Time of the last complete maintenance run, or 0 before the first one.",
        [({}, maintenance.last_success)],
    )
    lines += _metric(
        "privilege_broker_maintenance_failures_total",
        "counter",
        "Failed maintenance runs since the start of the process.",
        [({}, maintenance.failures)],
    )
    if components is not None:
        lines += _metric(
            "privilege_broker_component_last_call_timestamp_seconds",
            "gauge",
            "Time of the last call that named this component, or 0 before the first one since the start.",
            [({"component": label}, seen) for label, seen in components.last_calls().items()],
        )
    if pve_claims is not None:
        lines += _metric(
            "privilege_broker_pve_claims_total",
            "counter",
            "Claim calls of PVE executors since the start of the process.",
            pve_claims,
        )
    if pve_results is not None:
        lines += _metric(
            "privilege_broker_pve_results_total",
            "counter",
            "Result calls of PVE executors since the start of the process.",
            pve_results,
        )
    totals = _totals(store)
    if totals is not None:
        lines += _metric(
            "privilege_broker_audit_events_total",
            "counter",
            "Audit events since the first start, also those that were deleted later.",
            [({"event": name}, total) for name, total in totals.items()],
        )
    return Response("\n".join(lines) + "\n", headers={"Content-Type": CONTENT_TYPE, "Cache-Control": "no-store"})


def _totals(store: Store) -> dict[str, int] | None:
    """Return a total for each known name, also 0, so that the first event is an increase."""
    if not store.lock.acquire(timeout=LOCK_WAIT_SECONDS):
        return None
    try:
        stored = event_totals(store)
    except sqlite3.Error:
        return None
    finally:
        store.lock.release()
    totals = {name: stored.pop(name, 0) for name in sorted(EVENTS)}
    return totals | {OTHER_EVENT: sum(stored.values())}


def _metric(name: str, kind: str, description: str, samples: Iterable[_Sample]) -> list[str]:
    lines = [f"# HELP {name} {description}", f"# TYPE {name} {kind}"]
    for labels, value in samples:
        # Labels from fixed lists and the checked version need no escape.
        text = ",".join(f'{label}="{content}"' for label, content in labels.items())
        lines.append(f"{name}{{{text}}} {value}" if text else f"{name} {value}")
    return lines

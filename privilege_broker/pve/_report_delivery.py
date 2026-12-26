"""Send the stored reports to the broker, without a long delay for the next request.

A report file holds the state and the code, the deadline of the request and the
progress of the delivery. A failure here never changes a local result.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ._report import REPORTS
from ._state import request_files, write_state_json
from .client import BrokerClient, BrokerHTTPError, BrokerUnavailable

#: Reports for each poll.
_REPORTS_PER_POLL = 10
#: Timeout of one call. A round starts no further call after the same time.
_CALL_SECONDS = 5.0
_ROUND_SECONDS = 5.0
#: Wait between two tries. The broker counts its request limit for each minute.
_FIRST_WAIT = 5
_FIRST_WAIT_AFTER_LIMIT = 60
_LONGEST_WAIT = 300
#: Time after the deadline of the request in which the worker tries again.
_TIME_LIMIT = 86400


def send_reports(
    client: BrokerClient, reports_dir: Path, now: int, log: logging.Logger, stopping: Callable[[], bool]
) -> None:
    """Send the reports that are due and delete each one that has a final answer.

    When the broker cannot take any report, the one that found this out is the
    only one that is tried again, and all others wait for it.
    """
    started = time.monotonic()
    waiting = []
    try:
        paths = request_files(reports_dir, log)
    except OSError:
        log.warning("the directory of the reports cannot be read")
        return
    for path in paths:
        try:
            report = _load(path)
            if report is None:
                log.warning("request %s: the report file is not valid and was deleted", path.stem)
                path.unlink()
            elif report["done"]:
                _close(path, report)
            elif report["tries"] and now > report["expires_at"] + _TIME_LIMIT:
                log.warning("request %s: the report was not delivered in time; the local result stays", path.stem)
                _close(path, report)
            else:
                waiting.append((path, report))
        except OSError:
            log.warning("request %s: the report file cannot be used", path.stem)
    if any(report["blocks_all"] and not _is_due(report, now) for _, report in waiting):
        return
    waiting.sort(key=lambda item: (not item[1]["blocks_all"], item[1]["next_try_at"]))
    for path, report in [item for item in waiting if _is_due(item[1], now)][:_REPORTS_PER_POLL]:
        if time.monotonic() - started >= _ROUND_SECONDS:
            return
        try:
            _send(client, path, report, now, log)
        except OSError:
            log.warning("request %s: the report file cannot be used", path.stem)
        # During a stop, one call is enough; the files of the others stay.
        if report["blocks_all"] or stopping():
            return


def _close(path: Path, report: dict[str, Any]) -> None:
    """Delete a report that needs no other try.

    While the input of its request cannot be deleted, the file stays and is
    marked, because the worker would make a missing report again.
    """
    if not (path.parent.parent / "input" / path.name).exists():
        path.unlink()
    elif not report["done"]:
        write_state_json(path, {**report, "done": True})


def _load(path: Path) -> dict[str, Any] | None:
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(stored, dict) or type(stored.get("expires_at")) is not int:
        return None
    # Only the fixed pairs can leave the host, whatever the file contains.
    if {name: stored.get(name) for name in ("state", "code")} not in REPORTS:
        return None
    report = {"tries": 0, "next_try_at": 0, "blocks_all": False, "done": False, **stored}
    if type(report["tries"]) is not int or type(report["next_try_at"]) is not int or report["tries"] < 0:
        return None
    return report


def _is_due(report: dict[str, Any], now: int) -> bool:
    # A longer wait than the longest one means that the clock was set back.
    return not now < report["next_try_at"] <= now + _LONGEST_WAIT


def _send(client: BrokerClient, path: Path, report: dict[str, Any], now: int, log: logging.Logger) -> None:
    request_id = path.stem
    first_wait = _FIRST_WAIT
    report["blocks_all"] = False
    try:
        client.request(
            "POST",
            f"/v1/broker/requests/{request_id}/result",
            {"state": report["state"], "code": report["code"]},
            timeout=_CALL_SECONDS,
        )
    except BrokerUnavailable as exc:
        report["blocks_all"] = True
        reason = "broker unavailable" if exc.status is None else f"HTTP {exc.status}"
        if exc.status == 429:
            first_wait = _FIRST_WAIT_AFTER_LIMIT
    except BrokerHTTPError as exc:
        server_error = exc.status is not None and exc.status >= 500
        # An older broker has no such route. A refusal without a code comes from
        # something in front of the broker, which did not see the report. A 403
        # means that the broker got no identity; another identity gets a 409.
        report["blocks_all"] = not server_error and (exc.status == 403 or exc.code in (None, "route_not_found"))
        reason = f"HTTP {exc.status}"
        if not server_error and not report["blocks_all"]:
            if exc.code == "result_conflict":
                reason = "the broker has a different report for this request"
            log.warning("request %s: report refused: %s; the local result stays", request_id, reason)
            _close(path, report)
            return
    except (RuntimeError, OSError):
        reason = "unusable reply"
    else:
        _close(path, report)
        log.info("request %s: result reported to the broker", request_id)
        return
    wait = min(_LONGEST_WAIT, first_wait * 2 ** min(report["tries"], 6))
    report["tries"] += 1
    report["next_try_at"] = now + wait
    log.warning("request %s: report not delivered: %s; next try in %ss", request_id, reason, wait)
    write_state_json(path, report)

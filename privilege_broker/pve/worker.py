"""Poll-and-dispatch worker for approved broker requests.

Polls the broker for requests whose input files exist in the state directory.
On approval: fetches the lease and the one-time SSH certificate, dispatches to
the typed dispatcher over SSH, and writes a result file. On denial, expiry or
cancellation: writes a terminal status. The target container may live on any
configured node; a node that does not host it answers ``not_on_this_node``
(exit 3) without claiming the lease, and then the next node is tried. With
several nodes, a node that accepts no TCP connection is skipped before any SSH.

Terminal result statuses written to ``results/{request_id}.json``::

    succeeded  dispatcher exited 0 with a valid reply for this lease
    failed     dispatcher refused, or exited non-zero with a valid reply for
               this lease
    unknown    SSH timed out, was aborted or ended without a valid reply, the
               dispatcher marked the outcome as unknown, or the worker
               stopped between the certificate and the result;
               execution may have happened
    error      the dispatch could not be carried out at all
    denied | cancelled | expired   decided at the broker, never dispatched

A request past its deadline plus a grace period is expired locally, without
asking the broker, so a forgotten request cannot be polled forever. An input
file that is not a JSON object ends as ``error`` after the same grace period,
counted from its modification time. When the
lease or certificate call finds the broker unavailable (network failure,
timeout, HTTP 429/502/503/504) the request is kept and retried on the next
poll, bounded by that local expiry; any other refusal is final. The
certificate is issued once: if its response is lost after signing, the retry
gets HTTP 409 and the request ends as ``error`` -- a second certificate is
never issued for one approval, and an ambiguous dispatch is never repeated.
Once the certificate file exists, a request is never dispatched again. After
the result is published, the report for the broker is stored, then the keys and
then the input are deleted; a later poll finishes these steps after a stop. The
report comes only from the stored result. Each poll sends the reports after the
requests; a failed report never changes the result or repeats an operation. The caller
of ``run`` can ask for a stop: the operation in progress then ends with its real result,
and no further request starts.

``run`` also calls the broker at the start and then about every 30 seconds, after the requests
and reports, so that the broker sees that the worker runs. It does not use the reply, and a
failed call changes nothing.

``run`` also deletes private keys that no input names and temporary files, once they
are one day old: after the first poll and then once per day.

State directory layout::

    <state_dir>/
        input/{request_id}.json     written by the bridge
        results/{request_id}.json   written by this worker
        reports/{request_id}.json   state and code for the broker
        keys/{key_id}.key           ephemeral private key
        keys/{key_id}-cert.pub      SSH certificate

All configuration is explicit constructor input; the module reads no
environment and starts no loop at import.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import socket
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from ._report import NO_VALID_REPLY, TARGET_NOT_FOUND, WORKER_ERROR, WORKER_STOPPED, dispatch_report, stored_report
from ._report_delivery import send_reports
from ._ssh_capture import SshCaptureError, SshOutputLimitExceeded, run_ssh
from ._state import LEFTOVER_AGE, is_key_id, remove_leftovers, request_files, write_state_json
from .client import BrokerClient, BrokerHTTPError, BrokerUnavailable

_LOG = logging.getLogger("privilege_broker.pve.worker")

#: Character limit for stored stdout/stderr excerpts and lifted dispatcher strings.
_OUTPUT_LIMIT = 4096
#: Maximum report entries lifted from one dispatcher reply.
_REPORT_ENTRIES = 256
#: SSH connect timeout; the overall dispatch timeout is ``WorkerConfig.ssh_timeout``.
_CONNECT_TIMEOUT = 10
#: Limit of the TCP connection test for one address.
_TEST_TIMEOUT = 5.0
#: No connection test starts later than this after the certificate, which is valid for 120 seconds.
_TEST_PERIOD = 30.0
#: Longest single sleep between two polls, so that a stop request is seen soon.
_STOP_CHECK_SECONDS = 0.2
#: Seconds between the calls of ``run`` that show the broker that the worker runs.
_CONTACT_PERIOD = 30.0
#: Timeout of that call for each step of the connection, short so that it holds up no poll.
_CONTACT_TIMEOUT = 2.0

#: Subdirectories of the state directory. The bridge does not use ``reports``.
STATE_DIRECTORIES: tuple[str, ...] = ("input", "results", "keys", "reports")
#: Broker statuses that end a request without any dispatch.
TERMINAL_BROKER_STATUSES: frozenset[str] = frozenset({"denied", "cancelled", "expired"})


class SshRunner(Protocol):
    """Runs one SSH invocation; injectable without changing dispatcher inputs.

    Custom runners own bounded capture and must signal ambiguous aborts with
    TimeoutExpired or SshCaptureError, not retry the invocation themselves.
    """

    def __call__(
        self,
        argv: list[str],
        *,
        input: str,
        capture_output: bool,
        text: bool,
        timeout: float,
    ) -> subprocess.CompletedProcess[str]: ...


@dataclass(frozen=True)
class WorkerConfig:
    """Explicit worker configuration; no deployment defaults exist."""

    #: Persistent state root holding ``input/``, ``results/``, ``keys/`` and ``reports/``.
    state_dir: Path
    #: SSH targets tried in order, e.g. ``("ops@node-a", "ops@node-b:2222")``.
    #: ``split_target`` owns the forms.
    targets: tuple[str, ...]
    #: SSH port of each target that names none.
    ssh_port: int
    #: Pinned known-hosts file for the targets.
    known_hosts_path: str
    #: Seconds between polls.
    poll_interval: float = 5.0
    #: Overall timeout of one SSH dispatch.
    ssh_timeout: float = 240.0
    #: Slack over the broker deadline before a request expires locally.
    expiry_grace: float = 60.0

    def __post_init__(self) -> None:
        if isinstance(self.state_dir, str):
            object.__setattr__(self, "state_dir", Path(self.state_dir))
        if isinstance(self.targets, list):
            object.__setattr__(self, "targets", tuple(self.targets))
        if not self.targets or not all(isinstance(t, str) and t.strip() for t in self.targets):
            raise ValueError("targets must be a non-empty sequence of non-empty strings")
        if type(self.ssh_port) is not int or not 1 <= self.ssh_port <= 65535:
            raise ValueError("ssh_port must be an integer in 1-65535")
        for target in self.targets:
            split_target(target, self.ssh_port)
        if not self.known_hosts_path:
            raise ValueError("known_hosts_path is required")
        if self.poll_interval <= 0 or self.ssh_timeout <= 0 or self.expiry_grace < 0:
            raise ValueError("poll_interval and ssh_timeout must be positive, expiry_grace non-negative")


def split_target(target: str, default_port: int) -> tuple[str, int]:
    """Return the SSH destination and port of one target, or raise ``ValueError``.

    The host after the last "@" can end with ":port". An IPv6 address then needs
    brackets, which ``ssh`` does not remove itself. A host with two or more colons
    must be a bare IPv6 address and names no port. No target can start with "-" or
    hold a space or a control character. An "ssh://" address is not checked further.
    """
    # ssh reads a leading dash as an option, never as a destination.
    if target.startswith("-") or " " in target or not target.isprintable():
        raise ValueError("a target cannot start with '-' or hold a space or a control character")
    if target.startswith("ssh://"):
        return target, default_port
    user, at, host = target.rpartition("@")
    if host.startswith("["):
        host, bracket, rest = host[1:].partition("]")
        ipaddress.IPv6Address(host)
        if not bracket or (rest and not rest.startswith(":")):
            raise ValueError("an IPv6 address in brackets can only be followed by a port")
        colon, port = rest[:1], rest[1:]
    elif host.count(":") == 1:
        host, colon, port = host.partition(":")
    else:
        if ":" in host:
            ipaddress.IPv6Address(host)
        colon = ""
    if not host:
        raise ValueError("a target needs a host")
    if not colon:
        return user + at + host, default_port
    # int() alone also accepts a sign, spaces, "_" and digits of other scripts.
    if not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535):
        raise ValueError("the port of a target must be in 1-65535")
    return user + at + host, int(port)


def _dispatcher_outcome(stdout: str) -> dict[str, Any]:
    """Lift the typed dispatcher's own JSON result, when it produced one.

    The dispatcher prints a single JSON object. Anything else -- an sshd error,
    a truncated stream -- yields no fields; with a non-zero exit the caller then
    reports the outcome as unknown.
    """
    try:
        parsed = json.loads(stdout)
    except (ValueError, RecursionError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    outcome: dict[str, Any] = {
        f"dispatcher_{key}": parsed[key][:_OUTPUT_LIMIT]
        for key in ("lease_id", "error")
        if isinstance(parsed.get(key), str)
    }
    if isinstance(parsed.get("replayed"), bool):
        outcome["dispatcher_replayed"] = parsed["replayed"]
    if parsed.get("outcome") == "unknown":
        outcome["dispatcher_outcome"] = "unknown"
    # A prune report is already bounded by the dispatcher; lift it so the
    # terminal result keeps the lists the 4096-character excerpt would cut.
    for key in ("deleted", "kept", "failed", "kept_over_limit"):
        names = parsed.get(key)
        if isinstance(names, list) and all(isinstance(name, str) for name in names):
            outcome[f"dispatcher_{key}"] = [name[:_OUTPUT_LIMIT] for name in names[:_REPORT_ENTRIES]]
    for key in ("deleted_omitted", "kept_omitted", "failed_omitted", "kept_over_limit_omitted"):
        value = parsed.get(key)
        if type(value) is int and value >= 0:
            outcome[f"dispatcher_{key}"] = value
    if parsed.get("report_truncated") is True:
        outcome["dispatcher_report_truncated"] = True
    return outcome


def _failure_summary(exc: Exception, phase: str) -> str:
    """Use known phase/status classifications, never upstream exception text."""
    if isinstance(exc, BrokerHTTPError):
        return f"broker {phase} HTTP {exc.status}"
    if isinstance(exc, BrokerUnavailable):
        return f"broker {phase} unavailable"
    return "broker status response unusable" if phase == "status" else "dispatch failed"


def _may_accept_ssh(target: str, port: int, deadline: float) -> bool:
    """Return ``False`` only when each address of *target* failed a TCP connection.

    ``ssh -F /dev/null`` also connects directly to the part after the last "@".
    Whenever this test cannot decide, the answer is ``True`` and SSH decides.
    """
    if target.startswith("ssh://"):
        return True
    try:
        found = socket.getaddrinfo(target.rpartition("@")[2], port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return True
    for family, kind, protocol, _, address in found:
        if time.monotonic() >= deadline:
            return True
        try:
            with socket.socket(family, kind, protocol) as connection:
                connection.settimeout(_TEST_TIMEOUT)
                connection.connect(address)
            return True
        except OSError:
            continue
    return False


def dispatch(
    client: BrokerClient,
    config: WorkerConfig,
    request_id: str,
    input_data: dict[str, Any],
    *,
    ssh_runner: SshRunner,
) -> dict[str, Any]:
    """Fetch lease and certificate, then dispatch to each configured target.

    ``BrokerUnavailable`` from the lease or certificate call propagates: it is
    raised before any SSH, so nothing ran and the caller keeps the request for
    the next poll.
    """
    keys_dir = config.state_dir / "keys"
    public_key = input_data["public_key"]
    key_id = input_data["key_id"]
    if not is_key_id(key_id):
        raise ValueError("the input names no key")
    key_path = keys_dir / f"{key_id}.key"
    cert_path = keys_dir / f"{key_id}-cert.pub"

    lease_resp = client.request("GET", f"/v1/broker/requests/{request_id}/lease")
    if not isinstance(lease_resp, dict) or not isinstance(lease_resp.get("signature"), str):
        raise ValueError("broker lease response is malformed")
    lease = {key: value for key, value in lease_resp.items() if key != "signature"}
    signature = lease_resp["signature"]

    # The certificate request carries only the public key: the serial is the
    # broker's choice, never the caller's.
    cert_resp = client.request(
        "POST",
        f"/v1/broker/requests/{request_id}/certificate",
        {"ssh_public_key": public_key},
        report_expected=True,
    )
    certificate = cert_resp.get("certificate") if isinstance(cert_resp, dict) else None
    if not isinstance(certificate, str) or not certificate:
        raise ValueError("broker did not issue a certificate")
    cert_path.write_text(certificate, encoding="ascii")
    cert_path.chmod(0o600)

    payload = json.dumps(
        {
            "action": input_data["action"],
            "ct_id": input_data["ct_id"],
            "lease": lease,
            "signature": signature,
        }
    )
    # One target has no alternative, and a custom runner can use another route.
    test_targets = len(config.targets) > 1 and ssh_runner is run_ssh
    test_deadline = time.monotonic() + _TEST_PERIOD
    skipped: list[str] = []
    for target in config.targets:
        # ``target`` stays the name of the node in logs and results.
        destination, port = split_target(target, config.ssh_port)
        if test_targets and not _may_accept_ssh(destination, port, test_deadline):
            # SSH never starts for this target, so nothing can run there.
            _LOG.warning("request %s: no connection to %s; skipped", request_id, target)
            skipped.append(target)
            continue
        _LOG.info(
            "request %s: dispatching %s on CT %s via %s",
            request_id,
            input_data["action"],
            input_data["ct_id"],
            target,
        )
        argv = [
            "ssh",
            "-F",
            "/dev/null",
            "-i",
            str(key_path),
            "-o",
            f"CertificateFile={cert_path}",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "RequestTTY=no",
            "-o",
            f"ConnectTimeout={_CONNECT_TIMEOUT}",
            "-o",
            f"UserKnownHostsFile={config.known_hosts_path}",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "StrictHostKeyChecking=yes",
            "-p",
            str(port),
            destination,
        ]
        try:
            result = ssh_runner(argv, input=payload, capture_output=True, text=True, timeout=config.ssh_timeout)
        except subprocess.TimeoutExpired:
            # The dispatcher bounds its own work and records the lease as
            # UNKNOWN on its own timeout; the certificate is single-use and
            # the claim store refuses a second dispatch of the same lease, so a
            # transport timeout is reported as unknown, never retried.
            _LOG.warning("request %s: ssh to %s timed out after %ss", request_id, target, config.ssh_timeout)
            return {
                "status": "unknown",
                "node": target,
                "error": f"ssh dispatch exceeded {config.ssh_timeout}s; remote outcome unknown",
                "report": NO_VALID_REPLY,
            }
        except SshCaptureError as exc:
            reason = "ssh capture limit exceeded" if isinstance(exc, SshOutputLimitExceeded) else "ssh capture failed"
            _LOG.warning("request %s: %s via %s; remote outcome unknown", request_id, reason, target)
            error = f"{reason}; remote outcome unknown"
            return {"status": "unknown", "node": target, "error": error, "report": NO_VALID_REPLY}
        outcome = _dispatcher_outcome(result.stdout)
        _LOG.info("request %s: %s exited %s", request_id, target, result.returncode)
        report = dispatch_report(result.returncode, result.stdout, lease.get("lease_id"))
        # Only the exact reply for a wrong node proves that nothing ran there.
        if report == TARGET_NOT_FOUND:
            continue
        # An uncertain report means that the operation may have run: no failover
        # and no redispatch. A refusal by the dispatcher is a failure here.
        status = {"succeeded": "succeeded", "uncertain": "unknown"}.get(report["state"], "failed")
        return {
            "status": status,
            "node": target,
            "exit_code": result.returncode,
            "stdout": result.stdout[:_OUTPUT_LIMIT],
            "stderr": result.stderr[:_OUTPUT_LIMIT],
            **outcome,
            "report": report,
        }
    if skipped:
        # A skipped node can have the container, so this is not TARGET_NOT_FOUND.
        error = f"no node started the operation; no connection to {', '.join(skipped)}"
        return {"status": "error", "error": error, "report": WORKER_ERROR}
    return {"status": "error", "error": "container not found on any configured node", "report": TARGET_NOT_FOUND}


def _finish(
    config: WorkerConfig,
    request_id: str,
    input_file: Path,
    key_id: object,
    expires_at: int,
    result: dict[str, Any],
    log: logging.Logger,
) -> None:
    results_dir = config.state_dir / "results"
    results_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_state_json(results_dir / f"{request_id}.json", result)
    _store_report(config, request_id, expires_at, result)
    _discard_request(config, input_file, key_id)
    log.info("request %s: result %s", request_id, result["status"])


def _store_report(config: WorkerConfig, request_id: str, expires_at: int, result: object) -> None:
    report = stored_report(result)
    if report is not None:
        reports_dir = config.state_dir / "reports"
        reports_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_state_json(reports_dir / f"{request_id}.json", {**report, "expires_at": expires_at})


def _finish_again(config: WorkerConfig, request_id: str, input_file: Path, key_id: object, expires_at: int) -> None:
    """Repeat the steps after the result, which a stop can have interrupted."""
    # An existing report has the progress of its delivery, so never write it again.
    if not (config.state_dir / "reports" / f"{request_id}.json").exists():
        try:
            result = json.loads((config.state_dir / "results" / f"{request_id}.json").read_text(encoding="utf-8"))
        except (ValueError, RecursionError):
            result = None
        _store_report(config, request_id, expires_at, result)
    _discard_request(config, input_file, key_id)


def _discard_request(config: WorkerConfig, input_file: Path, key_id: object) -> None:
    # The input goes last: it is the only record of which keys to delete.
    if is_key_id(key_id):
        keys_dir = config.state_dir / "keys"
        (keys_dir / f"{key_id}.key").unlink(missing_ok=True)
        (keys_dir / f"{key_id}-cert.pub").unlink(missing_ok=True)
    input_file.unlink(missing_ok=True)


def process_pending_once(
    client: BrokerClient,
    config: WorkerConfig,
    *,
    now: int | None = None,
    ssh_runner: SshRunner | None = None,
    logger: logging.Logger | None = None,
    stopping: Callable[[], bool] = lambda: False,
) -> None:
    """Process every pending input file once, then send the reports that are due.

    Once ``stopping`` returns true, no further request starts and at most one
    more report is sent.
    """
    log = logger or _LOG
    _process_inputs(client, config, int(time.time()) if now is None else now, ssh_runner or run_ssh, log, stopping)
    # The operations above can take minutes.
    send_reports(client, config.state_dir / "reports", int(time.time()) if now is None else now, log, stopping)


def _process_inputs(
    client: BrokerClient,
    config: WorkerConfig,
    now: int,
    runner: SshRunner,
    log: logging.Logger,
    stopping: Callable[[], bool],
) -> None:
    for input_file in request_files(config.state_dir / "input", log):
        if stopping():
            return
        try:
            _process_input(client, config, input_file, now, runner, log, stopping)
        except (OSError, ValueError) as exc:
            # A file of this request cannot be read, written or deleted. The
            # certificate or the result, when there is one, prevents a second dispatch.
            name = type(exc).__name__
            log.warning("request %s: a state file cannot be used (%s); will retry", input_file.stem, name)


def _process_input(
    client: BrokerClient,
    config: WorkerConfig,
    input_file: Path,
    now: int,
    runner: SshRunner,
    log: logging.Logger,
    stopping: Callable[[], bool],
) -> None:
    request_id = input_file.stem
    results_dir = config.state_dir / "results"
    try:
        modified_at = input_file.stat().st_mtime
        input_data = json.loads(input_file.read_text(encoding="utf-8"))
    except (ValueError, RecursionError):
        input_data = None
    if not isinstance(input_data, dict):
        log.warning("request %s: input file is not a JSON object", request_id)
        # A writer other than the bridge may still be busy, so only an old
        # file is final. Its content names no key that could be deleted.
        if now > modified_at + config.expiry_grace:
            if (results_dir / f"{request_id}.json").exists():
                _finish_again(config, request_id, input_file, None, int(modified_at))
            else:
                unreadable = {"status": "error", "error": "request input is unreadable"}
                _finish(config, request_id, input_file, None, int(modified_at), unreadable, log)
        return
    key_id = input_data.get("key_id")
    expires_at = input_data.get("expires_at")
    # An input without a deadline is never expired locally, but its report needs a limit.
    deadline = expires_at if type(expires_at) is int else int(modified_at)
    if (results_dir / f"{request_id}.json").exists():
        _finish_again(config, request_id, input_file, key_id, deadline)
        return
    if is_key_id(key_id) and (config.state_dir / "keys" / f"{key_id}-cert.pub").exists():
        # Written before the connection tests and SSH, deleted after the result: an
        # earlier run stopped in between, so the operation may have run.
        error = "worker stopped during dispatch; remote outcome unknown"
        stopped = {"status": "unknown", "error": error, "report": WORKER_STOPPED}
        _finish(config, request_id, input_file, key_id, deadline, stopped, log)
        return
    if type(expires_at) is int and now > expires_at + config.expiry_grace:
        _finish(config, request_id, input_file, key_id, deadline, {"status": "expired"}, log)
        return
    try:
        status_resp = client.request("GET", f"/v1/broker/requests/{request_id}")
    except BrokerUnavailable as exc:
        # Only classified availability failures are safe to retry.
        log.warning("request %s: %s", request_id, _failure_summary(exc, "status"))
        return
    except (RuntimeError, OSError) as exc:
        # Do not retry final refusals or unusable replies, and do not
        # copy the broker's response body into results or logs.
        error = _failure_summary(exc, "status")
        log.warning("request %s: %s", request_id, error)
        _finish(config, request_id, input_file, key_id, deadline, {"status": "error", "error": error}, log)
        return
    status = status_resp.get("status") if isinstance(status_resp, dict) else None
    if not isinstance(status, str):
        log.warning("request %s: broker status missing", request_id)
        return
    if status == "approved":
        # A stop that arrived during the status call: nothing is used yet.
        if stopping():
            return
        try:
            result = dispatch(client, config, request_id, input_data, ssh_runner=runner)
        except BrokerUnavailable as exc:
            # Raised only by the lease and certificate calls, before any
            # SSH: nothing ran, so the input and key stay for the next poll.
            log.warning("request %s: %s; will retry", request_id, _failure_summary(exc, "dispatch"))
            return
        except Exception as exc:
            # Fail closed: a consumed certificate (HTTP 409 "already
            # fetched") ends the request as an error; no replacement
            # authority is minted and no operation is repeated.
            error = _failure_summary(exc, "dispatch")
            log.warning("request %s: %s", request_id, error)
            result = {"status": "error", "error": error}
        _finish(config, request_id, input_file, key_id, deadline, result, log)
    elif status in TERMINAL_BROKER_STATUSES:
        _finish(config, request_id, input_file, key_id, deadline, {"status": status}, log)


def _contact(client: BrokerClient, reached: bool, log: logging.Logger) -> bool:
    """Call the broker once, so that it sees this worker, and return whether it answered.

    The reply is not used. ``reached`` is the result of the call before, so only a change is logged.
    """
    try:
        client.request("GET", "/v1/broker/lease-public-key", timeout=_CONTACT_TIMEOUT)
    except Exception as exc:  # No failure of this call may stop the worker.
        if reached:
            # Only the class and the status: the text can contain the reply of the broker.
            status = getattr(exc, "status", None)
            log.warning("contact with the broker lost: %s, HTTP status %s", type(exc).__name__, status)
        return False
    if not reached:
        log.info("contact with the broker is back")
    return True


def run(
    client: BrokerClient,
    config: WorkerConfig,
    *,
    ssh_runner: SshRunner | None = None,
    logger: logging.Logger | None = None,
    stopping: Callable[[], bool] = lambda: False,
) -> None:
    """Poll until ``stopping`` returns true; the deployer must run only one poller per state directory.

    Importing the module never starts a poller. No singleton lock is installed
    here; the ``privilege-broker-worker`` command holds one. No signal handler
    is installed here either.
    """
    log = logger or _LOG
    for name in STATE_DIRECTORIES:
        (config.state_dir / name).mkdir(mode=0o700, parents=True, exist_ok=True)
    log.info("polling every %ss; targets %s", config.poll_interval, ", ".join(config.targets))
    next_cleanup = next_contact = time.monotonic()
    reached = True
    while not stopping():
        process_pending_once(client, config, ssh_runner=ssh_runner, logger=log, stopping=stopping)
        # After the requests, so that it delays no operation that is due.
        if not stopping() and time.monotonic() >= next_cleanup:
            remove_leftovers(config.state_dir, time.time(), log)
            next_cleanup = time.monotonic() + LEFTOVER_AGE
        wake = time.monotonic() + config.poll_interval
        while not stopping():
            # Also while the worker waits: a long poll interval must not delay the contact.
            if time.monotonic() >= next_contact:
                next_contact = time.monotonic() + _CONTACT_PERIOD
                reached = _contact(client, reached, log)
            time.sleep(min(max(wake - time.monotonic(), 0), _STOP_CHECK_SECONDS))
            # Directly after the sleep: a poll that is due goes before a contact that is due.
            if time.monotonic() >= wake:
                break
    log.info("stopped on request")

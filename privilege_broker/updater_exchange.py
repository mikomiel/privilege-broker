"""The exchange of the installed version of the components, and the way back.

:func:`exchange` changes the link to another complete version, with a trial of the worker.
One function goes back: after a failed trial, after an interruption (:func:`go_back`) and
because a person wants it (:func:`return_to`). The record ``exchange.json`` next to the version directories exists
only from before the first change until the result, so a run that finds it calls
:func:`go_back` before it does anything else. Each step of it can run again.

``upgrade`` and ``self-upgrade`` each have one more record, a :class:`Change`. It exists from
before the build until the older versions are removed, and :func:`reconcile` completes that.
For a first version, it exists only from after the build.

The caller holds the lock of ``open_versions`` for all of this, and ``systemctl`` inherits it.
An update of the service needs no exclusion: it uses other files, a worker keeps its reports
until the broker is back, and the trial does not need the broker.

It imports only the standard library.
"""

from __future__ import annotations

import json
import os
import re
import signal
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
from typing import TypeVar

from . import updater, updater_storage
from .updater_storage import UpdaterError, write_all
from .updater_versions import Versions

_RECORD = "exchange.json"
_PROPERTIES = ("LoadState", "ActiveState", "Result", "InvocationID", "MainPID", "CollectMode")
_STOPPED = ("inactive", "failed")
_KILLED = ("timeout", "watchdog")  # systemd ended a process that did not end itself in time.
_Message = Callable[[], object] | None
_Kind = TypeVar("_Kind")


@dataclass(frozen=True)
class Record:
    """The content of the record: the way back."""

    earlier: str
    new: str
    unit: str | None  # None on a host without a worker.
    ran: bool

    def __post_init__(self) -> None:
        versions = (self.earlier, self.new)
        valid = all(isinstance(name, str) and re.fullmatch(updater._VERSION, name) for name in versions)
        valid = valid and self.earlier != self.new and type(self.ran) is bool
        if self.unit is None:
            valid = valid and not self.ran
        else:
            valid = valid and isinstance(self.unit, str) and re.fullmatch(updater._UNIT, self.unit) is not None
        if not valid:
            raise ValueError("not a record of an exchange")


@dataclass(frozen=True)
class Change:
    """The record of a new version. The next run can be of another version, so its form must not change.

    An updater up to 0.18.0 refuses a record without an earlier version, and changes nothing. It finds one only
    after an interrupted run: if the new version is current, the next ``upgrade`` or ``return`` removes the record.
    """

    earlier: str | None  # The version that was current. None for a first version: then no other one was accepted.
    new: str
    installed: bool  # The new version was installed before this run.

    def __post_init__(self) -> None:
        if self.earlier is None:
            if not isinstance(self.new, str) or re.fullmatch(updater._VERSION, self.new) is None:
                raise ValueError("not a record of a new version")
        else:
            Record(self.earlier, self.new, None, False)  # It checks the versions.
        if type(self.installed) is not bool:
            raise ValueError("not a record of a new version")


def exchange(
    versions: Versions, new: str, unit: str, *, current: str | None, ran: bool | None, before_stop: _Message = None
) -> str:
    """Make *new* the current version, with a trial if the worker *unit* runs. Return the result.

    *current* and *ran* are what the person confirmed: the current version, and whether the worker
    ran (None without one). If the host differs, nothing changes. *before_stop* runs directly before
    a worker is stopped, for a message to the person. Its failure does not matter.
    After a failure, the earlier version is current again, or the error says what a person must do.
    """
    with _names_current(versions, "nothing was stopped"):
        _require_ready(versions, new, unit, current, ran)
        if current is None:
            # The first version: one atomic change without a way back, so no exchange.json and no trial.
            if ran:
                raise UpdaterError(f"worker: {unit} runs, but there is no earlier version to go back to; stop it")
            if unsynced := _set_link(versions, new):
                raise UpdaterError(unsynced)
            return _result(new, unit, ran)
    record = Record(current, new, None if ran is None else unit, bool(ran))
    with _ignores_hang_up():
        with _names_current(versions, "nothing was stopped"):
            _write_record(versions, record)
        try:
            if ran and (result := _stop(versions, unit, before_stop)) != "success":
                raise UpdaterError(f"worker: {unit} did not stop cleanly: {result}; {_journal(unit)}")
            if unsynced := _switch(versions, new, record.unit):
                raise UpdaterError(unsynced)
            if ran:
                _start(versions, unit)
        except (Exception, KeyboardInterrupt) as failure:
            text = str(failure) or "interrupted"
            try:
                result = _return(versions, record)
            except UpdaterError as second:
                raise UpdaterError(f"{text}; then {second}") from failure
            raise UpdaterError(f"{text}; {result}") from failure
        # Not in the way back: after a failure, only the next run knows if the record is on the disk.
        with _names_current(versions, "the next run can go back to the earlier version"):
            _remove_record(versions)
    return _result(new, unit, ran)


def return_to(
    versions: Versions, earlier: str, unit: str, *, current: str | None, ran: bool | None, before_stop: _Message = None
) -> str:
    """Go to the installed version *earlier* because a person wants it. Return the result.

    The options are those of :func:`exchange`. A worker that systemd starts again and again is a
    reason for a return, so here it counts as running (*or_starts* of :func:`_worker_runs`).
    """
    with _names_current(versions, "nothing was stopped"):
        _require_ready(versions, earlier, unit, current, ran, or_starts=True)
        if current is None:
            raise UpdaterError("return: there is no current version")
    with _ignores_hang_up():
        with _names_current(versions, "nothing was stopped"):
            record = Record(earlier, current, None if ran is None else unit, bool(ran))
            _write_record(versions, record)
        result = _return(versions, record, before_stop)
    return _result(earlier, unit, None) if ran is None else result  # The record has no name for a missing unit.


def go_back(versions: Versions) -> str | None:
    """Complete the return that the record names, and say what is current. Without a record, return None.

    After a failure the record stays, and the next call starts again from the first step.
    """
    with _names_current(versions, "a person must act"):
        record = _read_record(versions)
    return None if record is None else _return(versions, record)


def reconcile(versions: Versions, name: str) -> bool:
    """Complete or undo the :class:`Change` in the record *name*, then remove it. Return whether there was one.

    No exchange can be open. The link says if the change happened. If a person changed the link or removed
    the earlier version, the record does not fit: each version stays. After a failure, the record stays.
    """
    record = _read_record(versions, name, Change)
    current = versions.current()
    if record is None or current is None:
        return False
    keep = installed = versions.installed()
    if current == record.new and (record.earlier is None or record.earlier in installed):
        # After a crash, an old link would look like a change that did not happen.
        if unsynced := _set_link(versions, current):
            raise UpdaterError(unsynced)
        keep = [record.new] if record.earlier is None else [record.earlier, record.new]
    elif current == record.earlier and not record.installed:
        keep = [version for version in installed if version != record.new]
    try:
        versions.keep_only(keep)
    except UpdaterError as exc:
        if set(versions.installed()) != set(keep):
            raise
        # Not a reason to refuse a return: such a directory is not a version.
        updater._report(f"Files of a removed version stay, and the next build removes them: {exc}")
    _remove_record(versions, name)
    return True


def _return(versions: Versions, record: Record, before_stop: _Message = None) -> str:
    unit = record.unit
    advice = "a person must act, and the next run tries the return again"
    stopped = []

    def announce() -> None:
        stopped.append(unit)
        if before_stop is not None:
            before_stop()

    with _ignores_hang_up(), _names_current(versions, advice):
        _require_installed(versions, record.earlier)
        # A process that ended itself with an error is accepted: a failed version can do this at any time.
        if unit is not None and _stop(versions, unit, announce) in _KILLED:
            raise UpdaterError(f"return: {unit} did not stop in time, and systemd killed it; {_journal(unit)}")
        unsynced = _switch(versions, record.earlier, unit)
        if record.ran:
            _start(versions, unit)
        # The link is right for each start, so the worker must not stay stopped for this. But after a crash
        # the link could name the other version again, so the record must stay.
        if unsynced:
            raise UpdaterError(unsynced)
        _remove_record(versions)
    return _result(record.earlier, unit, None if unit is None else record.ran, stopped=bool(stopped))


def _result(version: str, unit: str | None, ran: bool | None, *, stopped: bool = False) -> str:
    """Say what is current. *stopped* means that this run stopped the worker."""
    if ran is None:
        return f"{version} is current, and " + (f"there is no unit {unit}" if unit else "the exchange had no worker")
    if not ran and stopped:
        # Only a worker that ran before the exchange starts again, so the person must know about this one.
        later = f"{unit} was stopped before the exchange, but something started it later"
        return f"{version} is current; {later}. This run stopped it: use \"systemctl start {unit}\" if you need it"
    if not ran:
        return f"{version} is current; {unit} was stopped before and stays stopped, so there was no trial"
    proof = f"ran for {updater._STABLE_SECONDS} seconds; this does not prove that it reaches the broker"
    return f"{version} is current, and {unit} {proof}"


def _journal(unit: str) -> str:
    return f"read journalctl -u {unit}"


@contextmanager
def _names_current(versions: Versions, advice: str) -> Iterator[None]:
    """Add the current version and *advice* to a failure. What its text has already is not repeated."""
    try:
        yield
    except (UpdaterError, KeyboardInterrupt) as failure:
        text = str(failure) or "interrupted"
        try:
            current = f"{versions.current() or 'no version'} is current"
        except UpdaterError as second:
            current = "it is not known which version is current" + ("" if str(second) in text else f": {second}")
        raise UpdaterError("; ".join([text, advice] if current in text else [text, current, advice])) from failure


@contextmanager
def _ignores_hang_up() -> Iterator[None]:
    """A closed terminal does not end the updater or, because it inherits this, ``systemctl``."""
    previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        yield
    finally:
        signal.signal(signal.SIGHUP, previous)


def _require_installed(versions: Versions, version: str) -> None:
    if version not in versions.installed():
        raise UpdaterError(f"exchange: {version} is not completely installed")


def _require_ready(
    versions: Versions, version: str, unit: str, current: str | None, ran: bool | None, *, or_starts: bool = False
) -> None:
    """Fail unless *version* can become current and the host is as the person confirmed it."""
    found = versions.current()
    if _read_record(versions) is not None:
        raise UpdaterError("exchange: an earlier exchange is not complete")
    if version == found:
        raise UpdaterError(f"exchange: {version} is current already")
    _require_installed(versions, version)
    if (found, _worker_runs(versions, unit, or_starts=or_starts)) != (current, ran):
        raise UpdaterError("exchange: the version or the worker changed; run the command again")


def _read_record(versions: Versions, name: str = _RECORD, kind: Callable[..., _Kind] = Record) -> _Kind | None:
    """Return the record *name*. Without *name*, it is that of an exchange."""
    message = f"record: {versions._base}/{name} cannot be used, so an exchange is not complete"
    with updater_storage._step("record"):
        content = updater_storage._read_file(versions._directory, name, message)
    if content is None:
        return None
    try:
        if len(content) > updater_storage._STATE_LIMIT:
            raise ValueError
        return kind(**json.loads(content))
    except (ValueError, TypeError, RecursionError):
        raise UpdaterError(message) from None


def _write_record(versions: Versions, record: _Kind, name: str = _RECORD) -> None:
    content = json.dumps(asdict(record), sort_keys=True).encode()
    with updater_storage._step("record"):
        updater_storage._write_file(versions._directory, name, lambda target: write_all(target, content))


def _remove_record(versions: Versions, name: str = _RECORD) -> None:
    with updater_storage._step("record"):
        updater_storage._remove(versions._directory, name)
        os.fsync(versions._directory)


def _set_link(versions: Versions, version: str) -> str | None:
    """Replace the link atomically. A real directory at its path is an error of ``rename``.

    A link that names *version* already stays: a full or read-only file system takes no new name.
    Its change can be of an earlier run, so it is also synced. Return why the sync failed, or None.
    """
    parent, name = os.path.split(versions._link)
    temporary = name + updater_storage._TEMPORARY
    current = None
    with suppress(UpdaterError):  # A link that names no complete version is replaced.
        current = versions.current()
    with updater_storage._step("link"):
        directory = updater_storage._open_directory(parent)
        try:
            if current != version:
                updater_storage._remove(directory, temporary)
                os.symlink(f"{versions._base}/{version}", temporary, dir_fd=directory)
                os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
            try:
                os.fsync(directory)
            except OSError as exc:
                return f"link: it is perhaps not on the disk: {exc}"
        finally:
            os.close(directory)
    return None


def _switch(versions: Versions, version: str, unit: str | None) -> str | None:
    """Change the link while the worker is stopped. Return the result of :func:`_set_link`.

    A worker that somebody started before the change has the files of the other version, and a
    trial would watch this process. After the change, each start uses *version*.
    """
    unsynced = _set_link(versions, version)
    if unit is not None and _look(versions, unit)["ActiveState"] not in _STOPPED:
        raise UpdaterError(f"worker: something started {unit} during the exchange")
    return unsynced


def _systemctl(versions: Versions, seconds: float | None, *arguments: str) -> str:
    lock = (versions._directory,)
    result = updater._tool("worker", "systemctl", list(arguments), seconds, inherited=lock)
    return result.stdout.decode(errors="replace")


def _look(versions: Versions, unit: str) -> dict[str, str]:
    """Return the properties of the unit, all from one moment."""
    names = f"--property={','.join(_PROPERTIES)}"
    lines = _systemctl(versions, updater._COMMAND_SECONDS, "show", names, "--", unit).splitlines()
    found = dict(line.partition("=")[::2] for line in lines)
    if set(found) != set(_PROPERTIES):
        raise UpdaterError(f"worker: systemd does not describe {unit} as a service")
    return found


def _runs(found: dict[str, str]) -> bool:
    return found["ActiveState"] == "active" and found["MainPID"] != "0"


def _worker_runs(versions: Versions, unit: str, *, or_starts: bool = False) -> bool | None:
    """Return whether the worker runs, or None if the host has no such unit.

    Each state between "stopped" and "runs" is refused, for example "activating" with
    "auto-restart". As stopped, systemd could start the worker in the middle of the exchange. As
    running, the earlier version would fail its check after a return, and nobody could tell which
    version is at fault. *or_starts* accepts these states as running, for an explicit return.
    """
    if re.fullmatch(updater._UNIT, unit) is None:
        raise UpdaterError("worker: the name of the unit is not valid")
    found = _look(versions, unit)
    load, active = found["LoadState"], found["ActiveState"]
    stopped = active in _STOPPED
    if stopped and load == "not-found":
        return None
    if not stopped and (load != "loaded" or not (or_starts or _runs(found))):
        raise UpdaterError(f"worker: {unit} is {load} and {active}, and must first run or be stopped")
    _require_result(found, unit)  # Also if stopped: something can start it during the exchange.
    return not stopped


def _require_result(found: dict[str, str], unit: str) -> None:
    """Fail if systemd would forget the failed stop of the unit at once."""
    if found["CollectMode"] != "inactive":
        reason = f"with CollectMode={found['CollectMode']}, a killed {unit} looks like a clean stop"
        raise UpdaterError(f"worker: {reason}; set CollectMode=inactive in the unit and run systemctl daemon-reload")


def _stop(versions: Versions, unit: str, before_stop: _Message = None) -> str:
    """Stop the worker if it is not stopped. Return the ``Result`` of its process, "success" without one.

    systemd limits the time with the settings of the unit, and a unit can also have no limit. A
    second limit here could only be wrong. ``systemctl`` succeeds also when systemd killed the worker.
    """
    before = _look(versions, unit)
    if before["ActiveState"] in _STOPPED:
        return "success"
    _require_result(before, unit)  # It can be another one than before the exchange, for example after a crash.
    if before_stop is not None:
        with suppress(Exception):  # For example, the terminal is closed.
            before_stop()
    _systemctl(versions, None, "stop", "--", unit)
    after = _look(versions, unit)
    if after["ActiveState"] not in _STOPPED:
        raise UpdaterError(f"worker: {unit} is {after['ActiveState']} after the stop")
    # Between two automatic starts there is no process, and the result is that of the last one.
    if before["MainPID"] == "0" and after["InvocationID"] in ("", before["InvocationID"]):
        return "success"
    return after["Result"]


def _start(versions: Versions, unit: str) -> None:
    """Start the worker, and fail unless one process then runs for ``_STABLE_SECONDS`` without a break."""
    seconds = updater._COMMAND_SECONDS
    with suppress(UpdaterError):  # It clears the start limit. The start decides.
        _systemctl(versions, seconds, "reset-failed", "--", unit)
    _systemctl(versions, seconds, "start", "--", unit)
    first = found = _look(versions, unit)
    since = time.monotonic()
    # Each start, also an automatic one, has another InvocationID.
    while _runs(found) and all(found[name] == first[name] for name in ("InvocationID", "MainPID")):
        if time.monotonic() - since >= updater._STABLE_SECONDS:
            return
        time.sleep(updater._RETRY_SECONDS)
        found = _look(versions, unit)
    raise UpdaterError(f"worker: {unit} did not run for {updater._STABLE_SECONDS} seconds; {_journal(unit)}")

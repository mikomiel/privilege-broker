"""The exchange of the version and the way back, with a fake ``systemctl``."""

from __future__ import annotations

import errno
import json
import os
import signal
import sys
import types
from pathlib import Path

import pytest

pytest.importorskip("fcntl")

from test_updater_versions import host as versions_host  # noqa: E402, F401

from privilege_broker import updater, updater_exchange  # noqa: E402
from privilege_broker.updater_exchange import UpdaterError, exchange, go_back, return_to  # noqa: E402

OLD, NEW, UNIT = "1.1.0", "1.2.0", "worker.service"
# The file "world" is the unit. A started worker keeps the version that the link names then.
FAKE = f"""#!{sys.executable} -I
import json, os, pathlib, signal, sys

here = pathlib.Path(__file__).parent
world, verb = json.loads((here / "world").read_text()), sys.argv[1]
link = os.path.basename(os.readlink(here.parent / "current"))
if not any(os.path.realpath(f"/proc/self/fd/{{name}}").endswith("/releases") for name in os.listdir("/proc/self/fd")):
    sys.exit("the lock is not inherited")
if verb != "show":
    world["calls"].append([verb, link])
if verb == world["hang_up"]:
    os.kill(os.getppid(), signal.SIGHUP)

def start(starts):
    pid = str(int(world["last"]) + 1)
    world.update(last=pid, ActiveState="active", MainPID=pid, InvocationID="i" + pid, Result="success", version=link)
    if link in world["broken"]:
        world.update(ActiveState="activating", MainPID="0", Result="exit-code")

if verb == "stop" and world["ActiveState"] not in ("inactive", "failed"):
    if world["refuse"]:
        sys.exit("synthetic refusal")
    result = world["stops"].pop(0) if world["stops"] and world["MainPID"] != "0" else world["Result"]
    failed = result != "success" and world["MainPID"] != "0"
    world.update(ActiveState="failed" if failed else "inactive", MainPID="0", Result=result, version=None)
    if world["busy"]:  # Something starts it at once.
        world["busy"] = False
        start(world)
elif verb == "start" and world["ActiveState"] in ("inactive", "failed"):
    start(world)
elif verb == "show":
    names = sys.argv[2].partition("=")[2].split(",")
    print("\\n".join(f"{{name}}={{world[name]}}" for name in names if name in world))
    if world["restarts"] == link and world["ActiveState"] == "active":
        start(world)  # An automatic start between two looks.
(here / "world").write_text(json.dumps(world))
"""


class Killed(BaseException):
    """The updater ended here."""


class Host:
    def __init__(self, versions, path: Path) -> None:
        self.versions, self.link, self.record = versions, versions.link, versions.base / "exchange.json"
        for version in (OLD, NEW):
            versions.build(version)
        self.link.symlink_to(versions.base / OLD)
        self.file = path / "bin/world"
        self.file.parent.mkdir()
        (path / "bin/systemctl").write_text(FAKE)
        (path / "bin/systemctl").chmod(0o755)
        self.reset()

    def reset(self, **changes) -> None:
        self.link.unlink()
        self.link.symlink_to(self.versions.base / OLD)
        self.record.unlink(missing_ok=True)
        world = {
            "LoadState": "loaded", "ActiveState": "active", "Result": "success", "InvocationID": "i7", "MainPID": "7",
            "CollectMode": "inactive", "last": "7", "version": OLD, "calls": [], "broken": [], "stops": [],
            "refuse": False, "busy": False, "restarts": None, "hang_up": None,
        }
        self.file.write_text(json.dumps(world | changes))

    def set(self, **changes) -> None:
        self.file.write_text(json.dumps(self.world() | changes))

    def world(self) -> dict:
        return json.loads(self.file.read_text())

    def current(self) -> str:
        with self.versions.open() as versions:
            return versions.current()

    def confirmed(self) -> dict:
        """What a person sees before the question."""
        world = self.world()
        ran = None if world["LoadState"] == "not-found" else world["ActiveState"] not in ("inactive", "failed")
        return {"current": os.path.basename(os.readlink(self.link)) if self.link.is_symlink() else None, "ran": ran}

    def run(self, function, *arguments, **options):
        if function in (exchange, return_to):
            options = self.confirmed() | options
        with self.versions.open() as versions:
            return function(versions, *arguments, **options)

    def fails(self, function, *arguments, **options) -> str:
        with pytest.raises(UpdaterError) as failure:
            self.run(function, *arguments, **options)
        return str(failure.value)

    def assert_done(self, version: str, runs: bool) -> None:
        world = self.world()
        assert (self.current(), self.record.exists()) == (version, False)
        assert (world["ActiveState"], world["version"]) == (("active", version) if runs else ("inactive", None))


STOPPED = {"ActiveState": "inactive", "MainPID": "0", "InvocationID": "", "version": None}
RESTARTING = {"ActiveState": "activating", "MainPID": "0", "Result": "exit-code", "version": None}


@pytest.fixture
def host(versions_host, tmp_path, monkeypatch) -> Host:  # noqa: F811
    fake = Host(versions_host, tmp_path)
    monkeypatch.setattr(updater, "_PATH", str(tmp_path / "bin"))
    monkeypatch.setattr(updater, "_STABLE_SECONDS", 0.05)
    monkeypatch.setattr(updater, "_RETRY_SECONDS", 0.05)
    return fake


@pytest.mark.parametrize("change", [exchange, return_to])
def test_a_running_worker_gets_the_other_version(host, change) -> None:
    result = host.run(change, NEW, UNIT)
    assert result.startswith(f"{NEW} is current, and {UNIT} ran for ") and "does not prove" in result
    host.assert_done(NEW, True)
    assert host.world()["calls"] == [["stop", OLD], ["reset-failed", NEW], ["start", NEW]]


@pytest.mark.parametrize("change", [exchange, return_to])
def test_a_host_without_a_running_worker_has_no_trial(host, change) -> None:
    host.reset(**STOPPED)
    assert "stays stopped, so there was no trial" in host.run(change, NEW, UNIT)
    host.assert_done(NEW, False)
    host.reset(**STOPPED, LoadState="not-found")
    assert host.run(change, NEW, UNIT) == f"{NEW} is current, and there is no unit {UNIT}"
    assert host.world()["calls"] == []


@pytest.mark.parametrize("fault", ["broken", "restarts"])
def test_a_new_worker_that_does_not_stay_active_is_replaced(host, fault) -> None:
    host.reset(**{fault: [NEW] if fault == "broken" else NEW})
    error = host.fails(exchange, NEW, UNIT)
    assert "did not run for" in error and f"; {OLD} is current, and {UNIT} ran" in error
    host.assert_done(OLD, True)


@pytest.mark.parametrize("result", ["timeout", "signal", "exit-code"])
def test_a_worker_that_does_not_stop_cleanly_starts_again(host, result) -> None:
    host.reset(stops=[result])
    assert f"did not stop cleanly: {result}" in host.fails(exchange, NEW, UNIT)
    host.assert_done(OLD, True)
    assert {link for _, link in host.world()["calls"]} == {OLD}


@pytest.mark.parametrize(("result", "completes"), [("exit-code", True), ("timeout", False), ("watchdog", False)])
def test_a_return_does_not_continue_after_a_kill_by_systemd(host, result, completes) -> None:
    host.reset(restarts=NEW, stops=["success", result])
    error = host.fails(exchange, NEW, UNIT)
    if not completes:
        assert "systemd killed it" in error and f"{NEW} is current; a person must act" in error
        assert host.record.exists() and host.world()["ActiveState"] == "failed"
        assert host.run(go_back).startswith(f"{OLD} is current")
    host.assert_done(OLD, True)


def test_an_earlier_worker_that_does_not_start_needs_a_person(host) -> None:
    host.reset(broken=[OLD, NEW])
    assert f"{OLD} is current; a person must act" in host.fails(exchange, NEW, UNIT)
    assert "an earlier exchange is not complete" in host.fails(exchange, NEW, UNIT)
    # Its automatic starts have an old result, which is not that of a stop.
    host.set(broken=[], Result="timeout")
    host.run(go_back)
    host.assert_done(OLD, True)


def test_a_stop_that_fails_keeps_the_record(host) -> None:
    host.reset(refuse=True)
    assert "synthetic refusal" in (error := host.fails(exchange, NEW, UNIT)) and f"{OLD} is current; a person" in error
    assert host.record.exists() and host.world()["version"] == OLD


def test_a_worker_that_something_else_started_is_not_the_trial(host) -> None:
    host.reset(busy=True)  # The start would have no effect on it.
    assert f"worker: {UNIT} is active after the stop" in host.fails(exchange, NEW, UNIT)
    host.assert_done(OLD, True)
    host.reset(**STOPPED)
    link = updater_exchange._set_link
    with pytest.MonkeyPatch.context() as patch:
        started = {"ActiveState": "active", "MainPID": "8", "version": OLD}
        patch.setattr(updater_exchange, "_set_link", lambda *rest: patch.undo() or host.set(**started) or link(*rest))
        assert "something started" in host.fails(exchange, NEW, UNIT)
    host.assert_done(OLD, False)


@pytest.mark.parametrize(
    "state",
    [RESTARTING, {"ActiveState": "deactivating"}, {"MainPID": "0"}, {"LoadState": "masked"},
     {"CollectMode": "inactive-or-failed"}, STOPPED | {"CollectMode": "inactive-or-failed"}],
)  # fmt: skip
def test_an_unclear_worker_is_refused_before_a_change(host, state) -> None:
    host.reset(**state)
    assert host.fails(exchange, NEW, UNIT).startswith("worker: ")
    assert host.world()["calls"] == [] and host.current() == OLD and not host.record.exists()


def test_other_requests_are_refused_before_a_change(host) -> None:
    for version, unit, reason in (
        (OLD, UNIT, "is current already"), ("1.3.0", UNIT, "not completely installed"),
        (NEW, "-a", "unit is not valid"),
    ):  # fmt: skip
        assert reason in host.fails(exchange, version, unit)
        assert reason in host.fails(return_to, version, unit)
    world = host.world()
    host.file.write_text(json.dumps({name: value for name, value in world.items() if name != "MainPID"}))
    assert "does not describe" in host.fails(exchange, NEW, UNIT)
    assert host.world()["calls"] == [] and host.current() == OLD and not host.record.exists()


@pytest.mark.parametrize("change", [exchange, return_to])
def test_a_refusal_names_the_current_version_once(host, change) -> None:
    end = f"; {OLD} is current; nothing was stopped"
    assert host.fails(change, "1.3.0", UNIT) == f"exchange: 1.3.0 is not completely installed{end}"
    assert host.fails(change, NEW, "-a") == f"worker: the name of the unit is not valid{end}"
    assert host.fails(change, OLD, UNIT) == f"exchange: {OLD} is current already; nothing was stopped"
    host.link.unlink()
    host.link.symlink_to(host.versions.base / "1.3.0")
    error = host.fails(change, NEW, UNIT)
    assert error.count("does not name") == 1
    assert error.endswith("; it is not known which version is current; nothing was stopped")


@pytest.mark.parametrize("change", [exchange, return_to])
@pytest.mark.parametrize("other", [{"current": NEW}, {"current": None}, {"ran": False}, {"ran": None}])
def test_a_host_that_the_person_did_not_confirm_is_refused(host, change, other) -> None:
    error = host.fails(change, NEW, UNIT, **other)
    assert error.startswith("exchange: the version or the worker changed; run the command again")
    assert host.world()["calls"] == [] and host.current() == OLD and not host.record.exists()
    host.reset(**STOPPED)  # It ran when the person was asked, so there must be a trial.
    assert "the worker changed" in host.fails(change, NEW, UNIT, ran=True)
    host.assert_done(OLD, False)


@pytest.mark.parametrize("change", [exchange, return_to])
def test_the_message_comes_directly_before_the_stop(host, change) -> None:
    seen = []

    def message() -> None:
        seen.append((host.record.exists(), host.world()["calls"]))
        raise OSError(errno.EIO, "the terminal is closed")

    host.fails(change, NEW, UNIT, ran=False, before_stop=message)
    host.run(change, NEW, UNIT, before_stop=message)
    host.assert_done(NEW, True)
    assert seen == [(True, [])]
    host.reset(**STOPPED)
    host.run(change, NEW, UNIT, before_stop=message)
    assert len(seen) == 1  # Nothing had to stop.


def test_a_link_that_is_right_needs_no_new_name(host, monkeypatch) -> None:
    with monkeypatch.context() as patch:
        patch.setattr(os, "symlink", lambda *_, **__: os.close(-1))  # An OSError.
        assert f"; {OLD} is current, and {UNIT} ran" in host.fails(exchange, NEW, UNIT)
    host.assert_done(OLD, True)


@pytest.mark.parametrize("current", [OLD, NEW, "1.3.0"])  # The last one is not complete.
def test_a_failed_sync_of_the_link_starts_the_worker_and_keeps_the_record(host, monkeypatch, current) -> None:
    host.reset(**STOPPED)
    host.record.write_text(json.dumps(RECORD))
    host.record.chmod(0o600)
    host.link.unlink()
    host.link.symlink_to(host.versions.base / current)
    parent, sync = os.stat(host.link.parent), os.fsync
    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", lambda file: sync(9999 if os.path.samestat(os.fstat(file), parent) else file))
        error = host.fails(go_back)
        assert "perhaps not on the disk" in error and f"{OLD} is current; a person must act" in error
        assert host.record.exists() and host.world()["version"] == OLD
        host.reset(**STOPPED)
        assert "perhaps not on the disk" in host.fails(exchange, NEW, UNIT) and host.current() == OLD
    host.run(go_back)
    host.assert_done(OLD, False)


def test_a_return_replaces_a_worker_that_starts_again_and_again(host) -> None:
    host.reset(**RESTARTING)
    host.run(return_to, NEW, UNIT)
    host.assert_done(NEW, True)


def test_the_first_version_needs_a_stopped_worker(host) -> None:
    script = host.file.with_name("systemctl")
    script.write_text(FAKE.replace('os.path.basename(os.readlink(here.parent / "current"))', "None"))
    host.link.unlink()
    assert "no earlier version to go back to" in host.fails(exchange, NEW, UNIT)
    assert "no current version" in host.fails(return_to, NEW, UNIT)
    assert not host.link.is_symlink()
    host.set(**STOPPED)
    host.run(exchange, NEW, UNIT)
    host.assert_done(NEW, False)


RECORD = {"earlier": OLD, "new": NEW, "unit": UNIT, "ran": True}


@pytest.mark.parametrize(
    "content",
    ["", "{", "[]", "null", "[" * 4096] + [json.dumps(RECORD | change) for change in (
        {"earlier": "../1.1.0"}, {"earlier": NEW}, {"new": None}, {"unit": "-a"}, {"unit": None}, {"ran": 1}, {"x": 1},
    )] + [json.dumps({"earlier": OLD, "new": NEW, "unit": UNIT}), json.dumps(RECORD) + " " * 5000 + "x"],
)  # fmt: skip
def test_a_record_that_cannot_be_read_needs_a_person(host, content) -> None:
    host.record.write_text(content)
    host.record.chmod(0o600)
    error = host.fails(go_back)
    assert error.startswith("record: ") and error.endswith(f"{OLD} is current; a person must act")
    assert host.fails(exchange, NEW, UNIT).startswith("record: ")
    assert host.world()["calls"] == [] and host.record.exists()


def test_a_record_that_others_can_change_is_refused(host) -> None:
    host.record.write_text(json.dumps(RECORD))
    host.record.chmod(0o620)
    assert "cannot be used" in host.fails(go_back)
    host.record.unlink()
    host.record.symlink_to(host.file)
    assert host.fails(go_back).startswith("record: ")


def test_the_way_back_does_not_stop_a_worker_with_a_result_that_is_lost(host) -> None:
    host.reset(CollectMode="inactive-or-failed")  # Somebody changed the unit after the record.
    host.record.write_text(json.dumps(RECORD))
    host.record.chmod(0o600)
    error = host.fails(go_back)
    assert "set CollectMode=inactive in the unit and run systemctl daemon-reload" in error
    assert host.world()["calls"] == [] and host.record.exists()
    host.set(CollectMode="inactive")
    host.run(go_back)
    host.assert_done(OLD, True)


@pytest.mark.parametrize("started", [True, False])
def test_the_way_back_names_a_worker_that_only_it_stopped(host, started) -> None:
    host.reset(**{} if started else STOPPED)
    host.record.write_text(json.dumps(RECORD | {"ran": False}))
    host.record.chmod(0o600)
    result = host.run(go_back)
    assert (f'This run stopped it: use "systemctl start {UNIT}"' in result) == started
    assert ("was stopped before and stays stopped" in result) != started
    host.assert_done(OLD, False)


def test_the_way_back_without_a_worker_names_no_unit(host) -> None:
    host.reset(**STOPPED, LoadState="not-found")
    host.record.write_text(json.dumps(RECORD | {"unit": None, "ran": False}))
    host.record.chmod(0o600)
    assert host.run(go_back) == f"{OLD} is current, and the exchange had no worker"


@pytest.mark.parametrize("verb", ["stop", "start"])
def test_a_hang_up_does_not_end_the_exchange(host, verb) -> None:
    def end(*_):
        raise Killed

    previous = signal.signal(signal.SIGHUP, end)
    try:
        host.reset(hang_up=verb)
        host.run(exchange, NEW, UNIT)
        assert signal.getsignal(signal.SIGHUP) is end
    finally:
        signal.signal(signal.SIGHUP, previous)
    host.assert_done(NEW, True)


def test_ctrl_c_goes_back_and_a_second_one_keeps_the_record(host, monkeypatch) -> None:
    def interrupt(*_):
        raise KeyboardInterrupt

    def clock(sleep):
        # Not the function of the module "time": subprocess also calls it while it waits for a command.
        return types.SimpleNamespace(monotonic=updater_exchange.time.monotonic, sleep=sleep)

    with monkeypatch.context() as patch:
        patch.setattr(updater_exchange, "time", clock(lambda _: patch.undo() or interrupt()))
        assert host.fails(exchange, NEW, UNIT).startswith(f"interrupted; {OLD} is current")
    host.assert_done(OLD, True)
    with monkeypatch.context() as patch:
        patch.setattr(updater_exchange, "time", clock(interrupt))
        assert f"interrupted; then interrupted; {OLD} is current; a person" in host.fails(exchange, NEW, UNIT)
    assert host.record.exists()


def end_after(patch, number: int) -> list:
    """Let the updater end after this number of calls that change the host or look at it."""
    done = []

    def wrap(owner, name: str) -> None:
        real = getattr(owner, name)

        def call(*arguments, **options):
            if len(done) >= number:
                raise Killed
            result = real(*arguments, **options)
            done.append(name)
            if len(done) >= number:
                raise Killed
            return result

        patch.setattr(owner, name, call)

    wrap(updater, "_tool")
    for name in ("rename", "fsync", "symlink", "unlink"):
        wrap(os, name)
    return done


@pytest.mark.parametrize("runs", [True, False])
@pytest.mark.parametrize("way", ["exchange", "return", "way back"])
def test_the_next_run_completes_each_interruption(host, monkeypatch, runs, way) -> None:
    """The updater ends after each of its steps. The way back starts after a trial that did not end."""
    target = NEW if way == "return" else OLD  # Where the next run must go.
    ends, accepted = 0, 0
    for number in range(1, 100):
        host.reset(**({} if runs else STOPPED))
        if way == "way back":
            host.record.write_text(json.dumps(RECORD | {"ran": runs}))
            host.record.chmod(0o600)
            host.link.unlink()
            host.link.symlink_to(host.versions.base / NEW)
            host.set(version=NEW if runs else None)
        call = {"exchange": (exchange, NEW, UNIT), "return": (return_to, NEW, UNIT), "way back": (go_back,)}[way]
        with monkeypatch.context() as patch:
            end_after(patch, number)
            try:
                host.run(*call)
            except Killed:
                ends += 1
            else:
                break
        assert host.current() in (OLD, NEW)
        started = host.record.exists()
        result = host.run(go_back)
        assert (result is not None) == started
        if started:
            host.assert_done(target, runs)
        elif way == "way back" or host.current() == NEW:  # It ended after the last step.
            accepted += 1
            host.assert_done(OLD if way == "way back" else NEW, runs)
    # Each step was there, and only the end after the removal of the record is a result.
    assert ends >= (14 if runs else 9) and 1 <= accepted <= 2, (ends, accepted)

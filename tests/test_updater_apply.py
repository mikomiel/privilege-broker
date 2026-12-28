"""The command ``apply``: the trial, the return, and an end of the run at each point.

``Machine`` runs the substitutes of ``test_updater_steps`` in this process and adds a
service that writes into its database. While it runs open, it takes decisions, and
no update may lose one.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import itertools
import json
import os
import re
import subprocess
import types
from pathlib import Path

import pytest

pytest.importorskip("fcntl")

from test_updater_steps import CURRENT, DIGEST, FAKE, IMAGE, NEW, OLD, OLD_DIGEST, Host  # noqa: E402
from test_updater_storage import Calls, Stop, assert_outside_intact, corrupt_database  # noqa: E402

from privilege_broker import updater, updater_storage  # noqa: E402
from privilege_broker.updater_storage import State  # noqa: E402

PREVIOUS = "localhost/privilege-broker:previous"
OLDER = "e" * 64
SCHEMA = "schema of the new version\n"
PROGRAM = compile(FAKE, "fake", "exec")


def prepare_host(host: Host, monkeypatch) -> None:
    monkeypatch.setenv("HOME", "/synthetic-home")
    for name in ("_TRIAL_SECONDS", "_STABLE_SECONDS", "_RETRY_SECONDS"):
        monkeypatch.setattr(updater, name, 0)


def apply(host: Host, *options: str, database: Path | None = None) -> int:
    arguments = ["--pin", str(host.pin), "--container", "broker", "--service", "broker.service"]
    return updater.main(["apply", *arguments, "--database", str(database or host.files.database), *options])


@pytest.fixture
def host(tmp_path, monkeypatch) -> Host:
    made = Host(tmp_path.resolve(), monkeypatch)
    prepare_host(made, monkeypatch)
    return made


def assert_new_runs(host: Host) -> None:
    assert host.state() == State()
    assert (host.now()["container"], host.now()["tags"][CURRENT], host.now()["tags"][PREVIOUS]) == (NEW, NEW, OLD)
    assert "closed-by-updater" not in host.files.files()


def assert_returned(host: Host) -> None:
    assert host.state() == State(failed=DIGEST)
    assert (host.now()["container"], host.now()["tags"][CURRENT]) == (OLD, OLD)
    assert host.files.files() == ["broker.sqlite3", "update-backup"]
    assert host.files.database.read_text() == host.world["copy"][0]


def test_an_update_is_accepted_after_the_trial(host, capsys) -> None:
    assert apply(host) == 0
    assert capsys.readouterr() == (f"Updated to 0.10.0 {DIGEST}\n", "")
    assert_new_runs(host)
    assert host.files.files() == ["broker.sqlite3", "update-backup"]
    calls = host.calls()
    assert calls[calls.index("run backup") + 1 :] == [
        "image inspect", "tag", "info", "sync", "tag", "info", "sync", "reset-failed", "start",
        "exec ready --closed", "container inspect", "tag", "info", "sync", "container exists",
        "container inspect", "reset-failed", "start", "container inspect", "exec ready",
    ]  # fmt: skip
    assert apply(host) == 0  # The approved version runs now.
    assert host.calls().count("stop") == 1


@pytest.mark.parametrize(
    ("before", "fails", "removed"),
    [(OLDER, False, True), (OLDER, True, False), (OLD, False, False), (NEW, False, False)],
    ids=["an older image", "it has another use", "the earlier image", "the new image"],
)
def test_only_an_image_before_the_earlier_one_is_removed(host, before, fails, removed) -> None:
    images = host.world["images"] | {OLDER: ["0.8.0", "sha256:" + "f" * 64]}
    fail = {"image rm": "fail"} if fails else {}
    host.set(images=images, tags={CURRENT: OLD, PREVIOUS: before}, fail=fail)
    assert apply(host) == 0
    assert_new_runs(host)
    lines = [json.loads(line) for line in (host.tools / "calls").read_text().splitlines()]
    asked = [args for key, args in lines if key == "image rm"]
    assert asked == ([["image", "rm", OLDER]] if removed or fails else [])
    assert lines[-1][0] == ("image rm" if removed or fails else "exec ready")


# Each failure in the trial: the message, and what the next runs do.
@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"unready": NEW}, "ready --closed: podman failed"),
        ({"unit_image": OLD}, "open: no container with the image of the state"),
        ({"fail": {"start": "once"}}, "start: systemctl failed"),
        ({"restarts": True}, "trial: the new version was not ready for 1 seconds without a break"),
    ],
    ids=["not ready", "another image", "no start", "restarts"],
)
def test_a_failed_trial_returns_and_is_not_repeated(host, monkeypatch, capsys, change, message) -> None:
    if "restarts" in change:
        monkeypatch.setattr(updater, "_STABLE_SECONDS", 1)
        monkeypatch.setattr(updater, "_TRIAL_SECONDS", 2)
        monkeypatch.setattr(updater, "_RETRY_SECONDS", 0.2)
    host.set(**change)
    assert apply(host) == 1
    error = capsys.readouterr().err
    assert message in error and "the earlier version runs again with its database" in error
    assert_returned(host)
    stops = host.calls().count("stop")
    assert apply(host) == 1
    assert "had its attempt" in capsys.readouterr().err
    assert host.calls().count("stop") == stops
    host.set(unready=None, unit_image=None, restarts=False)
    assert apply(host, "--retry") == 0
    assert_new_runs(host)


def test_the_trial_needs_readiness_without_a_break(host, monkeypatch) -> None:
    now, results = [0.0], iter([True, True, False, *[True] * 20])
    clock = types.SimpleNamespace(monotonic=lambda: now[0], sleep=lambda _: now.__setitem__(0, now[0] + 10))

    def ready(container: str, *, closed: bool) -> None:
        assert closed
        if not next(results):
            raise updater.UpdaterError("synthetic")

    monkeypatch.setattr(updater, "time", clock)
    monkeypatch.setattr(updater, "_ready", ready)
    monkeypatch.setattr(updater, "_TRIAL_SECONDS", 300)
    monkeypatch.setattr(updater, "_STABLE_SECONDS", 30)
    updater._try(host.service, OLD)
    assert now[0] == 60  # Ready at 0 and 10, a break at 20, ready from 30 to 60.


@pytest.mark.parametrize("removed", [False, True], ids=["ignores the file", "the file disappears"])
def test_a_version_that_is_ready_but_open_ends_the_trial_at_once(host, monkeypatch, capsys, removed) -> None:
    def wait(_: float) -> None:
        raise AssertionError("the trial continued with an open service")

    real = updater._start

    def start(service: updater.Service) -> None:
        real(service)
        if host.now()["container"] == NEW:
            host.files.database.write_text("live decision")
            if removed:
                (host.files.data / "closed-by-updater").unlink(missing_ok=True)
            else:
                host.set(fail={"exec ready --closed": "fail"})

    monkeypatch.setattr(updater, "_start", start)
    monkeypatch.setattr(updater, "_TRIAL_SECONDS", 300)
    # Not the function of the module "time": subprocess also calls it while it waits for a command.
    monkeypatch.setattr(updater, "time", types.SimpleNamespace(monotonic=updater.time.monotonic, sleep=wait))
    assert apply(host) == 1
    error = capsys.readouterr().err
    assert "trial: the new version is ready but not closed; " in error
    assert (host.now()["container"], host.now()["tags"][CURRENT]) == (NEW, NEW)
    assert host.files.database.read_text() == "live decision"
    backup = host.files.data / "update-backup"
    assert backup.exists()
    state = host.state()
    assert (state.phase, state.failed, state.previous) == ("idle", DIGEST, OLD)
    assert (state.backup_sha256, state.backup_inode) == (
        hashlib.sha256(backup.read_bytes()).hexdigest(),
        backup.stat().st_ino,
    )
    if removed:
        assert "closed-by-updater was missing" in error
        assert "closed-by-updater" not in host.files.files()
    else:
        assert "closed-by-updater stays" in error
        assert "closed-by-updater" in host.files.files()
        assert apply(host) == 1
        assert "closed: closed-by-updater next to the database" in capsys.readouterr().err
        assert (host.now()["container"], host.now()["tags"][CURRENT]) == (NEW, NEW)
        assert host.files.database.read_text() == "live decision"


def test_a_version_that_becomes_ready_between_two_checks_is_not_open(host, monkeypatch) -> None:
    (host.files.data / "closed-by-updater").touch()
    host.set(fail={"exec ready --closed": "once"})
    monkeypatch.setattr(updater, "_TRIAL_SECONDS", 300)
    updater._try(host.service, OLD)
    first = ["exec ready --closed", "exec ready", "exec ready --closed"]
    assert host.calls() == [*first, "exec ready --closed", "container inspect"]


def test_the_times_of_the_trial() -> None:
    assert (updater._TRIAL_SECONDS, updater._STABLE_SECONDS) == (300, 30)


@pytest.mark.parametrize("in_progress", [0, 3])
def test_the_status_of_apply(host, capsys, in_progress) -> None:
    host.set(in_progress=in_progress)
    assert apply(host) == in_progress
    assert ("the update waits" in capsys.readouterr().err) == bool(in_progress)
    assert ("stop" in host.calls()) == (not in_progress)


def test_the_approved_version_is_success(host, capsys) -> None:
    host.pin.write_text(f"{IMAGE}:0.9.0@{OLD_DIGEST}\n")
    assert apply(host) == 0
    assert capsys.readouterr().out == "The approved version runs.\n"


def test_the_approved_version_is_only_a_success_when_it_is_ready(host, monkeypatch, capsys) -> None:
    """After a failed readiness, each run fails until the service is ready. A start gets some time."""
    host.pin.write_text(f"{IMAGE}:0.9.0@{OLD_DIGEST}\n")
    host.set(fail={"exec ready": "fail"})
    for _ in range(2):
        assert apply(host) == 1
        output = capsys.readouterr()
        assert "result: 0.9.0 runs, but it is not ready: ready: podman failed" in output.err
        assert output.err.endswith("; read journalctl -u broker.service\n") and output.out == ""
        host.assert_old_runs(failed=None)
    monkeypatch.setattr(updater, "_OPEN_SECONDS", 60)
    host.set(fail={"exec ready": "once"})
    assert apply(host) == 0
    host.assert_old_runs(failed=None)


def test_apply_needs_root(host, monkeypatch, capsys) -> None:
    monkeypatch.setattr(updater, "_PIN_OWNER", os.geteuid() + 1)
    assert apply(host) == 1
    assert "apply: it must run as root" in capsys.readouterr().err
    assert host.calls() == [] and not host.files.state.exists()


def test_the_tools_get_the_state_directory_as_home(host, monkeypatch) -> None:
    seen = []
    real = updater._command
    monkeypatch.setattr(updater, "_command", lambda *args: seen.append(real(*args)) or seen[-1])
    host.set(in_progress=3)
    apply(host)
    assert {environment["HOME"] for _, environment in seen} == {str(host.files.state)}
    monkeypatch.delenv("HOME")
    apply(host)
    assert seen[-1][1]["HOME"] == str(host.files.state)


@pytest.mark.parametrize(
    "change",
    [
        {"env": []},
        {"env": ["PVE_BROKER_DATABASE=/state/other.sqlite3"]},
        {"env": ["PVE_BROKER_DATABASE=/data/broker.sqlite3"]},
        {"mounts": {}},
        {"mounts": {"/state/broker.sqlite3": "DATABASE"}},
        {"mounts": {"/state": "OTHER"}},
        {"mounts": {"/": "DATA/..", "/state": "OTHER"}},
    ],
    ids=["no setting", "another file", "not mounted", "no mounts", "only the file", "another directory", "nested"],
)
def test_a_database_that_the_service_does_not_use_is_refused(host, capsys, change) -> None:
    other = host.files.data.parent / "other"
    other.mkdir()
    (other / "broker.sqlite3").write_text("another database")
    (other / "closed").touch()  # The file that would be missed.
    (host.files.data / "other.sqlite3").touch()
    if "mounts" in change:
        names = {"DATABASE": str(host.files.database), "OTHER": str(other), "DATA/..": str(host.files.data.parent)}
        change = {"mounts": {inside: names[source] for inside, source in change["mounts"].items()}}
    host.set(**change)
    assert apply(host) == 1
    assert "database: --database is not the file that PVE_BROKER_DATABASE names" in capsys.readouterr().err
    assert host.calls() == ["rm", "container inspect"]
    assert host.state() == State()


@pytest.mark.parametrize("phase", ["open", "trial"])
def test_an_unfinished_update_is_only_completed_with_its_database(host, capsys, phase) -> None:
    other = host.files.data.parent / "other"
    other.mkdir()
    database = other / "broker.sqlite3"
    database.write_text("another database")
    os.chown(database, host.files.database.stat().st_uid, -1)
    with host.files.open() as storage:
        storage.create_closed_file()
        trial = State("trial", previous=OLD, backup_sha256="e" * 64, backup_inode=1, failed=DIGEST)
        state = trial if phase == "trial" else State("open", image=OLD)
        storage.save_state(state)
    assert apply(host, database=database) == 1
    assert f"state: --database is not '{host.files.database}'" in capsys.readouterr().err
    assert host.state() == state
    assert host.calls() == []
    assert "closed-by-updater" in host.files.files()


def test_a_linked_source_of_the_mount_is_the_same_database(host) -> None:
    link = host.files.data.parent / "link"
    link.symlink_to(host.files.data)
    host.set(mounts={"/state": str(link)}, in_progress=3)
    assert apply(host) == 3


def test_a_service_that_a_person_closes_in_the_trial_is_updated_and_stays_closed(host, capsys) -> None:
    person = host.files.data / "closed"
    host.set(touch={"exec ready --closed": str(person)})
    assert apply(host) == 0
    assert_new_runs(host)
    assert person.exists()
    assert apply(host) == 1
    assert "closed: closed next to the database" in capsys.readouterr().err


class Machine(Host):
    """The host with a service that writes. *bad* is "unready" or "crash" for the new version."""

    def __init__(self, path: Path, monkeypatch, bad: str | None = None) -> None:
        path.mkdir(exist_ok=True)
        super().__init__(path, monkeypatch)
        prepare_host(self, monkeypatch)
        self.bad, self.limit, self.removed = bad, False, False
        self.number, self.closing, self.decisions, self.known = 0, 0, [], OLD
        self.events: list[tuple[int, str]] = []
        self.gate = None  # An instance of Calls counts the tools too.
        self.set(unready=NEW if bad else None)
        run = types.SimpleNamespace(run=self.run, DEVNULL=None, TimeoutExpired=subprocess.TimeoutExpired)
        monkeypatch.setattr(updater, "subprocess", run)
        monkeypatch.setattr(updater, "_copy_output", self.copy)
        # The tests of the storage check the order of the syncs. Here they would only take time.
        monkeypatch.setattr(os, "fsync", lambda _: None)

    def copy(self, step, program, arguments, seconds, limit, target) -> None:
        result = self.run([str(self.tools / program), *arguments])
        assert result.returncode == 0
        updater_storage.write_all(target, result.stdout)

    def run(self, command: list[str], **_) -> subprocess.CompletedProcess:
        if self.gate:
            return self.gate.call("tool", self.tool, (command,), {})
        return self.tool(command)

    def tool(self, command: list[str]) -> subprocess.CompletedProcess:
        verb = command[1]
        # An event before a command that only reads is the same as before the next command.
        if verb not in ("info", "-f", "image") and command[1:3] != ["container", "inspect"]:
            self.number += 1
            for number, event in self.events:
                if number == self.number:
                    self.happen(event)
        if command[-1] == "--closed":
            self.closing = self.closing or self.number
        if verb == "reset-failed":
            self.limit = False
        if verb == "start":
            self.set(fail={"start": "fail"} if self.limit else {})
        if "backup" in command:
            self.set(copy=[self.files.database.read_text(), 1])
        out, err, code = io.StringIO(), io.StringIO(), 0
        with pytest.MonkeyPatch.context() as patch, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            patch.setattr("sys.argv", command)
            try:
                exec(PROGRAM, {"__file__": command[0], "__name__": "__main__"})
            except SystemExit as end:
                code = end.code if isinstance(end.code, int) else 1
        self.serve()
        return subprocess.CompletedProcess(command, code, out.getvalue().encode(), err.getvalue().encode())

    def write(self, line: str) -> None:
        with self.files.database.open("a") as file:
            file.write(line)

    def closed(self) -> bool:
        return (self.files.data / "closed-by-updater").exists()

    def serve(self) -> None:
        """What the service does between two steps of the updater."""
        image = self.now()["container"]
        if image != self.known:
            self.known = image
            newer = SCHEMA in self.files.database.read_text()
            if (image == OLD and newer) or (image == NEW and self.bad == "crash"):
                self.limit, self.known = True, None  # systemd started it until the limit.
                self.set(container=None)
                return
            if image == NEW and not newer:
                self.write(SCHEMA)
            if image:
                self.write(f"start of {image[0]}\n")
        if image and not self.closed():
            state = self.files.state / "state.json"
            trial = state.exists() and json.loads(state.read_text())["phase"] == "trial"
            assert self.removed or not trial, "the service is open in the trial"
            self.decisions.append(f"decision {len(self.decisions)}\n")
            self.write(self.decisions[-1])

    def start(self) -> None:
        """systemd or a person starts the unit, with the image that the tag names."""
        if self.now()["container"] is None:
            self.set(container=self.now()["tags"][CURRENT])
        self.serve()

    def restart(self) -> None:
        self.set(container=None)
        self.known, self.limit = None, False
        self.start()

    def happen(self, event: str) -> None:
        if event == "remove":
            self.removed = self.removed or self.closed()
            (self.files.data / "closed-by-updater").unlink(missing_ok=True)
            self.serve()
        elif event == "start":
            self.start()
        else:
            self.restart()
            raise Stop

    def runs(self, most: int = 5) -> list[int | None]:
        """Run the command until nothing is unfinished. None is a run that a restart of the host ended."""
        results: list[int | None] = []
        while not results or (len(results) < most and (results[-1] is None or self.state().phase != "idle")):
            try:
                results.append(apply(self))
            except Stop:
                results.append(None)
        return results

    def assert_whole(self) -> None:
        """No decision is lost, and the version that runs is open and fits its database."""
        content, now = self.files.database.read_text(), self.now()
        assert [line for line in self.decisions if line not in content] == []
        assert self.state().phase == "idle"
        assert now["container"] == now["tags"][CURRENT] is not None
        assert not self.closed()
        assert now["container"] == NEW or SCHEMA not in content
        assert self.files.database.lstat().st_nlink == 1


class FullDisk(Calls):
    """From the n-th call on, no write and no new file has space."""

    def call(self, name, function, args, kwargs):
        if name != "close":
            self.count += 1
        new = name == "open" and args[1] & os.O_CREAT
        if self.count >= self.fail_at and (name in ("write", "mkdir") or new):
            raise OSError(errno.ENOSPC, "synthetic")
        return function(*args, **kwargs)


@pytest.mark.parametrize("bad", [None, "unready", "crash"])
@pytest.mark.parametrize("end", ["stop", "restart", "failure", "full disk"])
def test_an_end_at_each_call_is_completed_by_the_next_run(tmp_path, capsys, bad, end) -> None:
    """*end* happens at each system call of the storage and at each command of the host, before it has its effect."""
    tools = ended = 0
    for number in itertools.count(1):
        with pytest.MonkeyPatch.context() as patch:
            machine = Machine(tmp_path.resolve() / str(number), patch, bad)
            with patch.context() as broken:
                kind = FullDisk if end == "full disk" else Calls
                gate = machine.gate = kind(broken, number, stop=end in ("stop", "restart"))
                try:
                    first = apply(machine)
                except Stop:
                    first = None
                machine.gate = None
            if gate.count < number:
                break
            if end == "restart":
                machine.restart()
            before = machine.state()
            tools = max(tools, machine.number)
            ended += first is None
            following = machine.runs()
            capsys.readouterr()
            machine.assert_whole()
            image = machine.now()["container"]
            assert image == OLD if bad else True, number
            if before.phase == "trial":
                assert (image, following[0]) == (OLD, 1), number
            if before.phase == "open" and before.image == NEW:
                assert (image, following[0]) == (NEW, 0), number
            assert len(following) == 1, number
    assert number > 120 and tools > 15
    assert (ended > 0) == (end in ("stop", "restart"))


@pytest.mark.parametrize("bad", [None, "unready"])
def test_no_order_of_two_events_loses_a_decision(tmp_path, capsys, bad) -> None:
    """The closed file disappears, somebody starts the service, or the host restarts, before any two commands."""
    with pytest.MonkeyPatch.context() as patch:
        plain = Machine(tmp_path.resolve() / "plain", patch, bad)
        plain.runs()
        # From the closing on. After an event, the runs need more commands.
        begin, last = plain.closing, plain.number + 4
    kept = returned = 0
    # Without "remove", nothing can open the service in the trial. The test before has most of these cases.
    kinds = [("remove", "restart")]
    if bad:
        kinds += [("restart", "remove"), ("remove", "start"), ("start", "remove"), ("restart", "restart")]
    for first, second in itertools.combinations_with_replacement(range(begin, last), 2):
        for events in kinds:
            with pytest.MonkeyPatch.context() as patch:
                machine = Machine(tmp_path.resolve() / f"{first}-{second}-{'-'.join(events)}", patch, bad)
                machine.events = list(zip((first, second), events, strict=True))
                machine.runs()
                capsys.readouterr()
                content = machine.files.database.read_text()
                assert [line for line in machine.decisions if line not in content] == [], machine.events
                machine.assert_whole()
                kept += machine.removed and machine.now()["container"] == NEW
                returned += machine.now()["container"] == OLD
    assert returned and kept


def test_a_trial_whose_closed_file_disappears_keeps_the_database_and_the_version(host, monkeypatch, capsys) -> None:
    def fail(*_: object) -> None:
        (host.files.data / "closed-by-updater").unlink()
        host.files.database.write_text("new decision")
        raise updater.UpdaterError("synthetic")

    monkeypatch.setattr(updater, "_try", fail)
    assert apply(host) == 1
    assert "synthetic; closed-by-updater was missing" in (error := capsys.readouterr().err)
    assert "a person must decide" in error
    assert host.files.database.read_text() == "new decision"
    backup = host.files.data / "update-backup"
    db_stat = host.files.database.lstat()
    assert host.state() == State(
        previous=OLD,
        backup_sha256=hashlib.sha256(backup.read_bytes()).hexdigest(),
        backup_inode=backup.stat().st_ino,
        database_uid=db_stat.st_uid,
        database_gid=db_stat.st_gid,
        failed=DIGEST,
    )
    assert (host.now()["container"], host.now()["tags"][CURRENT]) == (NEW, NEW)


def test_a_closed_file_that_disappears_after_the_backup_ends_the_update_before_the_trial(host, monkeypatch) -> None:
    with host.files.open() as storage:
        update = updater.back_up(storage, host.service, str(host.pin))
        (host.files.data / "closed-by-updater").unlink()
        with pytest.raises(updater.UpdaterError, match="trial: somebody removed closed-by-updater"):
            updater.exchange(storage, host.service, update)
    assert host.state() == State(failed=DIGEST)
    assert host.now()["container"] == OLD
    assert host.files.database.read_text() != host.world["copy"][0]  # The backup was not used.


def test_a_return_waits_while_somebody_runs_the_service(host, capsys) -> None:
    host.set(unready=NEW)
    trial_of(host)
    host.set(sticky=True)
    content = host.files.database.read_text()
    assert apply(host) == 1
    assert "return: a container of the service still exists" in capsys.readouterr().err
    assert host.state().phase == "trial"
    assert host.files.database.read_text() == content and (host.files.data / "closed-by-updater").exists()
    assert host.now()["tags"][CURRENT] == NEW  # The return changed nothing.
    host.set(sticky=False)
    assert apply(host) == 1
    assert_returned(host)


def test_a_start_after_the_stop_of_a_return_keeps_the_database(host, monkeypatch, capsys) -> None:
    host.set(unready=NEW)
    trial_of(host)
    content, real = host.files.database.read_text(), updater._systemctl

    def systemctl(verb: str, service: updater.Service) -> None:
        real(verb, service)
        if verb == "stop":
            host.set(container=NEW)  # A person starts the unit before restore_backup runs.

    with monkeypatch.context() as patch:
        patch.setattr(updater, "_systemctl", systemctl)
        assert apply(host) == 1
    assert "return: a container of the service still exists" in capsys.readouterr().err
    assert host.state().phase == "trial"
    assert host.files.database.read_text() == content
    assert host.now()["tags"][CURRENT] == NEW
    assert apply(host) == 1
    assert_returned(host)


def trial_of(host: Host) -> None:
    """A run that stopped in the trial."""
    with host.files.open() as storage, pytest.MonkeyPatch.context() as patch:
        update = updater.back_up(storage, host.service, str(host.pin))

        def stop(*_: object) -> None:
            raise Stop

        patch.setattr(updater, "_try", stop)
        with pytest.raises(Stop):
            updater.exchange(storage, host.service, update)
    assert host.state().phase == "trial"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda host: (host.files.data / "update-backup").unlink(), "return: the backup is lost"),
        (lambda host: (host.files.data / "update-backup").write_text("x"), "return: the backup was changed"),
        (lambda host: host.set(images={NEW: ["0.10.0", DIGEST]}), "tag: podman failed .* no such image"),
    ],
    ids=["lost backup", "changed backup", "no earlier image"],
)
def test_a_return_that_is_not_possible_leaves_the_service_closed(host, capsys, change, message) -> None:
    trial_of(host)
    change(host)
    for _ in range(2):
        assert apply(host) == 1
        assert re.search(message, capsys.readouterr().err)
        assert host.state().phase == "trial"
        assert "closed-by-updater" in host.files.files()
        assert host.now()["container"] is None


def test_a_failed_write_of_the_acceptance_leaves_the_return_to_the_next_run(host, monkeypatch, capsys) -> None:
    real = updater_storage.Storage.save_state

    def save_state(storage: updater_storage.Storage, state: State) -> None:
        if state.image == NEW:
            raise updater.UpdaterError("state: synthetic")
        real(storage, state)

    with monkeypatch.context() as patch:
        patch.setattr(updater_storage.Storage, "save_state", save_state)
        assert apply(host) == 1
    assert (host.state().phase, host.calls().count("stop"), host.now()["container"]) == ("trial", 1, NEW)
    assert "closed-by-updater" in host.files.files()
    assert apply(host) == 1
    assert "the earlier version runs again" in capsys.readouterr().err
    assert_returned(host)


def test_a_return_starts_only_in_the_trial(host) -> None:
    with host.files.open() as storage, pytest.raises(updater.UpdaterError, match="return: it only starts in"):
        updater.give_back(storage, host.service)
    assert host.calls() == []


def test_a_recovery_retry_does_not_roll_back_an_open_new_version(host, capsys) -> None:
    trial_of(host)
    before = host.state()
    host.files.database.write_text("live decision")
    host.set(fail={"exec ready --closed": "fail"})
    assert apply(host) == 1
    assert "closed-by-updater stays" in capsys.readouterr().err
    assert (host.now()["container"], host.now()["tags"][CURRENT]) == (NEW, NEW)
    assert host.files.database.read_text() == "live decision"
    assert {"closed-by-updater", "update-backup"} <= set(host.files.files())
    state = host.state()
    assert (state.phase, state.failed, state.previous, state.backup_sha256, state.backup_inode) == (
        "idle", DIGEST, OLD, before.backup_sha256, before.backup_inode,
    )


def test_return_moves_current_tag_only_after_database_restore_succeeds(host, monkeypatch, capsys) -> None:
    host.set(unready=NEW)
    trial_of(host)
    order, real_restore, real_tag = [], updater_storage.Storage.restore_backup, updater._set_tag
    with monkeypatch.context() as patch:
        patch.setattr(
            updater_storage.Storage, "restore_backup",
            lambda *_: (_ for _ in ()).throw(updater.UpdaterError("return: synthetic restore failure")),
        )
        assert apply(host) == 1
    assert "synthetic restore failure" in capsys.readouterr().err
    assert (host.now()["tags"][CURRENT], host.state().phase) == (NEW, "trial")
    with monkeypatch.context() as patch:
        patch.setattr(
            updater_storage.Storage, "restore_backup",
            lambda s, cb: real_restore(s, cb) or order.append("restore"),
        )
        patch.setattr(
            updater,
            "_set_tag",
            lambda i, n: (order.append("tag_old") if (i, n) == (OLD, CURRENT) else None) or real_tag(i, n),
        )
        assert apply(host) == 1
    capsys.readouterr()
    assert order.index("restore") < order.index("tag_old") and (host.files.data / "update-backup").exists()


def test_missing_closed_file_on_recovery_retry_preserves_backup_metadata(host, monkeypatch, capsys) -> None:
    host.set(unready=NEW)
    trial_of(host)
    before = host.state()
    with monkeypatch.context() as patch:
        patch.setattr(
            updater_storage.Storage, "restore_backup",
            lambda *_: (_ for _ in ()).throw(updater.UpdaterError("return: interrupted")),
        )
        assert apply(host) == 1
    capsys.readouterr()
    (host.files.data / "closed-by-updater").unlink()
    host.files.database.write_text("live decision")
    host.set(unready=None, fail={"start": "fail"})
    assert apply(host) == 1
    capsys.readouterr()
    mid = host.state()
    assert (mid.phase, mid.image, mid.previous, mid.backup_sha256, mid.backup_inode) == (
        "open", NEW, OLD, before.backup_sha256, before.backup_inode,
    )
    host.set(fail={})
    assert apply(host) == 0
    capsys.readouterr()
    after = host.state()
    assert (after.phase, after.failed, after.previous, after.backup_sha256, after.backup_inode) == (
        "idle", DIGEST, OLD, before.backup_sha256, before.backup_inode,
    )
    assert host.files.database.read_text() == "live decision"
    assert (host.now()["container"], host.now()["tags"][CURRENT]) == (NEW, NEW)


@pytest.mark.parametrize("kind", ["missing", "symlink", "hardlink"])
def test_apply_recovers_from_trial_when_database_is_corrupted(host, tmp_path, capsys, kind) -> None:
    host.set(unready=NEW)
    trial_of(host)
    outside = tmp_path.resolve() / "outside"
    before_outside = corrupt_database(host.files.database, outside, kind)
    assert apply(host) == 1
    assert "the earlier version runs again with its database" in capsys.readouterr().err
    assert_returned(host)
    assert host.files.database.lstat().st_nlink == 1
    assert_outside_intact(outside, before_outside)

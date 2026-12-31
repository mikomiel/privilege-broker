"""The first steps of an update and Open, with substitutes for the programs of the host."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from contextlib import nullcontext
from pathlib import Path

import pytest

pytest.importorskip("fcntl")

from test_updater_storage import Host as Files  # noqa: E402

from privilege_broker import updater, updater_storage  # noqa: E402
from privilege_broker.core.closed import CLOSED_FILES  # noqa: E402
from privilege_broker.updater import Service, UpdaterError, WorkInProgress  # noqa: E402
from privilege_broker.updater_storage import State  # noqa: E402

IMAGE = "ghcr.io/mikomiel/privilege-broker"
CURRENT = "localhost/privilege-broker:current"
OLD, NEW = "a" * 64, "b" * 64
DIGEST = "sha256:" + "c" * 64
OLD_DIGEST = "sha256:" + "d" * 64
COPY = "checked copy of the database"
SECONDS = ("_PODMAN_SECONDS", "_COSIGN_SECONDS", "_PULL_SECONDS", "_COMMAND_SECONDS", "_BACKUP_SECONDS")

# One program for podman, systemctl, sync and cosign. The file "world" is the host.
FAKE = f"""#!{sys.executable} -I
import json, os, pathlib, sys, time

here = pathlib.Path(__file__).parent
tool, args = pathlib.Path(__file__).name, sys.argv[1:]
world = json.loads((here / "world").read_text())
if tool in ("cosign", "sync"):
    key = tool
elif tool == "systemctl" or args[0] not in ("run", "exec", "container", "image"):
    key = args[0]
elif args[0] == "run":
    key = "run " + args[args.index("--entrypoint") + 3]
elif args[0] == "exec":
    key = " ".join(["exec", *args[3:]])
else:
    key = " ".join(args[:2])
with open(here / "calls", "a") as log:
    log.write(json.dumps([key, args]) + "\\n")
if key in world["touch"]:  # A person or the service makes a file while this command runs.
    pathlib.Path(world["touch"][key]).touch()
if world["fail"].get(key) == "hang after the output":
    os.close(1)
    time.sleep(60)
if world["fail"].get(key) == "hang":
    time.sleep(60)
if key in world["fail"]:
    if world["fail"][key] == "once":
        del world["fail"][key]
        (here / "world").write_text(json.dumps(world))
    sys.stderr.write("synthetic failure\\n")
    sys.exit(125)  # The status of podman for its own errors.
tags, images, container = world["tags"], world["images"], world["container"]
closed = any((pathlib.Path(world["data"]) / name).exists() for name in ("closed", "closed-by-updater"))
if key == "pull":
    tags[args[-1]] = "{NEW}"
elif key == "tag":
    if args[1] not in images:
        sys.exit("no such image")
    tags[args[2]] = args[1]
elif key == "image inspect":
    found = tags.get(args[-1], args[-1])
    if found not in images:
        sys.exit("no such image")
    version, digest = images[found]
    labels = {{"org.opencontainers.image.version": version}}
    print(json.dumps([{{"Id": found, "Labels": labels, "RepoDigests": ["{IMAGE}@" + digest]}}]))
elif key == "container inspect":
    if container is None:
        sys.exit("no such container")
    # With "restarts", each look finds another start of the same container.
    state = {{"Running": world["running"], "StartedAt": time.time_ns() if world["restarts"] else 1}}
    mounts = [{{"Source": source, "Destination": inside}} for inside, source in world["mounts"].items()]
    config = {{"Env": ["A=b=c", *world["env"]], "CreateCommand": world["create"]}}
    entry = {{"Id": "d" * 64, "State": state, "Image": container, "Config": config, "Mounts": mounts}}
    print(json.dumps([entry]))
elif key == "container exists":
    sys.exit(0 if container else 1)
elif key == "stop" and not world["sticky"]:
    world["container"] = None
elif key == "start" and container is None:
    world["container"] = world["unit_image"] or tags["{CURRENT}"]
elif args[0] == "exec" and (container in (None, world["unready"]) or (args[-1] == "--closed" and not closed)):
    sys.exit(1)
elif key == "run in-progress":
    sys.exit(world["in_progress"])
elif key == "run check-config":
    status, text = world["check"].get(args[-1], [0, ""])
    sys.stderr.write(text)
    sys.exit(status)
elif key == "run backup":
    sys.stdout.write(world["copy"][0] * world["copy"][1])
elif key == "info":
    print(here)
(here / "world").write_text(json.dumps(world))
"""


class Host:
    """A host that runs 0.9.0 and has consent for 0.10.0."""

    def __init__(self, path: Path, monkeypatch) -> None:
        self.files = Files(path, monkeypatch)
        self.tools = path / "bin"
        self.tools.mkdir()
        for name in ("podman", "systemctl", "sync", "cosign"):
            (self.tools / name).write_text(FAKE)
            (self.tools / name).chmod(0o755)
        consent = path / "consent"
        consent.mkdir()
        consent.chmod(0o755)
        self.pin = consent / "pin"
        self.pin.write_text(f"{IMAGE}:0.10.0@{DIGEST}\n")
        self.pin.chmod(0o644)
        monkeypatch.setattr(updater, "_PATH", str(self.tools))
        monkeypatch.setattr(updater, "_COSIGN", str(self.tools / "cosign"))
        monkeypatch.setattr(updater, "_PIN_OWNER", os.getuid())
        monkeypatch.setattr(updater, "_OPEN_SECONDS", 0)
        monkeypatch.setattr(updater, "_RETRY_SECONDS", 0)  # No pause, for example between two calls of cosign.
        monkeypatch.setattr(updater, "_MARGIN", 1 << 20)
        self.service = Service("broker.service", "broker", str(self.files.database))
        self.world = {
            "data": str(self.files.data), "container": OLD, "tags": {CURRENT: OLD}, "unit_image": None,
            "images": {OLD: ["0.9.0", OLD_DIGEST], NEW: ["0.10.0", DIGEST]}, "copy": [COPY, 1],
            "in_progress": 0, "sticky": False, "running": True, "fail": {}, "touch": {},
            "unready": None, "restarts": False, "env": ["PVE_BROKER_DATABASE=/state/broker.sqlite3"],
            "mounts": {"/": "/nothing", "/state": str(self.files.data)}, "check": {},
            "create": ["podman", "run", "-v", f"{self.files.data}:/state", "--env-file", "/env", CURRENT],
        }
        self.set()

    def set(self, **changes) -> None:
        self.world = self.now() | changes if (self.tools / "world").exists() else self.world | changes
        (self.tools / "world").write_text(json.dumps(self.world))

    def now(self) -> dict:
        return json.loads((self.tools / "world").read_text())

    def calls(self) -> list[str]:
        log = self.tools / "calls"
        return [json.loads(line)[0] for line in log.read_text().splitlines()] if log.exists() else []

    def state(self) -> State:
        with self.files.open() as storage:
            return storage.load_state()

    def update(self, **options):
        with self.files.open() as storage:
            updater.prepare(storage, self.service)
            return updater.back_up(storage, self.service, str(self.pin), **options)

    def interrupted(self) -> None:
        """A run stopped while the service was closed and stopped, and the tag was lost."""
        with self.files.open() as storage:
            storage.save_state(State("open", image=OLD, failed=DIGEST))
            storage.create_closed_file()
        self.set(container=None, tags={CURRENT: NEW})

    def assert_old_runs(self, failed: str | None = DIGEST) -> None:
        """The earlier version runs, open, and nothing is unfinished. *failed* is None before step 5."""
        assert self.state() == State(failed=failed)
        assert (self.now()["container"], self.now()["tags"][CURRENT]) == (OLD, OLD)
        assert self.files.files() == ["broker.sqlite3"]
        assert failed or "stop" not in self.calls()

    def assert_closed(self) -> None:
        assert self.state() == State("open", image=OLD, failed=DIGEST)
        assert "closed-by-updater" in self.files.files()


@pytest.fixture
def host(tmp_path, monkeypatch) -> Host:
    return Host(tmp_path.resolve(), monkeypatch)


def test_the_steps_stop_the_closed_service_and_keep_a_backup(host) -> None:
    result = host.update()
    backup = host.files.data / "update-backup"
    db_stat = host.files.database.lstat()
    assert backup.read_text() == COPY
    assert result == updater.Exchange(
        updater.Release("0.10.0", DIGEST),
        OLD,
        NEW,
        hashlib.sha256(COPY.encode()).hexdigest(),
        backup.stat().st_ino,
        db_stat.st_uid,
        db_stat.st_gid,
    )
    assert host.state() == State("open", image=OLD, failed=DIGEST)
    assert host.now()["container"] is None
    assert host.files.files() == ["broker.sqlite3", "closed-by-updater", "update-backup"]
    assert host.calls() == [
        "rm", "container inspect", "image inspect", "cosign", "image inspect", "pull", "image inspect",
        "run ready", "run ready", "exec ready", "container inspect", "run check-config", "run check-config",
        "run in-progress", "exec ready --closed", "stop",
        "container exists", "run backup",
    ]  # fmt: skip
    arguments = {}
    for line in (host.tools / "calls").read_text().splitlines():
        key, args = json.loads(line)
        arguments.setdefault(key, args)
    helper = ["run", "--rm", "--name", "privilege-broker-updater-helper", "--pull=never", "--network=none"]
    helper += ["--cap-drop=all", "--read-only", "--log-driver=none", "--http-proxy=false"]
    command = ["--volume", f"{host.files.data}:/state", "--entrypoint", "privilege-broker-state", OLD, "backup"]
    assert arguments["run backup"] == helper + command + ["--database", "/state/broker.sqlite3"]
    assert arguments["run ready"] == helper + ["--entrypoint", "privilege-broker-state", OLD, "ready", "--help"]
    assert arguments["rm"] == ["rm", "--force", "--ignore", "--time=0", "privilege-broker-updater-helper"]
    assert arguments["pull"] == ["pull", "--quiet", f"{IMAGE}@{DIGEST}"]
    assert arguments["stop"] == ["stop", "--", "broker.service"]


# Each command of a new update: what its failure says and what stays.
COMMANDS = [
    ("rm", "helper container: podman", "untouched"),
    ("container inspect", "running release: container inspect", "untouched"),
    ("image inspect", "running release: image inspect", "untouched"),
    ("cosign", "attestation: cosign", "untouched"),
    ("pull", "pull: podman", "untouched"),
    ("run ready", "state command: podman", "untouched"),
    ("exec ready", "ready: podman", "untouched"),
    ("run check-config", "settings: podman", "untouched"),
    ("run in-progress", "in-progress: podman", "untouched"),
    ("exec ready --closed", "ready --closed: podman", "reopened"),
    ("stop", "stop: systemctl", "reopened"),
    ("run backup", "backup: podman", "reopened"),
    # Open needs this command too, so the service stays closed.
    ("container exists", "container exists: podman .*; then container exists", "closed"),
]
# The same for Open after an interrupted run.
OPEN_COMMANDS = [
    ("tag", "tag: podman", "closed"),
    ("info", "sync: podman", "closed"),
    ("sync", "sync: sync", "closed"),
    ("container exists", "container exists: podman", "closed"),
    ("start", "start: systemctl", "closed"),
    ("container inspect", "open: container inspect", "closed"),
    ("reset-failed", None, None),
    ("exec ready", "ready: podman", None),
]


def break_command(host: Host, monkeypatch, key: str, mode: str) -> None:
    host.set(fail={key: mode})
    if mode == "hang":
        for name in SECONDS:
            monkeypatch.setattr(updater, name, 2)  # Enough for the start of the other substitutes.


@pytest.mark.parametrize("mode", ["fail", "hang"])
@pytest.mark.parametrize(("key", "message", "after"), COMMANDS, ids=[case[0] for case in COMMANDS])
def test_a_failed_command_leaves_a_safe_host(host, monkeypatch, key, message, after, mode) -> None:
    break_command(host, monkeypatch, key, mode)
    expected = message.replace("podman .*;", "podman did not .*;") if mode == "hang" else message
    with pytest.raises(UpdaterError, match=expected) as refusal:
        host.update()
    assert (mode == "hang") == ("did not end in 2 seconds" in str(refusal.value))
    # The program uses only the status of a command of the service.
    if key.startswith(("exec", "run ready", "run check-config", "run in-progress")):
        assert "synthetic" not in str(refusal.value)
    if key.startswith("run "):  # A container can stay after the time limit.
        assert host.calls().count("rm") == 2
    host.set(fail={})
    if after == "closed":
        host.assert_closed()
    else:
        host.assert_old_runs(None if after == "untouched" else DIGEST)


@pytest.mark.parametrize("mode", ["fail", "hang"])
@pytest.mark.parametrize(("key", "message", "after"), OPEN_COMMANDS, ids=[case[0] for case in OPEN_COMMANDS])
def test_a_failed_command_in_open_is_repeated_by_the_next_run(host, monkeypatch, key, message, after, mode) -> None:
    host.interrupted()
    break_command(host, monkeypatch, key, mode)
    with host.files.open() as storage:
        if message is None:
            updater.prepare(storage, host.service)
        else:
            with pytest.raises(UpdaterError, match=message) as refusal:
                updater.prepare(storage, host.service)
            assert (mode == "hang") == ("did not end in 2 seconds" in str(refusal.value))
    host.set(fail={})
    if after == "closed":
        host.assert_closed()
        with host.files.open() as storage:
            assert updater.prepare(storage, host.service) == State(failed=DIGEST)
    host.assert_old_runs()


@pytest.mark.parametrize("running", [None, NEW], ids=["stopped", "another image"])
def test_open_sets_a_lost_tag_again_before_it_opens(host, running) -> None:
    host.interrupted()
    host.set(container=running)
    with host.files.open() as storage:
        updater.prepare(storage, host.service)
    host.assert_old_runs()
    calls = host.calls()
    assert calls.index("tag") < calls.index("sync") < calls.index("reset-failed") < calls.index("start")
    assert ("stop" in calls) == (running == NEW)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"unit_image": NEW}, "open: no container with the image"),
        ({"running": False}, "open: no container with the image"),
        ({"images": {NEW: ["0.10.0", DIGEST]}}, "tag: podman .* no such image"),
    ],
    ids=["the unit starts another image", "the container does not run", "the image is missing"],
)
def test_open_keeps_the_service_closed(host, change, message) -> None:
    host.interrupted()
    host.set(**change)
    with host.files.open() as storage, pytest.raises(UpdaterError, match=message):
        updater.prepare(storage, host.service)
    host.assert_closed()


def test_open_waits_for_readiness(host, monkeypatch) -> None:
    monkeypatch.setattr(updater, "_OPEN_SECONDS", 30)
    monkeypatch.setattr(updater, "_RETRY_SECONDS", 0)
    host.interrupted()
    host.set(fail={"exec ready": "once"})
    with host.files.open() as storage:
        updater.prepare(storage, host.service)
    assert host.calls().count("exec ready") == 2


def test_a_backup_command_that_does_not_end_after_its_output_is_stopped(host, monkeypatch) -> None:
    break_command(host, monkeypatch, "run backup", "hang")
    host.set(fail={"run backup": "hang after the output"})
    with pytest.raises(UpdaterError, match="backup: podman did not end"):
        host.update()
    host.set(fail={})
    host.assert_old_runs()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda host, patch: host.set(tags={CURRENT: NEW}), "current tag: the running container"),
        (lambda host, patch: host.set(images=host.world["images"] | {NEW: ["0.11.0", DIGEST]}), "its version label"),
        (lambda host, patch: patch.setattr(updater_storage.Storage, "free_bytes", lambda s: (1 << 20, 1 << 30)),
         "free space"),
        (lambda host, patch: patch.setattr(updater_storage.Storage, "free_bytes", lambda s: (1 << 30, 1000)),
         "free space"),
        (lambda host, patch: host.set(in_progress=3), "in-progress: a deadline is not over"),
    ],
    ids=["current tag", "version label", "space next to the database", "space for the state", "work in progress"],
)  # fmt: skip
def test_a_refused_update_changes_nothing(host, monkeypatch, change, message) -> None:
    change(host, monkeypatch)
    with pytest.raises(UpdaterError, match=message) as refusal:
        host.update()
    assert isinstance(refusal.value, WorkInProgress) == message.startswith("in-progress")
    assert host.state() == State()
    assert host.now()["container"] == OLD
    assert "stop" not in host.calls() and "exec ready --closed" not in host.calls()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda host, patch: host.set(copy=["x", 2 << 20]), "backup: the output is larger than"),
        (lambda host, patch: patch.setattr(updater, "write_all", full_disk), "backup: .*No space left"),
        (lambda host, patch: host.set(sticky=True), "backup: a container of the service still exists"),
        (lambda host, patch: host.set(data=str(host.tools)), "ready --closed: podman"),
        (lambda host, patch: host.set(copy=["", 0]), "backup: the copy is empty"),
    ],
    ids=["too large", "full disk", "container stays", "another directory", "empty"],
)
def test_a_failure_after_the_closing_opens_the_earlier_version(host, monkeypatch, change, message) -> None:
    change(host, monkeypatch)
    with pytest.raises(UpdaterError, match=message):
        host.update()
    host.assert_old_runs()


def full_disk(descriptor: int, content: bytes) -> None:
    raise OSError(28, "No space left on device")


@pytest.mark.parametrize("name", ["closed", "closed-by-updater"])
@pytest.mark.parametrize(
    "make", [Path.touch, lambda path: path.symlink_to("nothing"), Path.mkdir], ids=["file", "link", "directory"]
)
def test_a_service_that_is_closed_before_the_run_gets_no_update(host, name, make) -> None:
    assert set(CLOSED_FILES) == {"closed", "closed-by-updater"}
    make(host.files.data / name)
    with pytest.raises(UpdaterError, match=f"closed: {name} next to the database"):
        host.update()
    assert host.calls() == ["rm"]
    assert os.path.lexists(host.files.data / name)


@pytest.mark.parametrize(
    ("key", "failure", "expected"),
    [("run backup", {}, nullcontext()), ("exec ready --closed", {"stop": "fail"}, pytest.raises(UpdaterError))],
    ids=["in the backup", "before a failure"],
)
def test_a_service_that_a_person_closes_during_the_run_stays_closed(host, key, failure, expected) -> None:
    person = host.files.data / "closed"
    host.set(touch={key: str(person)}, fail=failure)
    with expected:
        host.update()
    host.set(touch={}, fail={})
    with pytest.raises(UpdaterError, match="closed: closed next to the database"):
        host.update()
    assert person.exists() and "closed-by-updater" not in host.files.files()
    assert host.now()["container"] == OLD


def test_a_failed_attempt_needs_retry(host) -> None:
    with host.files.open() as storage:
        storage.save_state(State(failed=DIGEST))
    with pytest.raises(UpdaterError, match="attempt: .* had its attempt"):
        host.update()
    assert "pull" not in host.calls() and "stop" not in host.calls()
    assert host.update(retry=True).image == NEW


def test_the_approved_version_needs_no_update(host) -> None:
    host.pin.write_text(f"{IMAGE}:0.9.0@{OLD_DIGEST}\n")
    assert host.update() is None
    assert "pull" not in host.calls()
    host.assert_old_runs(failed=None)


def test_a_state_that_cannot_be_read_ends_the_run_before_each_command(host) -> None:
    host.files.state.mkdir(mode=0o700)
    (host.files.state / "state.json").write_text("{")
    (host.files.data / "update-backup.tmp").write_text("incomplete")
    with pytest.raises(UpdaterError, match="state: the state file"):
        host.update()
    assert host.calls() == []
    assert (host.files.data / "update-backup.tmp").exists()


def test_an_unfinished_trial_is_left_to_the_return(host) -> None:
    trial = State("trial", previous=OLD, backup_sha256="e" * 64, backup_inode=1, failed=DIGEST)
    with host.files.open() as storage:
        storage.save_state(trial)
        storage.create_closed_file()
        assert updater.prepare(storage, host.service) == trial
        with pytest.raises(UpdaterError, match="an earlier update is not complete"):
            updater.back_up(storage, host.service, str(host.pin))
        with pytest.raises(UpdaterError, match="open: it only starts in the phase open"):
            updater.open_service(storage, host.service)
    assert host.calls() == ["rm"]


OPENED = State("open", image=OLD, failed=DIGEST)
TRIAL = State("trial", previous=OLD, backup_sha256="e" * 64, backup_inode=1, failed=DIGEST)


@pytest.mark.parametrize(
    ("written", "disk_full", "phase", "message"),
    [
        (TRIAL, False, "idle", "synthetic"),
        (OPENED, True, "open", "synthetic; then state: the disk is full"),
        (TRIAL, True, "trial", "synthetic; then open: it only"),
    ],
    ids=["the state can be written", "the disk is full", "the disk is full after trial"],
)
def test_after_a_failure_open_needs_the_phase_open_on_the_disk(
    host, monkeypatch, written, disk_full, phase, message
) -> None:
    def refuse(state: State) -> None:
        raise UpdaterError("state: the disk is full")

    with host.files.open() as storage, pytest.raises((UpdaterError, ValueError), match=message):
        storage.save_state(OPENED)
        with updater.opens_on_failure(storage, host.service, OPENED):
            storage.save_state(written)  # Step 8 writes "trial".
            if disk_full:
                monkeypatch.setattr(storage, "save_state", refuse)
            raise ValueError("synthetic")
    assert host.state().phase == phase
    assert ("start" in host.calls()) == (phase != "trial")


@pytest.mark.parametrize(
    ("unit", "container", "database"),
    [("-a", "broker", "/d/db"), ("a b", "broker", "/d/db"), ("u", "--all", "/d/db"), ("u", "broker", "/d:z/db")],
)
def test_names_that_a_program_reads_otherwise_are_refused(unit, container, database) -> None:
    with pytest.raises(UpdaterError, match="service: "):
        Service(unit, container, database)


def test_the_size_of_the_database_counts_its_wal_file(host) -> None:
    with host.files.open() as storage:
        alone = storage.database_bytes()
        (host.files.data / "broker.sqlite3-wal").write_bytes(b"x" * 1000)
        assert (alone, storage.database_bytes()) == (host.files.database.stat().st_size, alone + 1000)
        assert all(free > 0 for free in storage.free_bytes())


def test_free_space_accounts_for_backup_and_staged_restore(host, monkeypatch) -> None:
    mib = 1 << 20
    monkeypatch.setattr(updater, "_MARGIN", 16 * mib)
    monkeypatch.setattr(updater_storage.Storage, "database_bytes", lambda _: 32 * mib)
    with host.files.open() as storage:
        for free in (52 * mib, 80 * mib - 1):
            monkeypatch.setattr(storage, "free_bytes", lambda free=free: (free, 16 * mib))
            with pytest.raises(UpdaterError, match=f"free space: {80 * mib} bytes"):
                updater._require_space(storage)
        monkeypatch.setattr(storage, "free_bytes", lambda: (80 * mib, 16 * mib))
        assert updater._require_space(storage) == 48 * mib


SECRET = "synthetic-secret"
#: The command of Podman 5.4.2 for the sample Quadlet file, with a secret of a person in the unit.
QUADLET = f"""/usr/bin/podman run --name privilege-broker --cidfile=/run/privilege-broker.cid --replace --rm
--cgroups=split --pull never --network host --sdnotify=conmon -d --security-opt=no-new-privileges --cap-drop all
--read-only -v /var/lib/privilege-broker:/state -v /etc/privilege-broker/service:/config:ro
--env PVE_BROKER_DATABASE=/state/db --env PVE_BROKER_ENROLLMENT_KEY={SECRET} --env TZ=UTC
--env-file /etc/privilege-broker/broker.env {CURRENT}""".split()
SETTINGS = ["--env-file=/etc/privilege-broker/broker.env", "--volume=/var/lib/privilege-broker:/state:ro"]
SETTINGS += ["--volume=/etc/privilege-broker/service:/config:ro"]


def _made_by(*options: str) -> dict:
    return {"create": ["podman", "run", *options, CURRENT, "-v", "/not/an:/option"]}


def test_the_check_gets_the_settings_of_the_service_without_a_value_in_an_argument(host, monkeypatch) -> None:
    seen, real = {}, updater.subprocess.run

    def run(command: list[str], **more):
        seen[command[-1]] = (command, more)
        return real(command, **more)

    monkeypatch.setattr(updater.subprocess, "run", run)
    host.set(create=QUADLET, in_progress=3)
    with pytest.raises(WorkInProgress):
        host.update()
    command, more = seen["check-config"]
    options = [*SETTINGS, "--env=PVE_BROKER_DATABASE", "--env=PVE_BROKER_ENROLLMENT_KEY"]
    assert command[1:] == updater._helper(NEW, ["check-config"], options=options)
    assert more["env"]["PVE_BROKER_ENROLLMENT_KEY"] == SECRET and "TZ" not in more["env"]
    assert SECRET not in (host.tools / "calls").read_text()


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        (["-dit", "-ePVE_BROKER_A=x y", "--env=PVE_BROKER_B=-c=d"], ["--env=PVE_BROKER_A", "--env=PVE_BROKER_B"]),
        (["--env-file=/a b", "-dv", "/c:/d:ro,z"], ["--env-file=/a b", "--volume=/c:/d:ro"]),
        (["--volume=state:/state", "--secret", "key,type=env"], ["--secret=key,type=env", "--volume=state:/state:ro"]),
    ],
)
def test_each_form_of_an_option_is_read(options, expected) -> None:
    found, variables = updater._service_options(_made_by(*options)["create"])
    assert found == expected
    assert variables in ({}, {"PVE_BROKER_A": "x y", "PVE_BROKER_B": "-c=d"})


@pytest.mark.parametrize(
    "change",
    [
        {"create": None},
        {"create": ["podman", "run", "another-image"]},
        *(
            _made_by(*options)
            for options in (
                ["-u", "0"], ["--user=0"], ["--userns", "auto"], ["--env-host"], ["--mount=type=bind,src=/a,dst=/b"],
                ["-e", "PVE_BROKER_ORIGIN"], ["--env-file", "relative"], ["-v", "/a:/b:Z"], ["-v", "/a:/b:ro,U"],
                ["-v", "./a:/b"], ["-v", "/a"], ["--security-opt", "label=disable"], ["-v"],
            )
        ),
        {"check": {"--help": [2, "invalid choice"], "check-config": [1, ""]}},
    ],
    ids=str,
)  # fmt: skip
def test_settings_that_cannot_be_checked_do_not_stop_the_update(host, capsys, change) -> None:
    host.set(**change)
    assert host.update().image == NEW
    assert capsys.readouterr().out.startswith("settings: not checked, because ")


@pytest.mark.parametrize(
    ("status", "text", "message"),
    [
        (1, f"PVE_BROKER_ORIGIN is invalid: {SECRET}", "settings: the new version refuses PVE_BROKER_ORIGIN;"),
        (1, SECRET, "settings: the new version refuses them; the service still runs"),
        (125, SECRET, "settings: podman cannot use an environment file"),
        (137, SECRET, "settings: podman failed with status 137"),
    ],
)
def test_an_invalid_setting_leaves_the_service_and_the_attempt(host, capsys, status, text, message) -> None:
    host.set(check={"check-config": [status, text]})
    with pytest.raises(UpdaterError, match=message) as refusal:
        host.update()
    assert SECRET not in str(refusal.value) + "".join(capsys.readouterr())
    host.assert_old_runs(failed=None)
    host.set(check={})
    assert host.update().image == NEW  # Without --retry.

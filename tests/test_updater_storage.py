"""The files of an update, on a real file system.

As root, the database belongs to another account. As a normal user, one account
is both, so a test that needs a second owner changes a constant or is skipped.
"""

from __future__ import annotations

import dataclasses
import errno
import hashlib
import json
import os
import sqlite3
import stat
import tempfile
from contextlib import closing
from pathlib import Path

import pytest

pytest.importorskip("fcntl")

from privilege_broker import updater_storage  # noqa: E402
from privilege_broker.updater_storage import State, UpdaterError, open_storage  # noqa: E402

OLD, NEW = "a" * 64, "b" * 64
DIGEST = "sha256:" + "c" * 64
def _can_chown() -> bool:
    if os.geteuid() != 0:
        return False
    try:
        with tempfile.TemporaryDirectory() as directory:
            os.chown(directory, 65534, 65534)
            os.chown(directory, 65533, -1)
        return True
    except OSError:
        return False


CAN_CHOWN = _can_chown()
SERVICE = 65534 if CAN_CHOWN else os.geteuid()
ORIGINAL = b"database of the earlier version"
COPY = b"checked copy of the database"
OPEN = State("open", image=OLD, failed=DIGEST)
SIDECARS = [f"broker.sqlite3{suffix}" for suffix in ("-wal", "-shm", "-journal")]


class Host:
    """The state directory of the updater and the data directory of the service."""

    def __init__(self, path: Path, monkeypatch) -> None:
        path.mkdir(exist_ok=True)
        self.state = path / "state"
        self.data = path / "data"
        self.data.mkdir()
        self.database = self.data / "broker.sqlite3"
        self.database.write_bytes(ORIGINAL)
        for item in (self.data, self.database):
            os.chown(item, SERVICE, SERVICE if CAN_CHOWN else -1)
        self.database.chmod(0o600)
        monkeypatch.setattr(updater_storage, "_STATE_DIRECTORY", str(self.state))
        if not CAN_CHOWN:
            # The account of the tests owns the database, so it cannot be "root".
            monkeypatch.setattr(updater_storage, "_ROOT_UID", -1)

    def open(self):
        return open_storage(str(self.database))

    def files(self) -> list[str]:
        return sorted(path.name for path in self.data.iterdir())


@pytest.fixture
def host(tmp_path, monkeypatch) -> Host:
    return Host(tmp_path.resolve(), monkeypatch)


class Stop(BaseException):
    """The process ends."""


class Calls:
    """Stands for ``os`` and ``fcntl`` in the module: it records the changes and fails at the n-th call."""

    def __init__(self, monkeypatch, fail_at: int = 0, *, stop: bool = True) -> None:
        self.count, self.log, self.names = 0, [], {}
        self.fail_at, self.stop = fail_at, stop
        for name in ("os", "fcntl"):
            monkeypatch.setattr(updater_storage, name, _Module(self, getattr(updater_storage, name)))

    def call(self, name: str, function, args, kwargs):
        # A close always works: the kernel does it for a process that ends.
        if name not in ("close", "geteuid"):
            self.count += 1
            # After a stop, no later call has an effect.
            if self.fail_at and (self.count == self.fail_at or (self.stop and self.count > self.fail_at)):
                if self.stop:
                    raise Stop
                raise OSError(errno.ENOSPC, "synthetic")
        result = function(*args, **kwargs)
        if name == "open":
            self.names[result] = os.path.basename(args[0])
        elif name in ("fsync", "rename", "unlink", "fchown"):
            targets = args[:2] if name == "rename" else args[:1]
            self.log.append(" ".join([name, *(self.names[t] if isinstance(t, int) else t for t in targets)]))
        return result


class _Module:
    def __init__(self, calls: Calls, real) -> None:
        self._calls, self._real = calls, real

    def __getattr__(self, name: str):
        value = getattr(self._real, name)
        if not callable(value):
            return value
        return lambda *args, **kwargs: self._calls.call(name, value, args, kwargs)


def take_backup(storage, *, with_owner: bool = False) -> None:
    """The writes of an update until the phase "trial"."""
    storage.remove_temporary_files()
    storage.save_state(OPEN)
    storage.create_closed_file()
    owner = {}
    if with_owner:
        db = storage.database_status()
        owner = {"database_uid": db.st_uid, "database_gid": db.st_gid}
    sha256, inode = storage.write_backup(lambda descriptor: os.write(descriptor, COPY))
    storage.save_state(State("trial", previous=OLD, backup_sha256=sha256, backup_inode=inode, failed=DIGEST, **owner))


def corrupt_database(database: Path, outside: Path, kind: str) -> os.stat_result:
    """Replace *database* with missing, symlink, or hardlink targeting *outside*."""
    outside.write_bytes(b"of somebody else")
    outside.chmod(0o644)
    before = outside.stat()
    database.unlink()
    if kind == "symlink":
        database.symlink_to(outside)
    elif kind == "hardlink":
        os.link(outside, database)
    return before


def assert_outside_intact(outside: Path, before: os.stat_result, *, nlink: int = 1) -> None:
    after = outside.stat()
    assert outside.read_bytes() == b"of somebody else"
    assert (after.st_mode, after.st_uid, after.st_ino, after.st_nlink) == (
        before.st_mode, before.st_uid, before.st_ino, nlink,
    )


def new_version_writes(host: Host) -> None:
    host.database.write_bytes(b"data of the new version")
    for name in SIDECARS:
        if not (host.data / name).is_symlink():
            (host.data / name).write_bytes(b"of the new version")


def recover(storage) -> None:
    """What the next run does with an unfinished update."""
    storage.remove_temporary_files()
    state = storage.load_state()
    if state.phase == "trial":
        storage.restore_backup(lambda: None)
        storage.save_state(State("open", image=state.previous, failed=state.failed))
        state = storage.load_state()
    if state.phase == "open":
        storage.remove_closed_file()
        storage.save_state(State(failed=state.failed))


def exchange_and_return(host: Host) -> None:
    with host.open() as storage:
        take_backup(storage)
        new_version_writes(host)
        recover(storage)


def assert_restored(host: Host) -> None:
    assert host.database.read_bytes() in (COPY, ORIGINAL)
    status = host.database.lstat()
    assert (status.st_uid, stat.S_IMODE(status.st_mode), status.st_nlink) == (SERVICE, 0o600, 1)
    assert "closed-by-updater" not in host.files()
    assert not [name for name in host.files() if name.endswith(".tmp")]


@pytest.mark.parametrize("stop", [True, False], ids=["process ends", "call fails"])
def test_a_repeat_after_a_failure_at_each_system_call_ends_correctly(tmp_path, monkeypatch, stop) -> None:
    number, failed = 0, True
    while failed:
        number += 1
        with monkeypatch.context() as patch:
            host = Host(tmp_path.resolve() / str(number), patch)
            with patch.context() as broken:
                Calls(broken, number, stop=stop)
                try:
                    exchange_and_return(host)
                    failed = False
                except (Stop, UpdaterError):
                    pass
            with host.open() as storage:
                before = storage.load_state()
                recover(storage)
                assert storage.load_state().phase == "idle", number
            # Before the phase "trial" the new version did not run, so nothing was restored.
            if before.phase == "open" and host.database.read_bytes() != COPY:
                assert host.database.read_bytes() == ORIGINAL, number
            assert_restored(host)
    assert number > 60  # The helper reached the calls of the module.


def test_each_change_is_synced_before_the_next_one(host, monkeypatch) -> None:
    calls = Calls(monkeypatch)

    def changes(action) -> list[str]:
        calls.log.clear()
        action()
        return calls.log[:]

    def written(name: str, directory: str) -> list[str]:
        return [f"fsync {name}.tmp", f"rename {name}.tmp {name}", f"fsync {directory}"]

    loaded = ["fsync state.json", "fsync state"]
    with host.open() as storage:
        assert changes(storage.load_state) == ["fsync state"]
        assert changes(lambda: storage.save_state(OPEN)) == written("state.json", "state")
        assert changes(storage.load_state) == loaded
        assert changes(storage.create_closed_file) == written("closed-by-updater", "data")
        produce = lambda descriptor: os.write(descriptor, COPY)  # noqa: E731
        assert changes(lambda: storage.write_backup(produce)) == loaded + written("update-backup", "data")
        take_backup(storage)
        new_version_writes(host)
        removed = [f"unlink {name}" for name in SIDECARS]
        staged = ["fsync broker.sqlite3.tmp"]
        replaced = [
            "fchown broker.sqlite3.tmp",
            "fsync broker.sqlite3.tmp",
            "rename broker.sqlite3.tmp broker.sqlite3",
            "fsync data",
        ]
        expected = loaded + staged + removed + ["fsync data"] + replaced
        assert changes(lambda: storage.restore_backup(lambda: None)) == expected
        # A retry restores cleanly again from the intact update-backup.
        assert changes(lambda: storage.restore_backup(lambda: None)) == loaded + staged + ["fsync data"] + replaced
        storage.save_state(OPEN)
        assert changes(storage.remove_closed_file) == loaded + ["unlink closed-by-updater", "fsync data"]


@pytest.mark.parametrize("mask", [0o000, 0o277])
def test_the_files_are_private_and_the_database_keeps_its_owner(host, mask) -> None:
    with host.open() as storage:
        previous = os.umask(mask)
        try:
            take_backup(storage)
        finally:
            os.umask(previous)
        for path in (host.data / "update-backup", host.data / "closed-by-updater", host.state / "state.json"):
            status = path.lstat()
            assert (status.st_uid, stat.S_IMODE(status.st_mode)) == (os.geteuid(), 0o600), path.name
        before = host.database.stat()
        storage.restore_backup(lambda: None)
    after = host.database.stat()
    assert (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)) == (before.st_uid, before.st_gid, 0o600)


@pytest.mark.parametrize(
    ("place", "refusal"),
    [
        ("state", "lock:"),
        ("state/state.json", None),
        ("state/state.json.tmp", None),
        ("data", "database:"),
        ("data/broker.sqlite3", "database: it is not a regular file"),
        ("data/broker.sqlite3.tmp", None),
        ("data/update-backup", None),
        ("data/update-backup.tmp", None),
        ("data/closed-by-updater", None),
        ("data/closed-by-updater.tmp", None),
        *[(f"data/{name}", None) for name in SIDECARS],
    ],
)
def test_a_link_in_the_place_of_a_file_is_not_followed(host, tmp_path, place, refusal) -> None:
    link = tmp_path.resolve() / place
    outside = tmp_path.resolve() / "outside"
    if place in ("state", "data"):
        if link.exists():
            link.rename(outside)
        else:
            outside.mkdir()
        victim = outside / "file"
    else:
        link.parent.mkdir(exist_ok=True, mode=0o700)
        link.unlink(missing_ok=True)
        victim = outside
    victim.write_bytes(b"of somebody else")
    victim.chmod(0o644)
    link.symlink_to(outside)
    before = victim.stat()
    if refusal:
        with pytest.raises(UpdaterError, match=refusal):
            exchange_and_return(host)
    else:
        exchange_and_return(host)
        assert_restored(host)
    after = victim.stat()
    assert victim.read_bytes() == b"of somebody else"
    assert (after.st_mode, after.st_uid, after.st_ino) == (before.st_mode, before.st_uid, before.st_ino)


@pytest.mark.parametrize(
    ("change", "refusal"),
    [
        (lambda database: database.unlink(), "the file is missing"),
        (lambda database: (database.unlink(), os.mkfifo(database)), "not a regular file"),
        (lambda database: os.link(database, database.with_name("other")), "more than one hard link"),
    ],
    ids=["missing", "FIFO", "hard link"],
)
def test_an_unusable_database_is_refused(host, change, refusal) -> None:
    change(host.database)
    with pytest.raises(UpdaterError, match=f"database: .*{refusal}"), host.open():
        pass


def test_a_database_that_belongs_to_root_is_refused(host, monkeypatch) -> None:
    if CAN_CHOWN:
        os.chown(host.database, 0, 0)
    else:
        monkeypatch.setattr(updater_storage, "_ROOT_UID", os.geteuid())
    with pytest.raises(UpdaterError, match="database: it belongs to root"), host.open():
        pass


@pytest.mark.parametrize(
    ("path", "refusal"),
    [
        *[(f"DATA/{name}", "not a usable file name") for name in ("", "closed", "update-backup")],
        ("DATA/closed-by-updater.tmp", "not a usable file name"),
        ("DATA/../data/broker.sqlite3", "not an absolute path without"),
        ("broker.sqlite3", "not an absolute path without"),
    ],
)
def test_an_unusable_database_path_is_refused(host, path, refusal) -> None:
    with pytest.raises(UpdaterError, match=refusal), open_storage(path.replace("DATA", str(host.data))):
        pass


def test_only_one_run_holds_the_lock(host) -> None:
    with host.open():
        with pytest.raises(UpdaterError, match="lock: another run"), host.open():
            pass
    with host.open():
        pass


def test_a_state_directory_that_others_can_write_is_refused(host) -> None:
    host.state.mkdir()
    host.state.chmod(0o770)
    with pytest.raises(UpdaterError, match="lock: the state directory must belong to root"), host.open():
        pass


def test_old_temporary_files_are_removed(host) -> None:
    host.state.mkdir(mode=0o700)
    temporary = [
        host.state / "state.json.tmp",
        host.data / "update-backup.tmp",
        host.data / "closed-by-updater.tmp",
        host.data / "broker.sqlite3.tmp",
    ]
    for path in temporary:
        path.write_bytes(b"incomplete")
    with host.open() as storage:
        storage.remove_temporary_files()
    assert not [path for path in temporary if path.exists()]


def test_a_missing_state_file_means_idle_and_the_backup_is_not_used(host) -> None:
    with host.open() as storage:
        assert storage.load_state() == State()
        take_backup(storage)
        (host.state / "state.json").unlink()
        with pytest.raises(UpdaterError, match="only used in the phase trial"):
            storage.restore_backup(lambda: None)
    assert host.database.read_bytes() == ORIGINAL


VALID = json.dumps(dataclasses.asdict(State()) | {"database": "/data/broker.sqlite3"})


@pytest.mark.parametrize(
    "content",
    [
        "", "{", "[]", "{}", "[" * 3000, VALID + " " * 5000 + "x", VALID.replace('"idle"', '"done"'),
        VALID.replace('"idle"', "[]"), VALID.replace('"idle"', '"open"'), VALID.replace('"idle"', '"trial"'),
        VALID.replace('"failed": null', '"failed": "latest"'), VALID.replace('"image": null', '"image": 1'),
        VALID.replace('"backup_inode": null', '"backup_inode": true'), VALID.replace("{", '{"more": 1, '),
    ],
)
def test_a_state_file_with_other_content_is_refused(host, content) -> None:
    host.state.mkdir(mode=0o700)
    (host.state / "state.json").write_text(content)
    (host.state / "state.json").chmod(0o600)
    with host.open() as storage, pytest.raises(UpdaterError, match="state: the state file cannot be read"):
        storage.load_state()


def test_a_path_that_makes_the_state_file_unreadable_is_refused(host) -> None:
    with host.open() as storage:
        storage._database = "/" + "d" * 4096
        with pytest.raises(UpdaterError, match="state: the path of the database is too long"):
            storage.save_state(OPEN)
        assert not (host.state / "state.json").exists()


@pytest.mark.parametrize(
    "change",
    [
        lambda path: (path.unlink(), path.mkdir()),
        lambda path: (path.unlink(), os.mkfifo(path)),
        lambda path: (path.rename(path.with_name("other")), path.symlink_to("other")),
        lambda path: path.chmod(0o620),
        lambda path: os.link(path, path.with_name("other")),
        pytest.param(
            lambda path: os.chown(path, 65534, -1),
            marks=pytest.mark.skipif(not CAN_CHOWN, reason="needs root with mapped secondary UIDs"),
        ),
    ],
    ids=["directory", "FIFO", "link", "group write", "hard link", "owner"],
)
def test_a_state_file_that_another_account_can_control_is_refused(host, change) -> None:
    with host.open() as storage:
        storage.save_state(State())
        change(host.state / "state.json")
        with pytest.raises(UpdaterError, match="state:"):
            storage.load_state()


def another_file(backup: Path) -> None:
    """The same content in another file."""
    other = backup.with_name("other")
    other.write_bytes(COPY)
    other.replace(backup)


@pytest.mark.parametrize(
    ("change", "refusal"),
    [
        (lambda backup: backup.write_bytes(COPY[::-1]), "the backup was changed"),
        (lambda backup: backup.unlink(), "the backup is lost"),
        (another_file, "not the backup of this update"),
        (lambda backup: os.link(backup, backup.with_name("other")), "not the backup of this update"),
        (lambda backup: (backup.unlink(), os.mkfifo(backup)), "not the backup of this update"),
        pytest.param(
            lambda backup: os.chown(backup, 65533, -1),
            "not the backup of this update",
            marks=pytest.mark.skipif(not CAN_CHOWN, reason="needs root with mapped secondary UIDs"),
        ),
    ],
    ids=["changed", "deleted", "replaced", "hard link", "FIFO", "third account"],
)
def test_an_unusable_backup_leaves_the_database_and_its_files(host, change, refusal) -> None:
    with host.open() as storage:
        take_backup(storage)
        new_version_writes(host)
        change(host.data / "update-backup")
        with pytest.raises(UpdaterError, match=refusal):
            storage.restore_backup(lambda: None)
    assert host.database.read_bytes() == b"data of the new version"
    assert set(SIDECARS) <= set(host.files())


def test_a_running_container_keeps_the_database_and_its_files(host) -> None:
    def running() -> None:
        raise UpdaterError("return: a container exists")

    with host.open() as storage:
        take_backup(storage)
        new_version_writes(host)
        with pytest.raises(UpdaterError, match="a container exists"):
            storage.restore_backup(running)
    assert host.database.read_bytes() == b"data of the new version"
    assert set(SIDECARS) <= set(host.files())


def test_a_repeat_keeps_the_changes_of_the_closed_service(host) -> None:
    """Legacy fallback: if an earlier updater already renamed update-backup onto the database, repeat is a no-op."""
    def produce(descriptor: int) -> None:
        with closing(sqlite3.connect(":memory:")) as copy:
            copy.execute("CREATE TABLE rows (value)")
            os.write(descriptor, copy.serialize())

    with host.open() as storage:
        storage.save_state(OPEN)
        storage.create_closed_file()
        sha256, inode = storage.write_backup(produce)
        assert sha256 == hashlib.sha256((host.data / "update-backup").read_bytes()).hexdigest()
        storage.save_state(State("trial", previous=OLD, backup_sha256=sha256, backup_inode=inode))
        # Simulate an earlier updater that renamed update-backup onto broker.sqlite3.
        os.chown(host.data / "update-backup", SERVICE, -1)
        (host.data / "update-backup").rename(host.database)
        assert host.database.stat().st_ino == inode
        with closing(sqlite3.connect(host.database)) as service:
            service.execute("PRAGMA journal_mode=WAL")
            service.execute("INSERT INTO rows VALUES (1)")
            service.commit()
            storage.restore_backup(lambda: None)
            assert "broker.sqlite3-wal" in host.files()
            assert service.execute("SELECT value FROM rows").fetchall() == [(1,)]


@pytest.mark.parametrize("change", [Path.unlink, lambda path: (path.unlink(), path.symlink_to("nothing"))])
def test_the_backup_is_not_used_without_the_closed_file_of_the_updater(host, change) -> None:
    with host.open() as storage:
        take_backup(storage)
        new_version_writes(host)
        change(host.data / "closed-by-updater")
        assert storage.has_closed_file() is False
        with pytest.raises(UpdaterError, match="with closed-by-updater"):
            storage.restore_backup(lambda: None)
    assert host.database.read_bytes() == b"data of the new version"


def test_the_phase_protects_the_closed_file_and_the_backup(host) -> None:
    with host.open() as storage:
        take_backup(storage)
        with pytest.raises(UpdaterError, match="only removed in the phase open"):
            storage.remove_closed_file()
        with pytest.raises(UpdaterError, match="only written in the phase open"):
            storage.write_backup(lambda descriptor: os.write(descriptor, b"new"))
    assert (host.data / "update-backup").read_bytes() == COPY
    assert storage is not None and (host.data / "closed-by-updater").exists()


def disk_full(descriptor: int) -> None:
    os.write(descriptor, b"part")
    raise OSError(errno.ENOSPC, "synthetic")


@pytest.mark.parametrize(
    ("produce", "refusal"), [(disk_full, "backup: .*synthetic"), (lambda descriptor: None, "the copy is empty")]
)
def test_an_incomplete_backup_is_removed(host, produce, refusal) -> None:
    with host.open() as storage:
        storage.save_state(OPEN)
        with pytest.raises(UpdaterError, match=refusal):
            storage.write_backup(produce)
    assert host.files() == ["broker.sqlite3"]


def test_a_link_that_appears_before_the_new_file_is_not_followed(host, tmp_path, monkeypatch) -> None:
    victim = tmp_path.resolve() / "outside"
    victim.write_bytes(b"of somebody else")
    remove = updater_storage._remove

    def remove_and_link(directory: int, name: str) -> None:
        remove(directory, name)
        if name == "update-backup.tmp":
            os.symlink(victim, name, dir_fd=directory)

    monkeypatch.setattr(updater_storage, "_remove", remove_and_link)
    with host.open() as storage:
        storage.save_state(OPEN)
        with pytest.raises(UpdaterError, match="backup: .*File exists"):
            storage.write_backup(lambda descriptor: os.write(descriptor, COPY))
    assert victim.read_bytes() == b"of somebody else"


def test_a_file_that_changes_its_place_during_a_write_is_refused(host) -> None:
    def produce(descriptor: int) -> None:
        os.write(descriptor, COPY)
        another_file(host.data / "update-backup.tmp")

    with host.open() as storage:
        storage.save_state(OPEN)
        with pytest.raises(UpdaterError, match="another file is in the place of update-backup"):
            storage.write_backup(produce)


def test_a_backup_that_changes_its_place_during_a_return_is_reported(host) -> None:
    def swap() -> None:
        another_file(host.data / "broker.sqlite3.tmp")
        os.chown(host.data / "broker.sqlite3.tmp", SERVICE, -1)

    with host.open() as storage:
        take_backup(storage)
        new_version_writes(host)
        with pytest.raises(UpdaterError, match="another file is in the place of the database"):
            storage.restore_backup(swap)
    assert host.database.read_bytes() == b"data of the new version"
    assert set(SIDECARS) <= set(host.files())


def test_restore_backup_keeps_update_backup_intact_and_clears_sidecars(host) -> None:
    with host.open() as storage:
        take_backup(storage)
        state = storage.load_state()
        for _ in range(2):
            new_version_writes(host)
            storage.restore_backup(lambda: None)
            backup = host.data / "update-backup"
            assert host.database.read_bytes() == COPY
            assert backup.lstat().st_ino == state.backup_inode != host.database.lstat().st_ino
            assert hashlib.sha256(backup.read_bytes()).hexdigest() == state.backup_sha256
            assert not (set(SIDECARS) & set(host.files())) and not [n for n in host.files() if n.endswith(".tmp")]


def test_state_loads_legacy_format_and_rejects_invalid_database_ids(host) -> None:
    host.state.mkdir(mode=0o700)
    legacy = {
        "phase": "trial", "image": None, "previous": OLD, "backup_sha256": "e" * 64,
        "backup_inode": 1, "failed": DIGEST, "database": str(host.database),
    }
    state_file = host.state / "state.json"
    state_file.write_text(json.dumps(legacy))
    state_file.chmod(0o600)
    with host.open() as storage:
        loaded = storage.load_state()
        assert (loaded.phase, loaded.database_uid, loaded.database_gid) == ("trial", None, None)
    bad_cases = (
        {"database_uid": 10001}, {"database_gid": 10001}, {"database_uid": True, "database_gid": 10001},
        {"database_uid": -1, "database_gid": 10001}, {"database_uid": 10001, "database_gid": -1},
        {"database_uid": updater_storage._ROOT_UID, "database_gid": 10001},
    )
    for extra in bad_cases:
        state_file.write_text(json.dumps(legacy | extra))
        with host.open() as storage, pytest.raises(UpdaterError, match="state: the state file cannot be read"):
            storage.load_state()


@pytest.mark.parametrize("with_owner", [True, False], ids=["persisted owner", "legacy state"])
@pytest.mark.parametrize("kind", ["missing", "symlink", "hardlink"])
def test_trial_recovery_with_corrupted_database(host, tmp_path, monkeypatch, with_owner, kind) -> None:
    outside, before_db = tmp_path.resolve() / "outside", host.database.lstat()
    with host.open() as storage:
        take_backup(storage, with_owner=with_owner)
    before_outside = corrupt_database(host.database, outside, kind)
    if not with_owner:
        with pytest.raises(UpdaterError, match="database:"), host.open():
            pass
    else:
        chowned, real_fchown = [], os.fchown
        monkeypatch.setattr(
            updater_storage.os, "fchown", lambda fd, u, g: chowned.append((u, g)) or real_fchown(fd, u, g)
        )
        with host.open() as storage:
            storage.restore_backup(lambda: None)
        assert chowned == [(before_db.st_uid, before_db.st_gid)]
        restored = host.database.lstat()
        assert host.database.read_bytes() == COPY
        assert (restored.st_uid, restored.st_gid, stat.S_IMODE(restored.st_mode), restored.st_nlink) == (
            before_db.st_uid, before_db.st_gid, 0o600, 1,
        )
    assert (host.data / "update-backup").exists()
    assert_outside_intact(outside, before_outside, nlink=2 if not with_owner and kind == "hardlink" else 1)


def _refuse_private_dirs(leaf: Path, offending: Path | None = None) -> None:
    for call, prefix in (
        (lambda: updater_storage.open_consent_directory(str(leaf)), "consent: its directory must belong to root"),
        (updater_storage.check_state_directory, "lock: the state directory must belong to root"),
        (updater_storage._open_state_directory, "lock: the state directory must belong to root"),
    ):
        with pytest.raises(UpdaterError, match=prefix) as exc:
            call()
        assert str(exc.value).endswith(f"({offending})") if offending else "(" not in str(exc.value)


@pytest.mark.parametrize("mode", [0o775, 0o777])
def test_state_and_consent_directories_refuse_writable_ancestors(tmp_path, monkeypatch, mode) -> None:
    ancestor = tmp_path.resolve() / "ancestor"
    leaf = ancestor / "leaf"
    leaf.mkdir(parents=True, mode=0o700)
    ancestor.chmod(mode)
    monkeypatch.setattr(updater_storage, "_STATE_DIRECTORY", str(leaf))
    _refuse_private_dirs(leaf, ancestor)


def test_state_and_consent_directories_refuse_sticky_leaf_and_foreign_ancestor(tmp_path, monkeypatch) -> None:
    ancestor = tmp_path.resolve() / "ancestor"
    leaf = ancestor / "leaf"
    leaf.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(updater_storage, "_STATE_DIRECTORY", str(leaf))
    leaf.chmod(0o1777)
    _refuse_private_dirs(leaf)
    leaf.chmod(0o700)
    real_fstat, inode = os.fstat, ancestor.stat().st_ino
    monkeypatch.setattr(
        updater_storage.os,
        "fstat",
        lambda fd: os.stat_result((*s[:4], os.geteuid() + 1, *s[5:])) if (s := real_fstat(fd)).st_ino == inode else s,
    )
    for ancestor_mode in (0o755, 0o1777):
        ancestor.chmod(ancestor_mode)
        _refuse_private_dirs(leaf, ancestor)


def test_check_state_directory_validates_ancestors_when_leaf_absent(tmp_path, monkeypatch) -> None:
    ancestor = tmp_path.resolve() / "ancestor"
    ancestor.mkdir(mode=0o755)
    leaf = ancestor / "state"
    monkeypatch.setattr(updater_storage, "_STATE_DIRECTORY", str(leaf))
    assert updater_storage.check_state_directory() is False and not leaf.exists()
    ancestor.chmod(0o775)
    with pytest.raises(UpdaterError, match="lock: the state directory must belong to root") as exc:
        updater_storage.check_state_directory()
    assert str(exc.value).endswith(f"({ancestor})") and not leaf.exists()

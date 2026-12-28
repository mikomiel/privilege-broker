"""The files of an update: the state, the lock, ``closed-by-updater`` and the backup.

The service account owns the directory of the database and is not trusted. A
file there is only used by its name in an open directory, and a link is never
followed. A change is on the disk before its function returns, and a function
does not act on a state that an earlier run did not sync.
``updater`` has the steps that use it. It imports only the standard library.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass, fields

_STATE_DIRECTORY = "/var/lib/privilege-broker-updater"
_STATE = "state.json"
_BACKUP = "update-backup"
_CLOSED = "closed-by-updater"
_PERSON_CLOSED = "closed"  # A person creates and removes it. The updater only looks for it.
_TEMPORARY = ".tmp"
_SIDECARS = ("-wal", "-shm", "-journal")
_ROOT_UID = 0
_STATE_LIMIT = 4096
_CHUNK = 1 << 20
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# O_NONBLOCK: the open of a FIFO must not wait for a writer.
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_NEW = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

_HEX = r"[0-9a-f]{64}"
_PATTERNS = {"image": _HEX, "previous": _HEX, "backup_sha256": _HEX, "failed": f"sha256:{_HEX}"}
_REQUIRED = {"idle": (), "open": ("image",), "trial": ("previous", "backup_sha256", "backup_inode")}
_LEGACY_OMITTED = frozenset({"database_uid", "database_gid"})
_MAX_ID = 0xFFFFFFFE  # 0xFFFFFFFF is the (uid_t)-1 no-change sentinel in chown.


class UpdaterError(RuntimeError):
    """A step failed; the message names it."""


@dataclass(frozen=True)
class State:
    """The content of the state file."""

    phase: str = "idle"
    image: str | None = None  # The ID of the image that must run in the phase "open".
    previous: str | None = None  # The ID of the earlier image.
    backup_sha256: str | None = None
    backup_inode: int | None = None
    failed: str | None = None  # The last digest that was tried without success.
    database_uid: int | None = None
    database_gid: int | None = None

    def __post_init__(self) -> None:
        valid = isinstance(self.phase, str) and self.phase in _REQUIRED
        valid = valid and all(getattr(self, name) is not None for name in _REQUIRED[self.phase])
        for name, pattern in _PATTERNS.items():
            value = getattr(self, name)
            valid = valid and (value is None or (isinstance(value, str) and re.fullmatch(pattern, value) is not None))
        inode = self.backup_inode
        valid = valid and (inode is None or (type(inode) is int and inode > 0))
        uid, gid = self.database_uid, self.database_gid
        ids_valid = (uid is None and gid is None) or (
            type(uid) is int and type(gid) is int and 0 <= uid <= _MAX_ID and 0 <= gid <= _MAX_ID and uid != _ROOT_UID
        )
        if not valid or not ids_valid:
            raise ValueError("not a state of the updater")


@contextmanager
def _step(name: str) -> Iterator[None]:
    try:
        yield
    except OSError as exc:
        raise UpdaterError(f"{name}: {exc}") from exc


def _open_directory(path: str, check: Callable[[int, bool, str], None] | None = None) -> int:
    """Open a directory by its absolute path and refuse a link in each part of it."""
    parts = path.split("/")
    if not os.path.isabs(path) or ".." in parts:
        raise UpdaterError(f"directory: {path!r} is not an absolute path without '..'")
    current, seen = os.open("/", _DIRECTORY), "/"
    try:
        for part in filter(None, parts):
            if check is not None:
                check(current, False, seen)
            following = os.open(part, _DIRECTORY, dir_fd=current)
            os.close(current)
            current = following
            seen = f"/{part}" if seen == "/" else f"{seen}/{part}"
        if check is not None:
            check(current, True, seen)
    except BaseException:
        os.close(current)
        raise
    return current


def _require_private(
    directory: int, message: str, *, owner: int | None = None, leaf: bool = True, path: str = ""
) -> None:
    """Refuse a directory that another account can change, or an unsafe ancestor when *leaf* is False."""
    expected = os.geteuid() if owner is None else owner
    status = os.fstat(directory)
    bad_owner = status.st_uid != expected and (leaf or status.st_uid != 0)
    bad_mode = bool(status.st_mode & 0o022) and (leaf or not (status.st_uid == 0 and status.st_mode & stat.S_ISVTX))
    if bad_owner or bad_mode:
        raise UpdaterError(message if leaf or not path else f"{message} ({path})")


_STATE_NOT_PRIVATE = "lock: the state directory must belong to root, without group or other write access"
_CONSENT_NOT_PRIVATE = "consent: its directory must belong to root, without group or other write access"


def _open_state_directory(*, create: bool = True) -> int | None:
    """Open the state directory, creating it first if missing when *create* is true."""
    path, name = os.path.split(_STATE_DIRECTORY)
    parent = _open_directory(path, lambda fd, _, seen: _require_private(fd, _STATE_NOT_PRIVATE, leaf=False, path=seen))
    try:
        if create:
            with suppress(FileExistsError):
                os.mkdir(name, 0o700, dir_fd=parent)
            os.fsync(parent)
        try:
            directory = os.open(name, _DIRECTORY, dir_fd=parent)
        except FileNotFoundError:
            if not create:
                return None
            raise
    finally:
        os.close(parent)
    try:
        _require_private(directory, _STATE_NOT_PRIVATE)
    except UpdaterError:
        os.close(directory)
        raise
    return directory


def ensure_state_directory(*, create: bool = True) -> str | None:
    """Validate the state directory and ancestors; return its path, or None if absent with *create=False*."""
    with _step("lock"):
        if (directory := _open_state_directory(create=create)) is None:
            return None
    os.close(directory)
    return _STATE_DIRECTORY


def check_state_directory() -> bool:
    """Return False before the first run. Refuse a directory that a run would refuse, and change nothing."""
    return ensure_state_directory(create=False) is not None


def _lstat(directory: int, name: str) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _remove(directory: int, name: str) -> None:
    """Remove this name. For a link, the file that it names stays."""
    with suppress(FileNotFoundError):
        os.unlink(name, dir_fd=directory)


def _own_file(status: os.stat_result) -> bool:
    """A regular file of the account of the updater, which is root, with one name."""
    return stat.S_ISREG(status.st_mode) and status.st_uid == os.geteuid() and status.st_nlink == 1


def write_all(descriptor: int, content: bytes) -> None:
    rest = memoryview(content)
    while rest:
        rest = rest[os.write(descriptor, rest) :]


def _sha256(descriptor: int) -> str:
    os.lseek(descriptor, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while chunk := os.read(descriptor, _CHUNK):
        digest.update(chunk)
    return digest.hexdigest()


def _copy_all(source: int, target: int) -> None:
    os.lseek(source, 0, os.SEEK_SET)
    while chunk := os.read(source, _CHUNK):
        write_all(target, chunk)


def _write_file(directory: int, name: str, fill: Callable[[int], None], mode: int = 0o600) -> int:
    """Write a new file with *mode* under a temporary name, sync and rename it. Return its inode."""
    temporary = name + _TEMPORARY
    _remove(directory, temporary)
    descriptor = os.open(temporary, _NEW, 0o600, dir_fd=directory)
    try:
        os.fchmod(descriptor, mode)  # The umask does not count.
        fill(descriptor)
        os.fsync(descriptor)
        inode = os.fstat(descriptor).st_ino
        os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        renamed = _lstat(directory, name)
        if renamed is None or renamed.st_ino != inode:
            raise UpdaterError(f"write: another file is in the place of {name}")
        os.fsync(directory)
    except BaseException:
        with suppress(OSError):
            _remove(directory, temporary)
            os.fsync(directory)
        raise
    finally:
        os.close(descriptor)
    return inode


def _read_file(directory: int, name: str, message: str) -> bytes | None:
    """Return the start of a small file, or None without it. Fail with *message* if others can change it.

    What it found is then on the disk, also after a run that ended before its sync.
    """
    try:
        descriptor = os.open(name, _READ, dir_fd=directory)
    except FileNotFoundError:
        os.fsync(directory)
        return None
    try:
        status = os.fstat(descriptor)
        if not _own_file(status) or status.st_mode & 0o022:
            raise UpdaterError(message)
        content = os.read(descriptor, _STATE_LIMIT + 1)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.fsync(directory)
    return content


def open_consent_directory(parent: str, *, owner: int | None = None) -> int:
    """Open the directory of the consent file, which only root may change."""
    with _step("consent"):
        return _open_directory(
            parent,
            lambda fd, leaf, seen: _require_private(fd, _CONSENT_NOT_PRIVATE, owner=owner, leaf=leaf, path=seen),
        )


def write_consent(path: str, line: str) -> None:
    """Replace the consent file atomically. A reader finds the complete earlier or the complete new line.

    The caller holds the lock of the updater, because two approvals would use the same temporary name.
    """
    parent, name = os.path.split(path)

    def fill(descriptor: int) -> None:
        write_all(descriptor, line.encode())
        os.fchown(descriptor, os.geteuid(), os.getegid())  # The directory can give another group.

    with _step("consent"):
        directory = open_consent_directory(parent)
        try:
            _write_file(directory, name, fill, 0o644)
        finally:
            os.close(directory)


class Storage:
    """The files of one run. :func:`open_storage` creates it and holds the lock."""

    def __init__(self, state_directory: int, data_directory: int, database: str) -> None:
        self._state = state_directory
        self._data = data_directory
        self._database = database
        self._name = os.path.basename(database)

    def database_status(self) -> os.stat_result:
        """Refuse an unusable database. The updater never opens this file."""
        with _step("database"):
            status = _lstat(self._data, self._name)
        if status is None:
            raise UpdaterError("database: the file is missing")
        if not stat.S_ISREG(status.st_mode):
            raise UpdaterError("database: it is not a regular file")
        if status.st_uid == _ROOT_UID:
            raise UpdaterError("database: it belongs to root")
        if status.st_nlink != 1:
            raise UpdaterError("database: it has more than one hard link")
        return status

    def closed_files(self) -> list[str]:
        """Return the names of both closed files that exist, of any type and owner."""
        with _step("closed file"):
            return [name for name in (_PERSON_CLOSED, _CLOSED) if _lstat(self._data, name) is not None]

    def database_bytes(self) -> int:
        """Return the size of the database with its WAL file."""
        size = self.database_status().st_size
        with _step("database"):
            wal = _lstat(self._data, self._name + _SIDECARS[0])
        return size + (0 if wal is None else wal.st_size)

    def free_bytes(self) -> tuple[int, int]:
        """Return the free space next to the database and in the state directory."""
        with _step("free space"):
            data, state = os.fstatvfs(self._data), os.fstatvfs(self._state)
        return data.f_bavail * data.f_frsize, state.f_bavail * state.f_frsize

    def load_state(self) -> State:
        """Return the state. Without a file it is idle; each other problem is a failure.

        An unfinished update of another database is refused: its files are not in this directory.
        """
        state, database = _read_state(self._state)
        if state.phase != "idle" and database != self._database:
            raise UpdaterError(f"state: --database is not {database!r}, which has an unfinished update")
        return state

    def save_state(self, state: State) -> None:
        content = json.dumps(asdict(state) | {"database": self._database}, sort_keys=True).encode()
        if len(content) > _STATE_LIMIT:
            raise UpdaterError("state: the path of the database is too long")
        with _step("state"):
            _write_file(self._state, _STATE, lambda descriptor: write_all(descriptor, content))

    def remove_temporary_files(self) -> None:
        """Remove the incomplete files of an earlier run."""
        with _step("temporary files"):
            targets = ((self._state, _STATE), (self._data, _CLOSED), (self._data, _BACKUP), (self._data, self._name))
            for directory, name in targets:
                _remove(directory, name + _TEMPORARY)
                os.fsync(directory)

    def create_closed_file(self) -> None:
        with _step("closed file"):
            _write_file(self._data, _CLOSED, lambda descriptor: None)

    def has_closed_file(self) -> bool:
        """Return whether the file of the updater is there.

        A link or the file of another account does not count: somebody then
        removed the file of the updater, and the service can have been open.
        """
        with _step("closed file"):
            status = _lstat(self._data, _CLOSED)
        return status is not None and _own_file(status)

    def remove_closed_file(self) -> None:
        """Open the service. The phase "open" must be on the disk first."""
        if self.load_state().phase != "open":
            raise UpdaterError("closed file: it is only removed in the phase open")
        with _step("closed file"):
            _remove(self._data, _CLOSED)
            os.fsync(self._data)

    def write_backup(self, produce: Callable[[int], None]) -> tuple[str, int]:
        """Let *produce* write the copy into a new file and keep it next to the database.

        Return the SHA-256 and the inode number for the state. After a failure,
        no incomplete copy stays.
        """
        # In the phase "trial", the backup of this update is the only way back.
        if self.load_state().phase != "open":
            raise UpdaterError("backup: it is only written in the phase open")
        digests: list[str] = []

        def fill(descriptor: int) -> None:
            produce(descriptor)
            if not os.fstat(descriptor).st_size:
                raise UpdaterError("backup: the copy is empty")
            digests.append(_sha256(descriptor))

        with _step("backup"):
            inode = _write_file(self._data, _BACKUP, fill)
        return digests[0], inode

    def _can_recover_database(self) -> bool:
        """Return whether an active trial has persisted owner IDs and closed-by-updater for recovery."""
        with suppress(UpdaterError):
            state = self.load_state()
            return (
                state.phase == "trial"
                and state.database_uid is not None
                and state.database_gid is not None
                and self.has_closed_file()
            )
        return False

    def _target_owner(self, state: State) -> tuple[int, int]:
        if state.database_uid is not None and state.database_gid is not None:
            if state.database_uid == _ROOT_UID:
                raise UpdaterError("database: it belongs to root")
            return state.database_uid, state.database_gid
        database = self.database_status()
        return database.st_uid, database.st_gid

    def _install_backup_copy(
        self, source: int, expected_sha256: str, uid: int, gid: int, check_stopped: Callable[[], None]
    ) -> None:
        staging = self._name + _TEMPORARY
        _remove(self._data, staging)
        staged = os.open(staging, _NEW, 0o600, dir_fd=self._data)
        try:
            os.fchmod(staged, 0o600)  # The umask does not count.
            _copy_all(source, staged)
            if _sha256(staged) != expected_sha256:
                raise UpdaterError("return: the backup was changed")
            os.fsync(staged)
            staged_inode = os.fstat(staged).st_ino
            check_stopped()
            if not self.has_closed_file():
                raise UpdaterError("return: the backup is only used in the phase trial, with closed-by-updater")
            entry = _lstat(self._data, staging)
            if entry is None or entry.st_ino != staged_inode:
                raise UpdaterError("return: another file is in the place of the database")
            for suffix in _SIDECARS:
                _remove(self._data, self._name + suffix)
            os.fsync(self._data)
            os.fchown(staged, uid, gid)
            os.fchmod(staged, 0o600)
            os.fsync(staged)
            os.rename(staging, self._name, src_dir_fd=self._data, dst_dir_fd=self._data)
            if self.database_status().st_ino != staged_inode:
                raise UpdaterError("return: another file is in the place of the database")
            os.fsync(self._data)
        except BaseException:
            with suppress(OSError):
                _remove(self._data, staging)
                os.fsync(self._data)
            raise
        finally:
            os.close(staged)

    def restore_backup(self, check_stopped: Callable[[], None]) -> None:
        """Put a verified copy of the backup in the place of the database, keeping the backup intact.

        The caller stopped the service before. *check_stopped* raises if a
        container of the service exists.
        """
        state = self.load_state()
        if state.phase != "trial" or not self.has_closed_file():
            raise UpdaterError("return: the backup is only used in the phase trial, with closed-by-updater")
        with _step("return"):
            uid, gid = self._target_owner(state)
            try:
                descriptor = os.open(_BACKUP, _READ, dir_fd=self._data)
            except FileNotFoundError:
                # Legacy fallback: an earlier updater renamed update-backup onto the database.
                with suppress(UpdaterError):
                    if self.database_status().st_ino == state.backup_inode:
                        os.fsync(self._data)
                        return
                raise UpdaterError("return: the backup is lost") from None
            try:
                status = os.fstat(descriptor)
                # An earlier updater can have stopped after giving the backup to the owner of the database.
                if (
                    not stat.S_ISREG(status.st_mode)
                    or status.st_nlink != 1
                    or status.st_ino != state.backup_inode
                    or status.st_uid not in (os.geteuid(), uid)
                ):
                    raise UpdaterError(f"return: {_BACKUP} is not the backup of this update")
                if _sha256(descriptor) != state.backup_sha256:
                    raise UpdaterError("return: the backup was changed")
                self._install_backup_copy(descriptor, state.backup_sha256, uid, gid, check_stopped)
            finally:
                os.close(descriptor)


def _read_state(directory: int) -> tuple[State, str | None]:
    """Return the state and the path of its database. Without a file it is idle."""
    with _step("state"):
        content = _read_file(directory, _STATE, "state: the state file is not a file that only root can change")
    if content is None:
        return State(), None
    try:
        values = json.loads(content)
        names = {field.name for field in fields(State)} | {"database"}
        keys = set(values) if isinstance(values, dict) else set()
        if (
            len(content) > _STATE_LIMIT
            or not isinstance(values, dict)
            or not (names - _LEGACY_OMITTED <= keys <= names)
            or (keys & _LEGACY_OMITTED) not in (set(), _LEGACY_OMITTED)
        ):
            raise ValueError
        database = values.pop("database")
        return State(**values), database
    except (ValueError, RecursionError):
        raise UpdaterError("state: the state file cannot be read") from None


def _require_usable_name(name: str) -> None:
    # Another name of the updater must not be the name of the database.
    if name in ("", ".", "..", _PERSON_CLOSED) or name.startswith((_BACKUP, _CLOSED)):
        raise UpdaterError(f"database: {name!r} is not a usable file name")


@contextmanager
def read_storage(database: str) -> Iterator[Storage]:
    """Open the directories for checks that only read: without the lock, and nothing is created.

    Before the first run, the parent of the state directory stands for it, which has the same free space.
    """
    directory, name = os.path.split(database)
    _require_usable_name(name)
    state = _STATE_DIRECTORY
    if not os.path.isdir(state) or os.path.islink(state):
        state = os.path.dirname(state)
    descriptors: list[int] = []
    try:
        with _step("database"):
            descriptors.append(_open_directory(state))
            descriptors.append(_open_directory(directory))
        yield Storage(*descriptors, database)
    finally:
        for descriptor in descriptors:
            os.close(descriptor)


def _lock_state_directory(directory: int) -> None:
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise UpdaterError("lock: another run of the updater is active") from None


@contextmanager
def no_open_update() -> Iterator[None]:
    """Hold the lock of the updater, and fail if an update of the service is not complete.

    A host without the state directory never had an update. Nothing is created there.
    """
    if not check_state_directory():
        yield
        return
    with _step("lock"):
        directory = _open_state_directory()
    try:
        with _step("lock"):
            _lock_state_directory(directory)
        if _read_state(directory)[0].phase != "idle":
            raise UpdaterError("state: an update of the service is not complete; first start the unit of the updater")
        yield
    finally:
        os.close(directory)


@contextmanager
def open_storage(database: str) -> Iterator[Storage]:
    """Take the lock of the updater and open the directory of *database*."""
    directory, name = os.path.split(database)
    _require_usable_name(name)
    descriptors: list[int] = []
    try:
        with _step("lock"):
            descriptors.append(_open_state_directory())
            _lock_state_directory(descriptors[0])
        with _step("database"):
            descriptors.append(_open_directory(directory))
        storage = Storage(*descriptors, database)
        try:
            storage.database_status()
        except UpdaterError:
            if not storage._can_recover_database():
                raise
        yield storage
    finally:
        for descriptor in descriptors:
            os.close(descriptor)

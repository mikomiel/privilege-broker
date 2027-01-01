"""One directory for each installed version of the components.

::

    BASE/X.Y.Z   one Python environment, with the MCP server in bin/ if it is wanted
    LINK         a link to the current one

A version is built at its final path and never moved, because its programs contain that
path. It counts as installed only with the empty file ``complete``, which is written after
all other content is on the disk and removed before any of it. This module never changes the link.

It imports only the standard library.
"""

from __future__ import annotations

import fcntl
import importlib.util
import os
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from . import updater, updater_files, updater_storage
from .updater_storage import UpdaterError, write_all

_COMPLETE = "complete"
_PYTHONS = ((3, 11), (3, 12), (3, 13), (3, 14))  # The release has wheels only for these.
_GROWTH = 4  # An environment has less than this many times the size of the release files.
_MARGIN = 64 << 20  # Also for pip, which comes from Python and not from the release.


class NoVersionDirectories(UpdaterError):
    """A real directory is at the path of the link: an installation without this layout."""


class Versions:
    """The versions below one base. :func:`open_versions` creates it and holds the lock."""

    def __init__(self, base: str, link: str, directory: int, created: bool = False) -> None:
        self.created = created  # The base is new.
        self._base = base
        self._link = link
        self._directory = directory

    def installed(self) -> list[str]:
        """Return the complete versions, the oldest first."""
        with updater_storage._step("versions"):
            return sorted(filter(self._is_complete, self._names()), key=updater._order)

    def current(self) -> str | None:
        """Return the version that the link names, or None without a link."""
        target = _read_link(self._link)
        if target is None:
            return None
        base, version = os.path.split(os.path.join(os.path.dirname(self._link), target))
        if base != self._base or version not in self.installed():
            raise UpdaterError(f"link: {self._link} does not name a complete version in {self._base}")
        return version

    def build(self, version: str, files: Path, *, mcp_server: bool = False, only_package: bool = False) -> str:
        """Install *version* from the directory of ``updater_files.fetch`` and return its path.

        With *only_package*, it installs the single wheel without dependencies: the updater has none.
        A complete version is used again, and gets only an MCP server that it does not have. This one
        must pass its check before, because the version counts as installed all the time.
        A new one is private while it is built, so no other account can open one of its files.
        After a failure, the incomplete directory stays until the next call for any version.
        """
        if re.fullmatch(updater._VERSION, version) is None:
            raise UpdaterError("build: the version is not X.Y.Z")
        self.current()  # It refuses an incomplete current version, which would be removed here.
        path = f"{self._base}/{version}"
        with updater_storage._step("build"), _public_files():
            for name in self._names():
                if not self._is_complete(name):
                    self._remove(name)
            new = version not in self.installed()
            if new:
                python = _interpreter()
                self._require_space(files)
                os.mkdir(version, 0o700, dir_fd=self._directory)
                self._run("environment", python, "-m", "venv", path)
                wheels = files if only_package else files / "wheels"
                pip = ["-m", "pip", "--isolated", "install", "--no-index", "--find-links", str(wheels)]
                pip += ["--no-deps"] if only_package else []
                pip += ["--only-binary=:all:", "--no-cache-dir", f"privilege-broker=={version}"]
                self._run("installation", f"{path}/bin/python", *pip)
            program = f"{path}/bin/{updater_files._PROGRAM}"
            if mcp_server and new:
                _add_mcp_server(program, files)
            self._require_version(f"{path}/bin/privilege-broker-updater", version)
            if mcp_server and not os.path.lexists(program):
                unchecked = f"{program}.unchecked"  # A run that is killed can leave it, and nothing starts it.
                try:
                    _add_mcp_server(unchecked, files)
                    self._require_version(unchecked, version)
                    os.rename(unchecked, program)
                    updater._tool("sync", "sync", ["-f", "--", path], updater._COMMAND_SECONDS)
                finally:
                    Path(unchecked).unlink(missing_ok=True)
            elif mcp_server:
                self._require_version(program, version)
            if new:
                # venv copies its scripts with their mode on the host, and the umask does not change that.
                # chmod -R does not follow a link that it finds below the path.
                updater._tool("permissions", "chmod", ["-R", "go-w", "--", path], updater._COMMAND_SECONDS)
                with _opened(version, self._directory) as directory:
                    os.fchmod(directory, 0o755)  # Only now can other accounts reach the files.
                    # The whole file system: pip syncs nothing, and the new names in the base also count.
                    updater._tool("sync", "sync", ["-f", "--", path], updater._COMMAND_SECONDS)
                    updater_storage._write_file(directory, _COMPLETE, lambda descriptor: None)
        return path

    def keep_only(self, versions: Collection[str]) -> None:
        """Remove each version that is not in *versions*, which must have the current one."""
        current = self.current()
        named = bool(versions) and set(versions) <= set(self.installed())
        if not named or (current is not None and current not in versions):
            raise UpdaterError("removal: the versions to keep must be complete and have the current one")
        with updater_storage._step("removal"):
            for name in self._names():
                if name not in versions:
                    self._remove(name)

    def _names(self) -> list[str]:
        return [name for name in os.listdir(self._directory) if re.fullmatch(updater._VERSION, name)]

    def _is_complete(self, name: str) -> bool:
        try:
            with _opened(name, self._directory) as directory:
                status = updater_storage._lstat(directory, _COMPLETE)
        except NotADirectoryError:  # Also for a link.
            return False
        return status is not None and updater_storage._own_file(status)

    def _remove(self, name: str) -> None:
        """Remove a directory. A link or a file with this name is an error and stays."""
        with _opened(name, self._directory) as directory:
            updater_storage._remove(directory, _COMPLETE)
            os.fsync(directory)  # An interrupted removal must not leave a complete version.
        shutil.rmtree(name, dir_fd=self._directory)

    def _require_space(self, files: Path) -> None:
        wanted = ("wheels/*", "*.whl", updater_files._PROGRAM)
        size = sum(path.stat().st_size for name in wanted for path in files.glob(name))
        space = os.fstatvfs(self._directory)
        needed = _GROWTH * size + _MARGIN
        if space.f_bavail * space.f_frsize < needed:
            raise UpdaterError(f"free space: {self._base} needs {needed >> 20} MiB")

    def _require_version(self, program: str, version: str) -> None:
        """Fail unless *program* starts and says that it has *version*."""
        # Status 2: a release without --version does not know the argument.
        result = self._program("version", program, ["--version"], statuses=(0, 2))
        if result.returncode or result.stdout != f"{version}\n".encode():
            raise UpdaterError(
                f"version: {program} does not answer --version with {version}; "
                "it is from another release, or from one that is too old to have --version"
            )

    def _run(self, step: str, python: str, *arguments: str) -> None:
        """Run Python without the settings of the host."""
        self._program(step, python, ["-I", *arguments])

    def _program(self, step: str, program: str, arguments: list[str], statuses=(0,)) -> subprocess.CompletedProcess:
        """Run a program with a clean environment. The lock stays until it ends."""
        # With this value, pip reads no configuration file at all. --isolated permits that of the host.
        variables = {"PIP_CONFIG_FILE": os.devnull}
        seconds, lock = updater._COMMAND_SECONDS, (self._directory,)
        return updater._tool(
            step, program, arguments, seconds, statuses=statuses, variables=variables, inherited=lock
        )


@contextmanager
def open_versions(base: str, link: str) -> Iterator[Versions]:
    """Take the lock of *base*, which is created if it is missing. Its parent must exist."""
    _require_public("versions", os.path.dirname(link), stat.S_ISDIR)
    _read_link(link)  # An installation without this layout is refused before any change.
    _require_public("versions", os.path.dirname(base), stat.S_ISDIR)
    created = False
    with updater_storage._step("versions"), _public_files(), suppress(FileExistsError):
        os.mkdir(base, 0o755)
        created = True
    _require_public("versions", base, stat.S_ISDIR)
    with locked(base) as directory:
        yield Versions(base, link, directory, created)


@contextmanager
def locked(base: str) -> Iterator[int]:
    """Open the directory *base* and hold its lock."""
    with updater_storage._step("versions"):
        directory = updater_storage._open_directory(base)
    try:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise UpdaterError(f"lock: another run, or a program that it started, uses {base}") from None
        with updater_storage._step("versions"):
            # A failed run can have removed its empty directory after it was opened here.
            if not os.path.samefile(directory, base):
                raise UpdaterError(f"lock: another run replaced {base}; try again")
        yield directory
    finally:
        os.close(directory)


def _read_link(link: str) -> str | None:
    with updater_storage._step("link"):
        try:
            return os.readlink(link)
        except FileNotFoundError:
            return None
        except OSError:
            if os.path.isdir(link):
                raise NoVersionDirectories(f"link: {link} is a directory and not a link to a version") from None
            raise


def _interpreter() -> str:
    """Return the Python of the host with which the updater runs.

    ``sys.executable`` is in the environment of the updater, which a later update removes.
    """
    version = sys.version_info[:2]
    name = "python{}.{}".format(*version)
    if version not in _PYTHONS:
        raise UpdaterError(f"python: the updater runs with {name}, but a release supports only 3.11 to 3.14")
    path = os.path.realpath(f"{sys.base_prefix}/bin/{name}")
    _require_public("python", path, stat.S_ISREG)
    if importlib.util.find_spec("ensurepip") is None:
        raise UpdaterError(f"python: {path} has no ensurepip; Debian has it in the package {name}-venv")
    return path


def _require_public(step: str, path: str, expected: Callable[[int], bool]) -> None:
    """Only root can change the path, and the accounts of the components can reach and run it."""
    updater_files._require_only_root(step, path, expected)
    for part in [*reversed(Path(path).parents), Path(path)]:
        if not updater_files._status(part).st_mode & 0o001:
            raise UpdaterError(f"{step}: other accounts cannot use {part}")


def _add_mcp_server(program: str, files: Path) -> None:
    def fill(descriptor: int) -> None:
        write_all(descriptor, (files / updater_files._PROGRAM).read_bytes())
        os.fchmod(descriptor, 0o755)

    directory, name = os.path.split(program)
    descriptor = updater_storage._open_directory(directory)
    try:
        updater_storage._write_file(descriptor, name, fill)
    finally:
        os.close(descriptor)


@contextmanager
def _opened(name: str, parent: int) -> Iterator[int]:
    directory = os.open(name, updater_storage._DIRECTORY, dir_fd=parent)
    try:
        yield directory
    finally:
        os.close(directory)


@contextmanager
def _public_files() -> Iterator[None]:
    """Other accounts can read new files, but not write them, with each umask of the caller."""
    previous = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(previous)

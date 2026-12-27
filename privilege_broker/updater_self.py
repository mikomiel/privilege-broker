"""The command ``self-upgrade``: another version of the updater itself.

The layout is that of the components, below another base. The installed updater verifies
and builds the new version, which must print its version. Only then the link changes, in one
atomic step, and after that the older versions are removed. So the link always names a complete
version. The record ``self-upgrade.json`` next to the version directories exists from before the
build until the removal is complete. A run that finds it calls :func:`_reconcile` before it does
anything else, so ``--return`` always finds the version that was the way back, and never one that
was not current. The units start the program through the link, and a program that runs keeps
its own files.

It imports only the standard library.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from . import updater, updater_components, updater_exchange, updater_files, updater_storage
from .updater_storage import UpdaterError
from .updater_versions import NoVersionDirectories, Versions, locked, open_versions

_BASE = "/usr/local/lib/privilege-broker-updater-releases"
_LINK = "/usr/local/lib/privilege-broker-updater"
_RECORD = "self-upgrade.json"
_FIRST_USE = '"First use of self-upgrade" in docs/updater.md'
_BY_HAND = '"Change the version of the updater by hand" in docs/updater.md'


@dataclass(frozen=True)
class _Record:
    """The content of the record. The next run can be of another version, so its form must not change."""

    earlier: str
    new: str
    installed: bool  # The new version was installed before this run.

    def __post_init__(self) -> None:
        updater_exchange.Record(self.earlier, self.new, None, False)  # It checks the versions.
        if type(self.installed) is not bool:
            raise ValueError("not a record of self-upgrade")


def self_upgrade(version: str | None, source: str | None) -> int:
    """Make *version* current, or without it the one other installed version. Return 0 when it is.

    *source* is a directory with the copied files, for a host without a network.
    """
    returns = version is None
    command = "self-upgrade --return" if returns else "self-upgrade"
    updater._require_person(command)
    if returns and source is not None:
        raise UpdaterError(f"{command}: it uses an installed version, so it takes no --from")
    if not returns and re.fullmatch(updater._VERSION, version) is None:
        raise UpdaterError(f"{command}: it needs a version X.Y.Z")
    with _open() as versions, _no_other_run():
        with updater_exchange._names_current(versions, f"an earlier self-upgrade is not complete; read {_BY_HAND}"):
            if _reconcile(versions):
                updater._report("An earlier self-upgrade did not complete. This run first put the versions in order.")
        seen = current, others = _look(versions)
    if returns:
        version = updater_components._only_other(command, current, others, _BY_HAND)
    elif updater._order(version) < updater._order(current):
        reason = f"{version} is older than {current}, which is current; nothing was changed"
        raise UpdaterError(f"version: {reason}. The option --return goes to the other installed version")
    elif version == current:
        print(f"{version} of the updater is current already. Nothing was changed.")
        return 0
    source = source if source is None else os.path.abspath(source)
    origin = "GitHub" if source is None else f"the directory {source!r}, without a network"
    print(f"\nCurrent version of the updater: {current}")
    if returns:
        print(f"Return to:                      {version}, which is installed")
    else:
        print(f"New version of the updater:     {version}\nFiles from:                     {origin}")
        print(f"Release notes:                  {updater._NOTES}{version}")
    print("The service and the components keep their versions.\n")
    if not updater._confirm(f"{'Return to' if returns else 'Install'} {version} of the updater?"):
        raise UpdaterError(f"{command}: no consent, so nothing was changed; the current version is {current}")
    unchanged = "the service and the components were not changed"
    with _open() as versions, updater_exchange._names_current(versions, unchanged):
        if _look(versions) != seen:
            raise UpdaterError(f"{command}: the installed versions changed during the question; run it again")
        rest = "."
        try:
            if returns:
                versions._require_version(f"{_BASE}/{version}/bin/privilege-broker-updater", version)
            else:
                updater_exchange._write_record(versions, _Record(current, version, version in others), _RECORD)
                updater_components._build(versions, version, [updater_files.PACKAGE], source)
            # Not before the download: a run of the timer would fail.
            with _no_other_run():
                if unsynced := updater_exchange._set_link(versions, version):
                    raise UpdaterError(unsynced)
                try:
                    _reconcile(versions)
                except (UpdaterError, KeyboardInterrupt) as exc:  # The new version is current already.
                    rest = f".\nOlder versions were not removed; the next self-upgrade does it: {_text(exc)}"
        except (UpdaterError, KeyboardInterrupt) as failure:
            try:
                if versions.current() == current:  # If not, the next run removes the older versions, with all locks.
                    _reconcile(versions)
            except (UpdaterError, KeyboardInterrupt) as second:
                raise UpdaterError(f"{_text(failure)}.\n{version} was not removed: {_text(second)}") from failure
            raise
    updater._report(f"{version} of the updater is current. The next run uses it, also that of the timer{rest}")
    return 0


def _text(failure: BaseException) -> str:
    return str(failure) or "interrupted"


def _reconcile(versions: Versions) -> bool:
    """Complete or undo the change that the record names, then remove the record. Return whether there was one.

    The link says if the change happened. If a person changed the link or removed the earlier
    version, the record does not fit: each version stays. After a failure, the record stays.
    """
    record = updater_exchange._read_record(versions, _RECORD, _Record)
    current = versions.current()
    if record is None or current is None:
        return False
    keep = installed = versions.installed()
    if current == record.new and record.earlier in installed:
        # After a crash, an old link would look like a change that did not happen.
        if unsynced := updater_exchange._set_link(versions, current):
            raise UpdaterError(unsynced)
        keep = [record.earlier, record.new]
    elif current == record.earlier and not record.installed:
        keep = [name for name in installed if name != record.new]
    try:
        versions.keep_only(keep)
    except UpdaterError as exc:
        if set(versions.installed()) != set(keep):
            raise
        # Not a reason to refuse a return: such a directory is not a version.
        updater._report(f"Files of a removed version stay, and the next build removes them: {exc}")
    updater_exchange._remove_record(versions, _RECORD)
    return True


@contextmanager
def _open() -> Iterator[Versions]:
    try:
        with open_versions(_BASE, _LINK) as versions:
            yield versions
    except NoVersionDirectories as exc:
        raise UpdaterError(f"{exc}. Nothing was changed. For the first use, read {_FIRST_USE}") from None


def _look(versions: Versions) -> tuple[str, tuple[str, ...]]:
    """Return the current version and the others."""
    current = versions.current()
    if current is None:
        raise UpdaterError(f"link: {_LINK} is missing, so no version is current; read {_FIRST_USE}")
    return current, tuple(name for name in versions.installed() if name != current)


@contextmanager
def _no_other_run() -> Iterator[None]:
    """Fail while an update of the service or of the components runs, or that of the service is not complete.

    It keeps both locks, so none of them starts while the link changes and old versions are removed.
    """
    with updater_storage.no_open_update():
        if not os.path.lexists(updater_components._BASE):
            yield
            return
        with locked(updater_components._BASE):
            yield

"""The command ``self-upgrade``: another version of the updater itself.

The layout is that of the components, below another base. The installed updater verifies
and builds the new version, which must print its version. Only then the link changes, in one
atomic step, and after that the older versions are removed. So the link always names a complete
version. The record ``self-upgrade.json`` next to the version directories exists from before the
build until the removal is complete. A run that finds it calls ``updater_exchange.reconcile``
before it does anything else, so ``--return`` always finds the version that was the way back, and
never one that was not current. The units start the program through the link, and a program that runs keeps
its own files.

It imports only the standard library.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from contextlib import contextmanager

from . import updater, updater_components, updater_exchange, updater_files, updater_storage
from .updater_storage import UpdaterError
from .updater_versions import NoVersionDirectories, Versions, locked, open_versions

_BASE = "/usr/local/lib/privilege-broker-updater-releases"
_LINK = "/usr/local/lib/privilege-broker-updater"
_RECORD = "self-upgrade.json"
_FIRST_USE = '"First use of self-upgrade" in docs/updater.md'
_BY_HAND = '"Change the version of the updater by hand" in docs/updater.md'


def self_upgrade(version: str | None, source: str | None, *, github_token_file: str | None = None) -> int:
    """Make *version* current, or without it the one other installed version. Return 0 when it is.

    *source* is a directory with the copied files, for a host without a network.
    """
    returns = version is None
    command = "self-upgrade --return" if returns else "self-upgrade"
    updater._require_person(command)
    if returns and source is not None:
        raise UpdaterError(f"{command}: it uses an installed version, so it takes no --from")
    if returns and github_token_file is not None:
        raise UpdaterError(f"{command}: it uses an installed version, so it takes no --github-token-file")
    if source is not None and github_token_file is not None:
        raise UpdaterError(f"{command}: --github-token-file cannot be used with --from")
    if not returns and re.fullmatch(updater._VERSION, version) is None:
        raise UpdaterError(f"{command}: it needs a version X.Y.Z")
    token = None if github_token_file is None else updater_files._read_github_token(github_token_file)
    with updater._redacted_secret(token):
        with _open() as versions, _no_other_run():
            with updater_exchange._names_current(
                versions, f"an earlier self-upgrade is not complete; read {_BY_HAND}"
            ):
                if updater_exchange.reconcile(versions, _RECORD):
                    updater._report(
                        "An earlier self-upgrade did not complete. This run first put the versions in order."
                    )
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
                    change = updater_exchange.Change(current, version, version in others)
                    updater_exchange._write_record(versions, change, _RECORD)
                    if token is None:
                        updater_components._build(versions, version, [updater_files.PACKAGE], source)
                    else:
                        updater_components._build(
                            versions, version, [updater_files.PACKAGE], source, github_token=token
                        )
                # Not before the download: a run of the timer would fail.
                with _no_other_run():
                    if unsynced := updater_exchange._set_link(versions, version):
                        raise UpdaterError(unsynced)
                    try:
                        updater_exchange.reconcile(versions, _RECORD)
                    except (UpdaterError, KeyboardInterrupt) as exc:  # The new version is current already.
                        rest = f".\nOlder versions were not removed; the next self-upgrade does it: {_text(exc)}"
            except (UpdaterError, KeyboardInterrupt) as failure:
                try:
                    if versions.current() == current:  # If not, the next run removes older versions with all locks.
                        updater_exchange.reconcile(versions, _RECORD)
                except (UpdaterError, KeyboardInterrupt) as second:
                    raise UpdaterError(f"{_text(failure)}.\n{version} was not removed: {_text(second)}") from failure
                raise
        updater._report(f"{version} of the updater is current. The next run uses it, also that of the timer{rest}")
    return 0


def _text(failure: BaseException) -> str:
    return str(failure) or "interrupted"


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

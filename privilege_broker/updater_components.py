"""The command ``upgrade``: another version of the components on this host.

A person confirms the change. Then the updater looks at the host again, gets and builds the
new version, and lets it check the settings of the worker. Only then ``updater_exchange``
stops something. A run that finds an exchange that is not complete goes back, does nothing
else and fails, so the person decides again.

It imports only the standard library.
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from . import updater, updater_exchange, updater_files
from .updater_storage import UpdaterError
from .updater_versions import NoVersionDirectories, Versions, open_versions

_BASE = "/usr/local/lib/privilege-broker-releases"
_LINK = "/usr/local/lib/privilege-broker"
_UNIT = "privilege-broker-worker.service"
_WORKER = "privilege-broker-worker"
_ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}
_CHECK_SECONDS = 60
# The check repeats the account and the environment files of the unit. With one of the others, its result
# could be wrong, and an inline value would also be in a second unit.
_REPEATED = ("User", "Group", "SupplementaryGroups")
_NOT_REPEATED = ("Environment", "PassEnvironment", "UnsetEnvironment", "DynamicUser", "PAMName", "AmbientCapabilities")
_NOT_REPEATED += ("RootDirectory", "RootImage", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem")


@dataclass(frozen=True)
class _Host:
    """What the person decides about. It must be the same after the question."""

    current: str | None
    mcp_server: bool  # The current version has it.
    keeps_mcp_server: bool  # An installed version has it, for example the one before a return.
    ran: bool | None  # None without a worker.
    options: tuple[str, ...]  # They give the check the account and the settings of the worker.
    unchecked: str | None  # Why no check runs.


def upgrade(version: str, unit: str | None, with_mcp_server: bool) -> int:
    """Install *version*, make it current and keep the earlier one. Return 0 when it is current."""
    updater._require_person("upgrade")
    if re.fullmatch(updater._VERSION, version) is None:
        raise UpdaterError("upgrade: it needs a version X.Y.Z")
    with _open(unit) as versions:
        host = _look(versions, unit)
    current, name = host.current, unit or _UNIT
    if current is not None and updater._order(version) < updater._order(current):
        raise UpdaterError(f"version: {version} is older than {current}, which is current; nothing was changed")
    if version == current:
        if with_mcp_server and not host.mcp_server:
            raise UpdaterError(f"upgrade: {version} is current without an MCP server; only a newer version can add it")
        print(f"{version} is current already. Nothing was changed, and the worker was not checked.")
        return 0
    if current is None and host.ran:
        raise UpdaterError(f"worker: stop {name} first, because there is no version to go back to")
    mcp_server = with_mcp_server or host.keeps_mcp_server
    _ask(host, version, name, mcp_server)
    with _open(unit) as versions, _removes_failed(versions, version):
        if _look(versions, unit) != host:
            raise UpdaterError("upgrade: the version or the worker changed during the question; run the command again")
        updater._report(f"Download and check of {version}. Nothing stops before they pass.")
        with updater_exchange._names_current(versions, "nothing was stopped"):
            _build(versions, version, mcp_server)
            if host.unchecked is None:
                _check(versions, version, name, host.options)
        stops = f"{name} stops now. It first completes its operation, so this can take minutes."
        try:
            result = updater_exchange.exchange(
                versions, version, name, current=current, ran=host.ran, before_stop=lambda: updater._report(stops)
            )
        except UpdaterError as exc:
            raise UpdaterError(f"the update to {version} failed: {exc}") from exc
        try:
            versions.keep_only([version, current] if current else [version])
        except (UpdaterError, KeyboardInterrupt) as exc:  # The new version is accepted already.
            result += f".\nOlder versions were not removed: {str(exc) or 'interrupted'}"
    updater._report(f"{result}.\nThe bridge uses {version} from its next call.")
    if mcp_server:
        updater._report("A running MCP server keeps its version until its client starts it again.")
    return 0


@contextmanager
def _open(unit: str | None) -> Iterator[Versions]:
    try:
        with open_versions(_BASE, _LINK) as versions:
            yield versions
    except NoVersionDirectories as exc:
        name = unit or _UNIT
        condition = f'only if "systemctl is-active {name}" says "active" or "activating" before them'
        raise UpdaterError(
            f"{exc}. Nothing was changed. For the first use, read docs/component-updates.md, and then\n"
            f"(run the systemctl lines {condition}):\n"
            f"  systemctl stop {name}\n  mv {_LINK} {_LINK}-before\n"
            f"  run this command again\n  systemctl start {name}"
        ) from None


@contextmanager
def _removes_failed(versions: Versions, version: str) -> Iterator[None]:
    """After a failure, remove *version* if this run built it: a return must not find it.

    It stays while it is current, while an exchange is not complete, and as the only version.
    """
    before = versions.installed()
    try:
        yield
    except (UpdaterError, KeyboardInterrupt) as failure:
        text = str(failure) or "interrupted"
        try:
            installed = versions.installed()
            others = [name for name in installed if name != version]
            unused = versions.current() != version and updater_exchange._read_record(versions) is None
            if others and unused and version in installed and version not in before:
                versions.keep_only(others)
        except (UpdaterError, KeyboardInterrupt) as second:
            if (reason := str(second) or "interrupted") not in text:
                raise UpdaterError(f"{text}.\n{version} was not removed: {reason}") from failure
        raise


def _look(versions: Versions, unit: str | None) -> _Host:
    """Look at the host. If an earlier exchange is not complete, go back and fail."""
    if (result := updater_exchange.go_back(versions)) is not None:
        reason = f"an earlier run did not complete its exchange, so this run only went back: {result}"
        raise UpdaterError(f"exchange: {reason}. To continue, run the command again")
    options, unchecked = (), f"this host has no {_UNIT}"
    with updater_exchange._names_current(versions, "nothing was changed"):
        current = versions.current()
        ran = updater_exchange._worker_runs(versions, unit or _UNIT)
        if ran is not None:
            options, unchecked = _check_options(versions, unit or _UNIT)
        elif unit is not None:  # After a wrong name, the worker would continue with its version.
            raise UpdaterError(f"worker: there is no unit {unit}")
        program = f"bin/{updater_files._PROGRAM}"
        having = [name for name in versions.installed() if os.path.lexists(f"{_BASE}/{name}/{program}")]
    return _Host(current, current in having, bool(having), ran, options, unchecked)


def _check_options(versions: Versions, unit: str) -> tuple[tuple[str, ...], str | None]:
    """Return the options that repeat the account and settings of the loaded unit, or why this is not possible.

    The replies of systemd can have values of settings, so no message has a text from them.
    """
    seconds, found = updater._COMMAND_SECONDS, {}
    names = ",".join(("ExecStart", "EnvironmentFiles", *_REPEATED, *_NOT_REPEATED))
    for line in updater_exchange._systemctl(versions, seconds, "show", f"--property={names}", "--", unit).splitlines():
        name, _, value = line.partition("=")
        # "no" is also a valid name of an account or a group. Only for DynamicUser it means "not set".
        if value and (name, value) != ("DynamicUser", "no"):
            found.setdefault(name, []).append(value)
    programs = found.get("ExecStart", [])
    if not programs or not all(value.startswith(f"{{ path={_LINK}/") for value in programs):
        raise UpdaterError(f"worker: ExecStart of {unit} does not start a program in {_LINK}, so it would not change")
    reasons = [name for name in _NOT_REPEATED if name in found]
    # "show" prints the same text for a unit with credentials and for one without them.
    text = updater_exchange._systemctl(versions, seconds, "cat", "--", unit)
    if re.search(r"^\s*(Load|Set|Import)Credential", text, re.MULTILINE):
        reasons.append("credentials")
    options = [f"--property={name}={found[name][0]}" for name in _REPEATED if name in found]
    for value in found.get("EnvironmentFiles", []):
        path, _, optional = value.rpartition(" (ignore_errors=")
        options.append(f"--property=EnvironmentFile={'-' if optional == 'yes)' else ''}{path}")
    if reasons:
        return (), f"it cannot repeat these settings of {unit}: {', '.join(reasons)}"
    return tuple(options), None


def _ask(host: _Host, version: str, unit: str, mcp_server: bool) -> None:
    current = host.current or "none"
    states = {True: f"{unit} runs, and stops for the change", False: f"{unit} is stopped and stays so"}
    states[None] = f"there is no unit {unit}"
    trial = f"it must run for {updater._STABLE_SECONDS} seconds, or {current} comes back" if host.ran else "none"
    check = f"does NOT run, because {host.unchecked}" if host.unchecked else "settings and files, before a stop"
    print(f"\nCurrent version: {current}\nNew version:     {version}\nRelease notes:   {updater._NOTES}{version}")
    print(f"MCP server:      {'yes' if mcp_server else 'no'}\nWorker:          {states[host.ran]}")
    print(f"Check:           {check}\nTrial:           {trial}\n")
    print("Update the broker first: it works with components of its own minor release and of the previous one.")
    print("This command cannot see the version of the broker.\n")
    if not updater._confirm(f"Install {version}?"):
        raise UpdaterError(f"upgrade: no consent, so nothing was changed; the current version is {current}")


def _build(versions: Versions, version: str, mcp_server: bool) -> None:
    for name in os.listdir(_BASE):
        if name.startswith("files-"):  # Of a run that was killed.
            shutil.rmtree(f"{_BASE}/{name}", ignore_errors=True)
    os.environ["HOME"] = _BASE  # For the cache of cosign. With sudo, HOME can belong to another account.
    machine = os.uname().machine
    wanted = [updater_files.WHEELS, updater_files.MCP_SERVER][: 1 + mcp_server]
    files = updater_files.fetch(version, _ARCHITECTURES.get(machine, machine), wanted, _BASE)
    try:
        versions.build(version, files, mcp_server=mcp_server)
    finally:
        shutil.rmtree(files, ignore_errors=True)


def _check(versions: Versions, version: str, unit: str, options: tuple[str, ...]) -> None:
    """Let the worker of *version* check its settings and files, in a transient unit.

    It has no terminal, so a key with a passphrase is a failure. systemd reads the environment
    files, so no value reaches the updater.
    """
    arguments = ["--wait", "--pipe", "--collect", "--quiet", f"--property=RuntimeMaxSec={_CHECK_SECONDS}", *options]
    arguments += ["--", f"{_BASE}/{version}/bin/{_WORKER}", "--check"]
    seconds, lock = updater._COMMAND_SECONDS, (versions._directory,)
    result = updater._tool(
        "check", "systemd-run", arguments, seconds, statuses=range(256), quiet=True, inherited=lock
    )
    if result.returncode != 0:
        # Only its own messages, which name a setting without the value. Another text could have one.
        lines = result.stderr.decode(errors="replace").splitlines()
        reasons = [updater._plain(line.partition(": ")[2]) for line in lines if line.startswith(f"{_WORKER}: ")]
        reason = "; ".join(reasons) or f"status {result.returncode}, without a reason that can be shown"
        raise UpdaterError(f"check: {version} does not start with the settings of {unit}: {reason}")

"""The commands ``upgrade`` and ``return``: another version of the components on this host.

A person confirms the change. Then the updater looks at the host again, and ``upgrade`` gets
and builds the new version. ``return`` uses the other one that is installed. That version
checks the settings of the worker and of the dispatcher, and only then ``updater_exchange``
stops something. The dispatcher starts for each SSH session, so it needs no stop. A run
that finds an exchange that is not complete goes back, does nothing else and fails, so the
person decides again. The record ``upgrade.json`` exists from before the build until the older
versions are removed. A run that finds it, and no open exchange, first puts the versions in order,
so ``return`` finds the version that was the way back, and never one that was not current.

It imports only the standard library.
"""

from __future__ import annotations

import errno
import os
import re
import shlex
import shutil
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from . import updater, updater_exchange, updater_files, updater_storage
from .updater_storage import UpdaterError
from .updater_versions import NoVersionDirectories, Versions, open_versions

_BASE = "/usr/local/lib/privilege-broker-releases"
_LINK = "/usr/local/lib/privilege-broker"
_RECORD = "upgrade.json"
_UNIT = "privilege-broker-worker.service"
_WORKER = "privilege-broker-worker"
_DISPATCHER = "privilege-broker-dispatcher"
# The certificates of the broker have these two names, so no node can have others.
_WRAPPER = "/usr/local/libexec/pve-typed-dispatcher"
_ACCOUNT = "pve-ai-ops"
_WRAPPER_LIMIT = 16384
_SHELL = re.compile(r"#![ \t]*((?:/usr)?/bin/(?:ba|da)?sh)(?:[ \t]+(-[efuvx]+))?[ \t]*\n")
_ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}
_CHECK_SECONDS = 60
# The check repeats the account, sandbox settings and environment files of the unit. With one of the others,
# its result could be wrong, and an inline value would also be in a second unit.
_REPEATED = ("User", "Group", "SupplementaryGroups", "ProtectSystem", "ProtectHome", "PrivateTmp")
_NOT_REPEATED = (
    "Environment", "PassEnvironment", "UnsetEnvironment", "DynamicUser", "PAMName", "AmbientCapabilities",
    "RootDirectory", "RootImage", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem",
    "ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths", "PrivateUsers",
)
# "no" is also a valid account or group name, so skip "no" only for directives where it means unset.
_NO_MEANS_UNSET = frozenset({"DynamicUser", "ProtectSystem", "ProtectHome", "PrivateTmp", "PrivateUsers"})
# Managed directory directives: base path on disk and matching *DirectoryMode property.
_DIRECTORIES = {
    "StateDirectory": ("/var/lib", "StateDirectoryMode"), "RuntimeDirectory": ("/run", "RuntimeDirectoryMode"),
    "CacheDirectory": ("/var/cache", "CacheDirectoryMode"), "LogsDirectory": ("/var/log", "LogsDirectoryMode"),
    "ConfigurationDirectory": ("/etc", "ConfigurationDirectoryMode"),
}
_DIR_TOKEN = re.compile(r"[A-Za-z0-9._/@+-]+")
# The answer of argparse in a worker without --check. A message about a setting starts with its name.
_NO_CHECK = "error: unrecognized arguments: --check"
# systemd-run gives this and the text of an error number, and then no program ran.
_NO_BUS = re.compile(r"Failed to connect to [a-z ]*bus[a-z ]*: (.+)\n?")
_GUIDE = '"Change the version by hand" in docs/component-updates.md'
_BY_HAND = f"to go back without this check, read {_GUIDE}"
_BROKER_RULE = "it works with components of its own minor release and of the previous one.\n"
_BROKER_RULE += "This command cannot see the version of the broker.\n"


@dataclass(frozen=True)
class _Host:
    """What the person decides about. It must be the same after the question."""

    current: str | None
    others: tuple[str, ...]  # The other complete versions.
    mcp_server: bool  # The current version has it.
    keeps_mcp_server: bool  # An installed version has it, for example the one before a return.
    ran: bool | None  # None without a worker.
    options: tuple[str, ...]  # They give the check the account and the settings of the worker.
    unchecked: str | None  # Why no check of the worker runs.
    wrapper: str | None  # The text that starts the dispatcher. None without a dispatcher.
    dispatcher_unchecked: str | None


def upgrade(
    version: str,
    source: str | None,
    unit: str | None,
    with_mcp_server: bool,
    *,
    github_token_file: str | None = None,
) -> int:
    """Install *version*, make it current and keep the earlier one. Return 0 when it is current.

    *source* is a directory with the copied files, for a host without a network.
    """
    updater._require_person("upgrade")
    if re.fullmatch(updater._VERSION, version) is None:
        raise UpdaterError("upgrade: it needs a version X.Y.Z")
    if source is not None and github_token_file is not None:
        raise UpdaterError("upgrade: --github-token-file cannot be used with --from")
    source = source if source is None else os.path.abspath(source)
    if source is not None and not source.isprintable():  # The messages show it, also in a command to copy.
        raise UpdaterError("upgrade: the path of --from has a character that a terminal cannot show")
    if github_token_file is not None and not github_token_file.isprintable():
        raise UpdaterError("upgrade: the path of --github-token-file has a character that a terminal cannot show")
    token = None if github_token_file is None else updater_files._read_github_token(github_token_file)
    _reject_source_in_staging(_BASE, source)
    words = [version, *([] if source is None else ["--from", source])]
    if github_token_file is not None:
        words += ["--github-token-file", github_token_file]
    again = shlex.join(words + ["--with-mcp-server"] * with_mcp_server)  # For the steps of a first use.
    with updater._redacted_secret(token):
        with _open(unit, again) as versions:
            host = _look(versions, unit)
        current, name = host.current, unit or _UNIT
        if current is not None and updater._order(version) < updater._order(current):
            reason = f"{version} is older than {current}, which is current; nothing was changed"
            raise UpdaterError(f"version: {reason}. The command return goes to the other installed version")
        if version == current:
            if with_mcp_server and not host.mcp_server:
                raise UpdaterError(
                    f"upgrade: {version} is current without an MCP server; only a newer version can add it"
                )
            print(f"{version} is current already. Nothing was changed, and the worker was not checked.")
            return 0
        if current is None and host.ran:
            raise UpdaterError(f"worker: stop {name} first, because there is no version to go back to")
        mcp_server = with_mcp_server or host.keeps_mcp_server
        trial = f"it must run for {updater._STABLE_SECONDS} seconds, or {current} comes back"
        origin = "GitHub" if source is None else f"the directory {source!r}, without a network"
        print(f"\nCurrent version: {current or 'none'}\nNew version:     {version}\nFiles from:      {origin}")
        print(f"Release notes:   {updater._NOTES}{version}\nMCP server:      {'yes' if mcp_server else 'no'}")
        _ask("upgrade", host, name, trial, f"Update the broker first: {_BROKER_RULE}", f"Install {version}?")
        with _open_again("upgrade", host, unit, again) as versions, _removes_failed(versions, version):
            updater._report(f"Files and check of {version}. Nothing stops before they pass.")
            with updater_exchange._names_current(versions, "nothing was stopped"):
                if current is not None:
                    change = updater_exchange.Change(current, version, version in host.others)
                    updater_exchange._write_record(versions, change, _RECORD)
                wanted = [updater_files.WHEELS, updater_files.MCP_SERVER][: 1 + mcp_server]
                if token is None:
                    _build(versions, version, wanted, source)
                else:
                    _build(versions, version, wanted, source, github_token=token)
                _check(versions, version, name, host)
                _check_dispatcher(versions, version, host)
            try:
                result = updater_exchange.exchange(
                    versions, version, name, current=current, ran=host.ran, before_stop=lambda: _announce_stop(name)
                )
            except UpdaterError as exc:
                raise UpdaterError(f"the update to {version} failed: {exc}") from exc
            try:
                versions.keep_only([version, current] if current else [version])
                updater_exchange._remove_record(versions, _RECORD)
            except (UpdaterError, KeyboardInterrupt) as exc:  # The new version is accepted already.
                result += f".\nOlder versions were not removed: {str(exc) or 'interrupted'}"
        return _done(result, version, mcp_server, host)


def return_to_other(unit: str | None) -> int:
    """The command ``return``: make the one other installed version current. Return 0 when it is.

    Both versions stay installed. It uses no network and no broker.
    """
    updater._require_person("return")
    with _open(unit) as versions:
        host = _look(versions, unit, returns=True)
    current, name = host.current, unit or _UNIT
    version = _only_other("return", current, host.others, _GUIDE)
    mcp_server = os.path.lexists(f"{_BASE}/{version}/bin/{updater_files._PROGRAM}")
    lost = f"no, but {current} has it, so its clients cannot start it" if host.mcp_server else "no"
    trial = f"it must run for {updater._STABLE_SECONDS} seconds. If not, a person must act"
    print(f"\nCurrent version: {current}\nReturn to:       {version}")
    print(f"MCP server:      {'yes' if mcp_server else lost}")
    _ask("return", host, name, trial, f"The broker must permit {version}: {_BROKER_RULE}", f"Return to {version}?")
    with _open_again("return", host, unit) as versions:
        with updater_exchange._names_current(versions, "nothing was stopped"):
            try:
                _check(versions, version, name, host)
                _check_dispatcher(versions, version, host)
            except UpdaterError as exc:
                raise UpdaterError(f"{exc}; {_BY_HAND}") from exc
        try:
            result = updater_exchange.return_to(
                versions, version, name, current=current, ran=host.ran, before_stop=lambda: _announce_stop(name)
            )
        except UpdaterError as exc:
            raise UpdaterError(f"the return to {version} failed: {exc}") from exc
    return _done(result, version, mcp_server or host.mcp_server, host)


def _only_other(command: str, current: str | None, others: tuple[str, ...], guide: str) -> str:
    """Return the version to which a return goes, or fail if there is not exactly one."""
    if current is None or len(others) != 1:
        reason = "there is no other installed version"
        if current is None:
            reason = "no version is current"
        elif others:
            reason = f"there is more than one other installed version: {', '.join(others)}; to use one, read {guide}"
        raise UpdaterError(f"{command}: {reason}; {current or 'no version'} is current, and nothing was changed")
    return others[0]


def _announce_stop(unit: str) -> None:
    updater._report(f"{unit} stops now. It first completes its operation, so this can take minutes.")


def _done(result: str, version: str, mcp_server: bool, host: _Host) -> int:
    updater._report(f"{result}.\nThe bridge uses {version} from its next call.")
    if mcp_server:
        updater._report("A running MCP server keeps its version until its client starts it again.")
    if host.dispatcher_unchecked:
        updater._report(f"The dispatcher was not checked. Read {_WRAPPER} to see which program it starts.")
    elif host.wrapper is not None:
        updater._report(f"The next SSH session uses the dispatcher of {version}. One that runs keeps its version.")
    return 0


@contextmanager
def _open(unit: str | None, again: str = "X.Y.Z") -> Iterator[Versions]:
    """Open the versions. For a first use, show the steps with *again*, the words after ``upgrade``."""
    if unit is not None and re.fullmatch(updater._UNIT, unit) is None:
        raise UpdaterError("worker: the name of the unit is not valid")
    try:
        with open_versions(_BASE, _LINK) as versions:
            yield versions
    except NoVersionDirectories as exc:
        name, option = unit or _UNIT, "" if unit is None else f" --worker-unit {shlex.quote(unit)}"
        condition = f'only if "systemctl is-active {name}" says "active" or "activating" before them'
        raise UpdaterError(
            f"{exc}. Nothing was changed. For the first use, read docs/component-updates.md, and then\n"
            f"(run the systemctl lines {condition}):\n"
            f"  systemctl stop {name}\n  mv {_LINK} {_LINK}-before\n"
            f"  run upgrade {again}{option}\n  systemctl start {name}"
        ) from None


@contextmanager
def _open_again(command: str, host: _Host, unit: str | None, again: str = "X.Y.Z") -> Iterator[Versions]:
    """Open the versions after the question, and fail if the host is not the one of the question."""
    with _open(unit, again) as versions:
        if _look(versions, unit, returns=command == "return") != host:
            changed = "the version or the worker changed during the question, or the wrapper of the dispatcher"
            raise UpdaterError(f"{command}: {changed}; run it again")
        yield versions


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
            if unused:
                updater_exchange._remove_record(versions, _RECORD)
        except (UpdaterError, KeyboardInterrupt) as second:
            if (reason := str(second) or "interrupted") not in text:
                raise UpdaterError(f"{text}.\n{version} was not removed: {reason}") from failure
        raise


def _look(versions: Versions, unit: str | None, *, returns: bool = False) -> _Host:
    """Look at the host. If an earlier exchange is not complete, go back and fail.

    If only the removal after an earlier update is not complete, complete it and continue.
    """
    if (result := updater_exchange.go_back(versions)) is not None:
        reason = f"an earlier run did not complete its exchange, so this run only went back: {result}"
        # A return can be done now, and another one would leave the version that is current.
        advice = "To continue, run the command again"
        if returns:
            advice = "Run return again only if you want the other version"
        raise UpdaterError(f"exchange: {reason}. {advice}")
    with updater_exchange._names_current(versions, f"an earlier update is not complete; read {_GUIDE}"):
        if updater_exchange.reconcile(versions, _RECORD):
            updater._report("An earlier update did not complete. This run first put the versions in order.")
    options, unchecked = (), f"this host has no {_UNIT}"
    with updater_exchange._names_current(versions, "nothing was changed"):
        current = versions.current()
        ran = updater_exchange._worker_runs(versions, unit or _UNIT, or_starts=returns)
        if ran is not None:
            options, unchecked = _check_options(versions, unit or _UNIT, ran)
        elif unit is not None:  # After a wrong name, the worker would continue with its version.
            raise UpdaterError(f"worker: there is no unit {unit}")
        others = tuple(name for name in versions.installed() if name != current)
        program = f"bin/{updater_files._PROGRAM}"
        having = [name for name in versions.installed() if os.path.lexists(f"{_BASE}/{name}/{program}")]
        wrapper, dispatcher_unchecked = _read_wrapper()
    checks = (options, unchecked, wrapper, dispatcher_unchecked)
    return _Host(current, others, current in having, bool(having), ran, *checks)


def _dir_paths(base: str, raw: str) -> list[str] | None:
    tokens = raw.split()
    bad = any(any(p in ("", ".", "..") for p in t.split("/")) or not _DIR_TOKEN.fullmatch(t) for t in tokens)
    return None if not tokens or bad else [f"{base}/{t}" for t in tokens]


def _check_options(versions: Versions, unit: str, ran: bool) -> tuple[tuple[str, ...], str | None]:
    """Return the options that repeat the account and settings of the loaded unit, or why this is not possible.

    The replies of systemd can have values of settings, so no message has a text from them.
    """
    seconds, found = updater._COMMAND_SECONDS, {}
    dir_props = (*_DIRECTORIES, *(mode for _, mode in _DIRECTORIES.values()), "RuntimeDirectoryPreserve")
    names = ",".join(("ExecStart", "EnvironmentFiles", *_REPEATED, *_NOT_REPEATED, *dir_props))
    for line in updater_exchange._systemctl(versions, seconds, "show", f"--property={names}", "--", unit).splitlines():
        name, _, value = line.partition("=")
        if value and not (value == "no" and name in _NO_MEANS_UNSET):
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
    for name, (base, mode_prop) in _DIRECTORIES.items():
        if name not in found:
            continue
        if ran:
            if "ProtectSystem" in found:
                if (paths := _dir_paths(base, found[name][0])) is None:
                    reasons.append(name)
                else:
                    options.extend(f"--property=ReadWritePaths=-{p}" for p in paths)
            continue
        preserve = found.get("RuntimeDirectoryPreserve", ["no"])[0] if name == "RuntimeDirectory" else None
        if preserve not in (None, "yes", "no"):
            reasons.append("RuntimeDirectoryPreserve")
        elif preserve == "no" and (
            (paths := _dir_paths(base, found[name][0])) is None or any(map(os.path.lexists, paths))
        ):
            reasons.append(name)
        else:
            options.append(f"--property={name}={found[name][0]}")
            if mode_prop in found:
                options.append(f"--property={mode_prop}={found[mode_prop][0]}")
            if preserve == "yes":
                options.append("--property=RuntimeDirectoryPreserve=yes")
    for value in found.get("EnvironmentFiles", []):
        path, sep, optional = value.rpartition(" (ignore_errors=")
        if not sep or not path or optional not in ("yes)", "no)"):
            raise UpdaterError(f"worker: systemd returned an unreadable EnvironmentFiles setting for {unit}")
        options.append(f"--property=EnvironmentFile={'-' if optional == 'yes)' else ''}{path}")
    if reasons:
        return (), f"it cannot repeat these settings of {unit}: {', '.join(reasons)}"
    return tuple(options), None


_HEREDOC_DELIM = re.compile(r"""((?:[^\s;()&|<>#$`'"\\]|'[^']*'|"[^"$`\\]*"|\\[^\n])+)""")
_HEREDOC_UNQUOTE = re.compile(r"""'([^']*)'|"([^"]*)"|\\(.)""")


def _scan_wrapper(text: str, program: str) -> tuple[str, list[tuple[int, int]], bool]:
    """Scan a shell wrapper, stripping comments and locating unquoted executable *program* spans.

    Returns ``(non_comment_text, spans, ambiguous)`` and fails closed on unclosed quotes,
    unterminated or dynamic heredocs, or command substitutions.
    """
    n, i, out, spans, heredocs = len(text), 0, [], [], []
    word_start, cmd_boundary, redirect = True, True, 0  # redirect: 0=none, 1=expect target, 2=in target
    while i < n:
        ch = text[i]
        if ch == "\n":
            out.append("\n")
            i += 1
            word_start, cmd_boundary, redirect = True, True, 0
            for delim, strip_tabs in heredocs:
                while True:
                    if i >= n:
                        return "".join(out), spans, True
                    nl = text.find("\n", i)
                    line, end = (text[i:], n) if nl == -1 else (text[i:nl], nl + 1)
                    out.append(text[i:end])
                    i = end
                    if (line.lstrip("\t") if strip_tabs else line) == delim:
                        break
            heredocs.clear()
        elif ch == "#" and word_start:
            i = n if (nl := text.find("\n", i)) == -1 else nl
        elif ch == "\\" and i + 1 < n and text[i + 1] == "\n":
            out.append("\\\n")
            i += 2
        elif text.startswith("$(", i) or ch == "`":
            return "".join(out), spans, True
        elif text.startswith("<<", i) and not text.startswith("<<<", i):
            strip_tabs = i + 2 < n and text[i + 2] == "-"
            j = i + 2 + strip_tabs
            while j < n and text[j] in " \t":
                j += 1
            match = _HEREDOC_DELIM.match(text, j)
            if not match or (match.end() < n and text[match.end()] not in " \t\n;()&|<>#"):
                return "".join(out), spans, True
            if not (delim := _HEREDOC_UNQUOTE.sub(lambda m: next(g for g in m.groups() if g is not None), match[1])):
                return "".join(out), spans, True
            heredocs.append((delim, strip_tabs))
            out.append(text[i : match.end()])
            i, word_start, cmd_boundary, redirect = match.end(), False, False, 0
        elif ch in " \t":
            out.append(ch)
            i, word_start, cmd_boundary, redirect = i + 1, True, True, 0 if redirect == 2 else redirect
        elif ch in ";()&|<>":
            out.append(ch)
            i += 1
            word_start = True
            cmd_boundary, redirect = (False, 1) if ch in "<>" else (ch != ")", 0)
        else:
            if ch == "\\":
                if i + 1 >= n:
                    return "".join(out), spans, True
                end = i + 2
            elif ch == "'":
                if (close := text.find("'", i + 1)) == -1:
                    return "".join(out), spans, True
                end = close + 1
            elif ch == '"':
                j = i + 1
                while j < n and text[j] != '"':
                    if text[j] == "\\":
                        j += 2
                    elif text.startswith("$(", j) or text[j] == "`":
                        return "".join(out), spans, True
                    else:
                        j += 1
                if j >= n:
                    return "".join(out), spans, True
                end = j + 1
            elif cmd_boundary and redirect == 0 and text.startswith(program, i):
                end = after = i + len(program)
                while text.startswith("\\\n", after):
                    after += 2
                if after == n or text[after] in " \t\n;)&|<>":
                    spans.append((i, end))
                else:
                    end = i + 1
            else:
                end = i + 1
            out.append(text[i:end])
            i, word_start, cmd_boundary, redirect = end, False, False, 2 if redirect == 1 else redirect
    return "".join(out), spans, bool(heredocs)


def _read_wrapper() -> tuple[str | None, str | None]:
    """Return the text of the wrapper, or None without a dispatcher, and why its check cannot run."""
    if not os.path.lexists(_WRAPPER):
        return None, None
    # The text becomes a command. Only root can change it, and nothing of an SSH client is in it.
    updater_files._require_only_root("dispatcher", _WRAPPER, stat.S_ISREG)
    # Certainly necessary for each wrapper. _check_dispatcher looks with the account, if it can run.
    if not updater_files._status(_WRAPPER).st_mode & 0o111:
        raise UpdaterError(f"dispatcher: no account can execute {_WRAPPER}; use chmod 0755 {_WRAPPER}")
    with updater_storage._step("dispatcher"), open(_WRAPPER, "rb") as file:
        content = file.read(_WRAPPER_LIMIT + 1)
    if len(content) > _WRAPPER_LIMIT:
        raise UpdaterError(f"dispatcher: {_WRAPPER} is larger than {_WRAPPER_LIMIT} bytes")
    text = content.decode(errors="replace")
    program = f"{_LINK}/bin/{_DISPATCHER}"
    non_comment, spans, ambiguous = _scan_wrapper(text, program)
    # Without the program and the comments. Fall back to full-line comment stripping if scanning was ambiguous.
    checked = re.sub(r"(?m)^[^\S\n]*#.*", "", text) if ambiguous else non_comment
    rest = checked.replace(program, "")
    if re.search(rf"(?:{re.escape(_LINK)}|{re.escape(_BASE)})(?![\w.-])", rest):
        reason = f"{_WRAPPER} names a path in the directory of a version. Nothing else of the wrapper than the program"
        reason += " can be there, for example the claim database: an update changes and removes these directories"
        raise UpdaterError(f"dispatcher: {reason}")
    if _SHELL.match(text) is None or "\0" in text or "\ufffd" in text:
        return text, f"{_WRAPPER} is not a script of sh or bash"
    if ambiguous or text.count(program) != 1 or len(spans) != 1:
        return text, f"{_WRAPPER} does not have the command {program} exactly once"
    return text, None


def _ask(command: str, host: _Host, unit: str, trial: str, rule: str, question: str) -> None:
    states = {True: f"{unit} runs, and stops for the change", False: f"{unit} is stopped and stays so"}
    states[None] = f"there is no unit {unit}"
    check = f"does NOT run, because {host.unchecked}" if host.unchecked else "settings and files, before a stop"
    dispatcher = "none" if host.wrapper is None else "no stop; its policy, lease key and claim database are checked"
    if host.dispatcher_unchecked:
        dispatcher = f"its check does NOT run, because {host.dispatcher_unchecked}"
    print(f"Worker:          {states[host.ran]}\nWorker check:    {check}")
    print(f"Trial:           {trial if host.ran else 'none'}\nDispatcher:      {dispatcher}\n\n{rule}")
    if not updater._confirm(question):
        current = host.current or "none"
        raise UpdaterError(f"{command}: no consent, so nothing was changed; the current version is {current}")


def _reject_source_in_staging(base: str, source: str | None) -> None:
    for root, target in () if source is None else (
        (os.path.realpath(base), os.path.realpath(source)), (os.path.abspath(base), os.path.abspath(source)),
    ):
        try:
            rel = os.path.relpath(target, root)
        except ValueError:
            continue
        if rel.split(os.sep, 1)[0].startswith("files-"):
            raise UpdaterError(
                f"files: --from cannot be at or inside {base}/files-*, because the updater removes those directories"
            )


def _build(
    versions: Versions, version: str, wanted: list[str], source: str | None, *, github_token: str | None = None
) -> None:
    """Get, verify and build *version* from the *wanted* files. Also for ``self-upgrade``."""
    base = versions._base
    _reject_source_in_staging(base, source)
    for name in os.listdir(base):
        if name.startswith("files-"):  # Of a run that was killed.
            shutil.rmtree(f"{base}/{name}", ignore_errors=True)
    os.environ["HOME"] = base  # For the cache of cosign. With sudo, HOME can belong to another account.
    machine = os.uname().machine
    architecture = _ARCHITECTURES.get(machine, machine)
    if github_token is None:
        files = updater_files.fetch(version, architecture, wanted, base, source)
    else:
        files = updater_files.fetch(version, architecture, wanted, base, source, github_token=github_token)
    mcp_server, only_package = updater_files.MCP_SERVER in wanted, updater_files.WHEELS not in wanted
    try:
        versions.build(version, files, mcp_server=mcp_server, only_package=only_package)
    finally:
        shutil.rmtree(files, ignore_errors=True)


def _check(versions: Versions, version: str, unit: str, host: _Host) -> None:
    """Let the worker of *version* check its settings and files, if this is possible.

    systemd reads the environment files, so no value reaches the updater.
    """
    if host.unchecked is None:
        _run_check(versions, version, _WORKER, unit, host.options, [f"{_BASE}/{version}/bin/{_WORKER}", "--check"])


def _check_dispatcher(versions: Versions, version: str, host: _Host) -> None:
    """Let the dispatcher of *version* check its policy, lease key and claim database, if this is possible.

    The shell gets the text of the wrapper, with the path of *version* and ``--check``, as an
    argument. A file with this text could stay after a kill, and somebody could start it.
    So the shell first looks if the account can read and execute the wrapper itself.
    """
    if host.wrapper is None or host.dispatcher_unchecked is not None:
        return
    old_program = f"{_LINK}/bin/{_DISPATCHER}"
    _, spans, ambiguous = _scan_wrapper(host.wrapper, old_program)
    match = _SHELL.match(host.wrapper)
    if ambiguous or len(spans) != 1 or match is None:
        raise UpdaterError(f"dispatcher: {_WRAPPER} does not have the command {old_program} exactly once")
    start, end = spans[0]
    program = f"{_BASE}/{version}/bin/{_DISPATCHER} --check"
    text = host.wrapper[:start] + program + host.wrapper[end:]
    reason = f"{_ACCOUNT} cannot read and execute {_WRAPPER}; correct the mode, for example with chmod 0755"
    text = f'[ -r "$0" ] && [ -x "$0" ] || {{ echo "{_DISPATCHER}: {reason}" >&2; exit 1; }}\n{text}'
    # systemd replaces variables in an argument, and "$$" gives "$". The last argument is "$0" of the shell.
    flags = [match[2]] if match[2] else []
    command = [match[1], *flags, "-c", text.replace("$", "$$"), _WRAPPER]
    # Without a description, the journal gets the complete text.
    options = (f"--property=User={_ACCOUNT}", f"--description=Check of {_DISPATCHER} {version}")
    _run_check(versions, version, _DISPATCHER, _WRAPPER, options, command)


def _run_check(
    versions: Versions, version: str, program: str, owner: str, options: tuple[str, ...], command: list[str]
) -> None:
    """Run *command* in a transient unit, and fail unless *program* says that its check passed.

    It has no terminal, so a key with a passphrase is a failure. *owner* is what has the settings.
    """
    arguments = ["--wait", "--pipe", "--collect", "--quiet", f"--property=RuntimeMaxSec={_CHECK_SECONDS}"]
    arguments += [*options, "--", *command]
    seconds, lock = updater._COMMAND_SECONDS, (versions._directory,)
    result = updater._tool(
        "check", "systemd-run", arguments, seconds, statuses=range(256), quiet=True, inherited=lock
    )
    # The status is not sufficient: a wrapper can end with 0 and not start the program.
    if result.returncode != 0 or f"{program}: check passed".encode() not in result.stdout.splitlines():
        # Only its own messages, which name a setting without the value. Another text could have one.
        lines = result.stderr.decode(errors="replace").splitlines()
        reasons = [updater._plain(line.partition(": ")[2]) for line in lines if line.startswith(f"{program}: ")]
        if result.returncode == 2 and reasons == [_NO_CHECK]:
            raise UpdaterError(f"check: {version} is too old to have --check, so nothing is known about its settings")
        no_bus = _NO_BUS.fullmatch(result.stderr.decode(errors="replace"))
        if no_bus and no_bus[1] in map(os.strerror, errno.errorcode):  # Another text could have a value.
            raise UpdaterError(f"check: systemd-run cannot connect to the system bus: {no_bus[1]}")
        reason = "; ".join(reasons) or f"status {result.returncode}, without a reason that can be shown"
        raise UpdaterError(f"check: {version} does not start with the settings of {owner}: {reason}")

"""The command ``self-upgrade``, with a person, the fake release and a fake Python."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

fcntl = pytest.importorskip("fcntl")

from test_updater_files import WHEEL, bundle  # noqa: E402
from test_updater_files import release as fake_release  # noqa: E402, F401
from test_updater_versions import host as versions_host  # noqa: E402, F401

from privilege_broker import updater, updater_components, updater_exchange, updater_self, updater_versions  # noqa: E402
from privilege_broker import updater_storage as storage  # noqa: E402

OLD, NEW = "1.1.0", "1.2.0"
IDLE = {name: None for name in storage.State.__dataclass_fields__} | {"phase": "idle", "database": "/x"}
OPEN = IDLE | {"phase": "open", "image": "a" * 64}


class Killed(BaseException):
    """The updater ended here."""


class Person:
    def __init__(self, host, release, path: Path, monkeypatch) -> None:
        self.host, self.release, self.asked, self.answer = host, release, [], "y"
        self.on_question = lambda: None
        host.build(OLD)
        host.link.symlink_to(host.base / OLD)
        self.state, self.components = path / "state", path / "components"
        for directory in (self.state, self.components):
            directory.mkdir(mode=0o700)
        self.write_state(IDLE)
        monkeypatch.setattr(storage, "_STATE_DIRECTORY", str(self.state))
        monkeypatch.setattr(updater_components, "_BASE", str(self.components))
        monkeypatch.setattr(updater_self, "_BASE", str(host.base))
        monkeypatch.setattr(updater_self, "_LINK", str(host.link))
        monkeypatch.setattr(updater, "_PIN_OWNER", os.geteuid())
        monkeypatch.setattr(os, "isatty", lambda _: True)
        monkeypatch.setattr("builtins.input", self.input)

    def write_state(self, state: dict) -> None:
        (self.state / "state.json").write_text(json.dumps(state))
        (self.state / "state.json").chmod(0o600)

    def input(self, prompt: str) -> str:
        self.asked.append(prompt)
        self.on_question()
        return self.answer

    def run(self, *arguments: str) -> int:
        return updater.main(["self-upgrade", *(arguments or (NEW,))])

    def current(self) -> str:
        return os.path.basename(os.readlink(self.host.link))

    def refused(self, capsys, reason: str, *arguments: str, asked: bool = False, current: str = OLD) -> str:
        """The command fails with *reason*. The same versions stay, and the same one is current."""
        before = self.host.installed()
        assert self.run(*arguments) == 1
        error = capsys.readouterr().err
        assert reason in error
        assert (bool(self.asked), self.host.installed(), self.current()) == (asked, before, current)
        assert not list(self.host.base.glob("files-*"))
        return error


@pytest.fixture
def person(versions_host, fake_release, tmp_path, monkeypatch) -> Person:  # noqa: F811
    return Person(versions_host, fake_release, tmp_path, monkeypatch)


def lock(directory: Path) -> int:
    descriptor = os.open(directory, os.O_RDONLY)
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return descriptor


@pytest.mark.parametrize("copied", [False, True])
def test_a_person_updates_the_updater(person, capsys, monkeypatch, copied) -> None:
    def change(*arguments):
        for directory in (person.state, person.components):  # No other run can start now.
            with pytest.raises(BlockingIOError):
                lock(directory)
        return set_link(*arguments)

    set_link = updater_exchange._set_link
    monkeypatch.setattr(updater_exchange, "_set_link", change)
    person.host.build("1.0.0")
    if copied:
        person.release.replies.clear()
    assert person.run(NEW, *(["--from", str(person.release.source)] if copied else [])) == 0
    output = capsys.readouterr().out
    assert f"Current version of the updater: {OLD}\nNew version of the updater:     {NEW}\n" in output
    assert f"{NEW} of the updater is current." in output and person.asked == [f"Install {NEW} of the updater? [y/N] "]
    assert (person.current(), person.host.installed()) == (NEW, [OLD, NEW])
    assert all(request.full_url.endswith(WHEEL) or "/attestations/" in request.full_url
               for request in person.release.requests)  # Not the archive with all wheels.
    calls = [json.loads(line)[0] for line in (person.host.base / "log").read_text().splitlines()]  # In its HOME.
    (installation,) = [call for call in calls if "pip" in call]
    assert "--no-deps" in installation and installation[-1] == f"privilege-broker=={NEW}"
    assert Path(installation[installation.index("--find-links") + 1]).parent == person.host.base
    assert person.run() == 0 and len(person.asked) == 1
    assert f"{NEW} of the updater is current already. Nothing was changed." in capsys.readouterr().out


@pytest.mark.parametrize("command", [(NEW,), ("--return",)])
@pytest.mark.parametrize(("case", "reason"), [
    ("no root", "it must run as root"), ("no terminal", "a person must run it in a terminal"),
    ("state", "state: an update of the service is not complete"), ("service", "lock: another run of the updater"),
    ("components", "lock: another run, or a program"), ("self", "lock: another run, or a program"),
])  # fmt: skip
def test_another_run_or_a_missing_person_is_refused(person, monkeypatch, capsys, command, case, reason) -> None:
    person.host.build("1.0.0")
    directories = {"service": person.state, "components": person.components}
    if case == "no root":
        monkeypatch.setattr(updater, "_PIN_OWNER", -1)
    elif case == "no terminal":
        monkeypatch.setattr(os, "isatty", lambda _: False)
    elif case == "state":
        person.write_state(OPEN)
    elif case == "self":
        with person.host.open():
            assert person.run(*command) == 1
        assert reason in capsys.readouterr().err and person.asked == []
        return
    held = lock(directories[case]) if case in directories else None
    person.refused(capsys, reason, *command)
    if held is not None:
        os.close(held)


@pytest.mark.parametrize(("arguments", "reason"), [
    ((f"v{NEW}",), "it needs a version X.Y.Z"), (("--return", "--from", "files"), "it takes no --from"),
    (("1.0.9",), f"1.0.9 is older than {OLD}, which is current; nothing was changed. The option --return"),
    (("--return",), f"there is no other installed version; {OLD} is current, and nothing was changed"),
])  # fmt: skip
def test_a_wrong_request_is_refused(person, capsys, arguments, reason) -> None:
    person.refused(capsys, reason, *arguments)


def test_a_first_use_is_refused_without_a_change(person, capsys) -> None:
    link, base = person.host.link, person.host.base
    link.unlink()
    assert person.run() == 1 and "is missing, so no version is current" in capsys.readouterr().err
    base.rename(base.with_name("before"))
    link.mkdir()
    for arguments in ((NEW,), ("--return",)):
        assert person.run(*arguments) == 1
        error = capsys.readouterr().err
        assert "is a directory and not a link" in error and '"First use of self-upgrade" in docs/updater.md' in error
    assert person.asked == [] and not base.exists() and list(link.iterdir()) == []


def test_a_host_without_the_service_and_the_components_is_accepted(person) -> None:
    (person.state / "state.json").unlink()
    person.state.rmdir()
    person.components.rmdir()
    assert person.run() == 0 and person.current() == NEW
    assert not person.state.exists() and not person.components.exists()


def test_without_consent_nothing_changes(person, capsys) -> None:
    person.answer = ""
    person.refused(capsys, f"no consent, so nothing was changed; the current version is {OLD}", asked=True)
    assert person.release.requests == []


@pytest.mark.parametrize("case", ["version", "state", "service", "components"])
def test_a_change_after_the_question_is_refused(person, capsys, case) -> None:
    held = []
    changes = {
        "version": (lambda: person.host.build("1.0.0"), "changed during the question"),
        "state": (lambda: person.write_state(OPEN), "an update of the service is not complete"),
        "service": (lambda: held.append(lock(person.state)), "lock: another run"),
        "components": (lambda: held.append(lock(person.components)), "lock: another run"),
    }
    person.on_question, reason = changes[case]
    assert person.run() == 1
    error = capsys.readouterr().err
    assert reason in error and f"{OLD} is current; the service and the components were not changed" in error
    assert person.current() == OLD and NEW not in person.host.installed()
    for descriptor in held:
        os.close(descriptor)


def test_a_wrong_attestation_is_refused_before_the_build(person, capsys) -> None:
    person.release.add(WHEEL, b"wheel", [bundle(b"wheel", WHEEL, version="1.1.0")])
    person.refused(capsys, "wrong identity", asked=True)
    assert os.listdir(person.host.base) == [OLD]  # Also no log of the fake Python.


@pytest.mark.parametrize(("program", "reason"), [
    ("import sys; sys.exit('broken')", "status 1: broken"), ("print('1.3.0')", "does not answer --version"),
])  # fmt: skip
@pytest.mark.parametrize("returns", [False, True])
def test_a_version_that_does_not_start_does_not_become_current(person, capsys, monkeypatch, program, reason, returns):
    def replaced(step, path, *arguments, **options):
        if step == "version" and f"/{NEW}/" in path:
            Path(path).write_text(f"#!{sys.executable} -I\n{program}\n")
        return run(step, path, *arguments, **options)

    if returns:
        person.host.build(NEW)
    run = updater._tool
    monkeypatch.setattr(updater, "_tool", replaced)
    person.refused(capsys, reason, *(["--return"] if returns else []), asked=True)


@pytest.mark.parametrize("failure", [KeyboardInterrupt, Killed])
@pytest.mark.parametrize("after", [False, True])
def test_the_next_run_continues_after_an_interruption(person, capsys, monkeypatch, failure, after) -> None:
    def interrupted(source, target, **options):
        if target == person.host.link.name:
            if after:
                rename(source, target, **options)
            raise failure
        rename(source, target, **options)

    rename = os.rename
    person.host.build("1.0.0")  # It is removed before the link changes.
    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", interrupted)
        if failure is Killed:
            with pytest.raises(Killed):
                person.run()
        else:
            assert person.run() == 1
            assert f"interrupted; {NEW if after else OLD} is current; " in capsys.readouterr().err
    assert person.current() == (NEW if after else OLD)  # The link always names a complete version.
    assert person.host.installed() == ([OLD, NEW] if after or failure is Killed else [OLD])
    assert person.run() == 0
    assert (person.current(), person.host.installed()) == (NEW, [OLD, NEW])
    assert person.run("--return") == 0 and person.current() == OLD


def test_a_failed_removal_leaves_the_current_version(person, capsys, monkeypatch) -> None:
    def fail(versions, keep):
        if NEW in keep:  # Not the removal of the new version after the failure.
            raise storage.UpdaterError("removal: broken")
        keep_only(versions, keep)

    keep_only = updater_versions.Versions.keep_only
    monkeypatch.setattr(updater_versions.Versions, "keep_only", fail)
    person.host.build("1.0.0")
    reason = f"removal: broken; {OLD} is current; the service and the components were not changed"
    person.refused(capsys, reason, asked=True)


def test_a_return_goes_to_the_other_version_and_back(person, capsys) -> None:
    assert person.run() == 0
    person.release.replies.clear()  # So each network call fails.
    for version, other in ((OLD, NEW), (NEW, OLD)):
        assert person.run("--return") == 0
        output = capsys.readouterr().out
        assert f"updater: {other}\nReturn to:                      {version}," in output
        assert (person.current(), person.host.installed()) == (version, [OLD, NEW])
    assert person.asked[1:] == [f"Return to {version} of the updater? [y/N] " for version in (OLD, NEW)]
    person.host.build("1.0.0")
    assert person.run("--return") == 1
    assert '1.0.0, 1.1.0; to use one, read "Change the version of the updater by hand"' in capsys.readouterr().err

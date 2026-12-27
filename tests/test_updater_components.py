"""The command ``upgrade``, with a person, a fake download and a fake systemd."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("fcntl")

from test_updater_exchange import FAKE, NEW, OLD, RECORD, RESTARTING, STOPPED, UNIT, Host  # noqa: E402
from test_updater_exchange import host as exchange_host  # noqa: E402, F401
from test_updater_versions import host as versions_host  # noqa: E402, F401

from privilege_broker import updater, updater_components, updater_exchange, updater_files, updater_versions  # noqa: E402

SECRET = "synthetic-secret"
CHECK = f"""#!{sys.executable} -I
import json, os, pathlib, sys

here = pathlib.Path(__file__).parent
world = json.loads((here / "world").read_text())
opened = [os.path.realpath(f"/proc/self/fd/{{name}}") for name in os.listdir("/proc/self/fd")]
if not any(name.endswith("/releases") for name in opened) or sys.stdin.read():
    sys.exit("the lock is not inherited, or there is an input")
(here / "check").write_text(json.dumps([sys.argv[1:], world["ActiveState"]]))
print(world["check"][1], file=sys.stderr)
sys.exit(world["check"][0])
"""


class Person:
    def __init__(self, host: Host, monkeypatch) -> None:
        self.host, self.versions, self.bin = host, host.versions, host.file.parent
        self.asked, self.answer, self.on_question, self.wanted = [], "y", lambda: None, []
        self.on_fetch = lambda: None
        show = 'elif verb == "show":'
        script = FAKE.replace(show, f'elif verb == "cat":\n    print(world["text"])\n{show}')
        self.write("systemctl", script)
        self.write("systemd-run", CHECK)
        shutil.rmtree(self.versions.base / NEW)
        self.reset()
        monkeypatch.setattr(updater, "_PATH", f"{self.bin}:{os.defpath}")
        monkeypatch.setattr(updater, "_PIN_OWNER", os.geteuid())
        monkeypatch.setattr(updater_components, "_BASE", str(self.versions.base))
        monkeypatch.setattr(updater_components, "_LINK", str(self.versions.link))
        monkeypatch.setattr(updater_components, "_UNIT", UNIT)
        monkeypatch.setattr(updater_files, "fetch", self.fetch)
        monkeypatch.setattr(os, "isatty", lambda _: True)
        monkeypatch.setattr("builtins.input", self.input)

    def write(self, name: str, script: str) -> None:
        (self.bin / name).write_text(script)
        (self.bin / name).chmod(0o755)

    def reset(self, **changes) -> None:
        program = f"{self.versions.link}/bin/privilege-broker-worker"
        world = {
            "ExecStart": f"{{ path={program} ; argv[]={program} {SECRET} ; }}", "User": "agent", "Group": "",
            "EnvironmentFiles": "/etc/a b.env (ignore_errors=no)\nEnvironmentFiles=/etc/c.env (ignore_errors=yes)",
            "DynamicUser": "no", "Environment": "", "text": "[Service]\n#LoadCredential=", "check": [0, ""],
        }
        self.host.reset(**world | changes)

    def input(self, prompt: str) -> str:
        self.asked.append(prompt)
        self.on_question()
        return self.answer

    def fetch(self, version, architecture, wanted, parent) -> Path:
        assert not list(self.versions.base.glob("files-*")) and os.environ["HOME"] == parent
        self.wanted.append((version, architecture, wanted))
        self.on_fetch()
        return Path(shutil.copytree(self.versions.files, f"{parent}/files-new"))

    def calls(self) -> list[str]:
        return [verb for verb, _ in self.host.world()["calls"] if verb != "cat"]

    def upgrade(self, version: str = NEW, *options: str) -> int:
        return updater.main(["upgrade", version, *options])


@pytest.fixture
def person(exchange_host, monkeypatch) -> Person:  # noqa: F811
    return Person(exchange_host, monkeypatch)


def refused(person: Person, capsys, reason: str, *arguments: str, asked: bool = False) -> str:
    """The command fails with *reason* and stops nothing. The earlier version stays current."""
    assert person.upgrade(*arguments) == 1
    output = capsys.readouterr()
    assert reason in output.err and SECRET not in output.out + output.err
    assert (bool(person.asked), person.calls(), person.host.current()) == (asked, [], OLD)
    assert not list(person.versions.base.glob("files-*"))
    return output.err


def test_a_person_updates_the_components(person, capsys, monkeypatch) -> None:
    person.versions.build("1.0.0")
    (person.versions.base / "files-old").mkdir()
    monkeypatch.setattr(os, "uname", lambda: type("", (), {"machine": "x86_64"}))
    assert person.upgrade(NEW, "--with-mcp-server") == 0
    output = capsys.readouterr().out
    for text in (
        f"Current version: {OLD}\n", f"New version:     {NEW}\n", f"/releases/tag/v{NEW}\n", "Update the broker first",
        f"{NEW} is current, and {UNIT} ran for", f"The bridge uses {NEW} from", "A running MCP server keeps",
    ):  # fmt: skip
        assert text in output
    assert person.wanted == [(NEW, "amd64", ["wheels", "mcp-server"])] and person.asked == [f"Install {NEW}? [y/N] "]
    assert output.count(f"{UNIT} stops now") == 1
    person.host.assert_done(NEW, True)
    assert person.host.versions.installed() == [OLD, NEW]
    assert not list(person.versions.base.glob("files-*"))
    arguments, state = json.loads((person.bin / "check").read_text())
    options = ["User=agent", "EnvironmentFile=/etc/a b.env", "EnvironmentFile=-/etc/c.env"]
    program = f"{person.versions.base}/{NEW}/bin/privilege-broker-worker"
    assert arguments[5:] == [*(f"--property={option}" for option in options), "--", program, "--check"]
    assert {"--wait", "--pipe"} < set(arguments) and state == "active"  # The present worker still ran.
    assert person.upgrade("1.3.0") == 0 and person.wanted[-1][2] == ["wheels", "mcp-server"]  # It has one now.


@pytest.mark.parametrize("version", [NEW, "1.3.0"])
def test_an_update_keeps_the_mcp_server_of_the_other_version(person, capsys, version) -> None:
    person.versions.build(NEW, mcp_server=True)  # As after a return to the earlier version.
    assert person.upgrade(version) == 0
    assert "MCP server:      yes\n" in capsys.readouterr().out
    assert person.wanted[-1][2] == ["wheels", "mcp-server"]
    assert (person.versions.base / version / "bin/privilege-broker-mcp").exists()


@pytest.mark.parametrize(("change", "arguments", "reason"), [
    ({"_PIN_OWNER": -1}, (), "upgrade: it must run as root"),
    ({"terminal": 0}, (), "a person must run it in a terminal"),
    ({"terminal": 1}, (), "a person must run it in a terminal"),
    ({}, (f"v{NEW}",), "it needs a version X.Y.Z"),
    ({}, ("1.0.9",), f"1.0.9 is older than {OLD}, which is current; nothing was changed"),
    ({}, (OLD, "--with-mcp-server"), "is current without an MCP server"),
    ({"LoadState": "not-found", **STOPPED}, (NEW, "--worker-unit", UNIT), f"there is no unit {UNIT}; {OLD}"),
    (RESTARTING, (), "must first run or be stopped"),
    ({"ExecStart": f"{{ path=/usr/bin/env ; argv[]=env A={SECRET} ; }}"}, (), "so it would not change"),
    ({"ExecStart": ""}, (), "does not start a program in"),
])  # fmt: skip
def test_a_wrong_request_is_refused(person, monkeypatch, capsys, change, arguments, reason) -> None:
    monkeypatch.setattr(updater, "_PIN_OWNER", change.get("_PIN_OWNER", os.geteuid()))
    monkeypatch.setattr(os, "isatty", lambda descriptor: descriptor != change.get("terminal"))
    person.reset(**change)
    refused(person, capsys, reason, *arguments)


def test_without_consent_or_a_newer_version_nothing_changes(person, capsys) -> None:
    person.answer = ""
    refused(person, capsys, f"no consent, so nothing was changed; the current version is {OLD}", asked=True)
    assert person.wanted == [] and person.upgrade(OLD) == 0
    assert "is current already. Nothing was changed, and the worker was not checked" in capsys.readouterr().out


@pytest.mark.parametrize("change", [STOPPED, {"User": "other"}, {"Environment": f"A={SECRET}"}])
def test_a_change_during_the_question_is_refused(person, capsys, change) -> None:
    person.on_question = lambda: person.host.set(**change)
    refused(person, capsys, "changed during the question", asked=True)
    assert person.wanted == []


@pytest.mark.parametrize(("reply", "reason"), [
    ([2, f"Traceback {SECRET}\nprivilege-broker-worker: A is not set"], f"settings of {UNIT}: A is not set; {OLD}"),
    ([1, SECRET], "status 1, without a reason that can be shown"),
    ([2, f"privilege-broker-worker: {'a' * 400}\x1b[2J\x9b8m\u202e"], f"of {UNIT}: {'a' * 292}?[2J?8m?; {OLD}"),
])  # fmt: skip
def test_a_failed_check_stops_nothing(person, capsys, reply, reason) -> None:
    person.reset(check=reply)
    error = refused(person, capsys, reason, asked=True)
    assert error.endswith(f"{OLD} is current; nothing was stopped\n")
    assert person.versions.installed() == [OLD]


@pytest.mark.parametrize(("before", "during"), [
    (STOPPED, {"ActiveState": "active", "MainPID": "8", "version": OLD}), ({}, STOPPED),
])  # fmt: skip
def test_a_worker_that_changes_during_the_download_is_not_stopped(person, capsys, before, during) -> None:
    person.reset(**before)
    person.on_fetch = lambda: person.host.set(**during)
    assert person.upgrade() == 1
    output = capsys.readouterr()
    reason = "exchange: the version or the worker changed; run the command again"
    assert output.err.endswith(f"failed: {reason}; {OLD} is current; nothing was stopped\n")
    assert "stops now" not in output.out and person.calls() == []
    person.host.assert_done(OLD, bool(before))
    assert person.versions.installed() == [OLD]


def test_a_current_version_that_changes_during_the_download_stays(person, capsys) -> None:
    def change() -> None:
        person.versions.link.unlink()
        person.versions.link.symlink_to(person.versions.base / "1.1.5")

    person.versions.build("1.1.5")
    person.on_fetch = change
    assert person.upgrade() == 1
    output = capsys.readouterr()
    assert output.err.endswith("worker changed; run the command again; 1.1.5 is current; nothing was stopped\n")
    assert "stops now" not in output.out and person.calls() == [] and person.host.current() == "1.1.5"
    assert person.versions.installed() == [OLD, "1.1.5"]


def test_an_interrupted_download_stops_nothing(person, capsys, monkeypatch) -> None:
    def fetch(*_):
        raise KeyboardInterrupt

    monkeypatch.setattr(updater_files, "fetch", fetch)
    refused(person, capsys, f"interrupted; {OLD} is current; nothing was stopped", asked=True)


@pytest.mark.parametrize(("change", "reason"), [
    ({"Environment": f"A={SECRET}"}, "Environment"), ({"DynamicUser": "yes"}, "DynamicUser"),
    ({"text": f"[Service]\n SetCredential=a:{SECRET}"}, "credentials"),
])  # fmt: skip
def test_a_check_that_cannot_run_is_not_a_passed_check(person, capsys, change, reason) -> None:
    person.reset(**change)
    assert person.upgrade() == 0
    output = capsys.readouterr().out
    assert f"does NOT run, because it cannot repeat these settings of {UNIT}: {reason}\n" in output
    assert SECRET not in output and not (person.bin / "check").exists()


def test_an_account_with_the_name_no_is_repeated(person) -> None:
    person.reset(User="no", Group="no")
    assert person.upgrade() == 0
    arguments = json.loads((person.bin / "check").read_text())[0]
    assert {"--property=User=no", "--property=Group=no"} <= set(arguments)


def test_a_host_without_a_worker_has_no_check(person, capsys) -> None:
    person.reset(**STOPPED | {"LoadState": "not-found"})
    assert person.upgrade() == 0
    output = capsys.readouterr().out
    assert f"Worker:          there is no unit {UNIT}\n" in output
    assert f"does NOT run, because this host has no {UNIT}" in output
    assert f"{NEW} is current, and there is no unit {UNIT}" in output
    assert person.host.current() == NEW and not (person.bin / "check").exists()


@pytest.mark.parametrize("during", [False, True])
def test_an_earlier_exchange_that_is_not_complete_is_only_undone(person, capsys, during) -> None:
    def interrupted() -> None:
        person.host.record.write_text(json.dumps(RECORD))
        person.host.record.chmod(0o600)

    person.on_question = interrupted if during else person.on_question
    during or interrupted()
    assert person.upgrade() == 1
    error = capsys.readouterr().err
    assert f"only went back: {OLD} is current" in error and "run the command again" in error
    assert person.wanted == [] and len(person.asked) == during
    person.host.assert_done(OLD, True)


def test_a_failed_trial_is_a_failure(person, capsys) -> None:
    person.reset(broken=[NEW])
    assert person.upgrade() == 1
    output = capsys.readouterr()
    assert f"the update to {NEW} failed: worker: " in output.err and f"; {OLD} is current, and" in output.err
    assert "The bridge uses" not in output.out
    person.host.assert_done(OLD, True)
    assert person.versions.installed() == [OLD]


@pytest.mark.parametrize("change", [{"check": [2, ""]}, {"broken": [NEW]}])
def test_a_failure_keeps_each_version_from_before(person, change) -> None:
    person.versions.build("1.0.0")
    person.reset(**change)
    assert person.upgrade() == 1 and person.versions.installed() == ["1.0.0", OLD]
    person.versions.build(NEW)
    person.reset(**change)
    assert person.upgrade() == 1 and person.versions.installed() == ["1.0.0", OLD, NEW]


def test_a_failure_that_needs_a_person_keeps_all_versions(person, capsys) -> None:
    person.reset(broken=[OLD, NEW])
    assert person.upgrade() == 1
    assert "a person must act" in capsys.readouterr().err
    assert person.host.record.exists() and person.versions.installed() == [OLD, NEW]


def test_a_new_version_that_is_current_stays_after_a_failure(person, capsys, monkeypatch) -> None:
    remove = updater_exchange._remove_record

    def fail(versions) -> None:
        remove(versions)
        raise updater.UpdaterError("record: synthetic")

    monkeypatch.setattr(updater_exchange, "_remove_record", fail)
    assert person.upgrade() == 1
    error = capsys.readouterr().err
    assert f"record: synthetic; {NEW} is current" in error and "not removed" not in error
    person.host.assert_done(NEW, True)
    assert person.versions.installed() == [OLD, NEW]


def test_a_failed_removal_does_not_hide_the_first_failure(person, capsys, monkeypatch) -> None:
    def fail(*_):
        raise updater.UpdaterError("removal: synthetic")

    monkeypatch.setattr(updater_versions.Versions, "keep_only", fail)
    person.reset(check=[2, "privilege-broker-worker: A is not set"])
    error = refused(person, capsys, "A is not set", asked=True)
    assert error.endswith(f"nothing was stopped.\n{NEW} was not removed: removal: synthetic\n")


def test_a_failed_removal_does_not_hide_the_success(person, capsys, monkeypatch) -> None:
    def fail(*_):
        raise updater.UpdaterError("removal: synthetic")

    monkeypatch.setattr(updater_versions.Versions, "keep_only", fail)
    assert person.upgrade() == 0
    assert "Older versions were not removed: removal: synthetic" in capsys.readouterr().out


def test_a_first_version_needs_the_link_path_and_a_stopped_worker(person, capsys) -> None:
    script = (person.bin / "systemctl").read_text()
    person.write("systemctl", script.replace('os.path.basename(os.readlink(here.parent / "current"))', "None"))
    link = person.versions.link
    link.unlink()
    link.mkdir()
    assert person.upgrade() == 1
    error = capsys.readouterr().err
    assert f'only if "systemctl is-active {UNIT}" says "active" or "activating" before them' in error
    assert f"  mv {link} {link}-before\n" in error
    link.rmdir()
    assert person.upgrade() == 1
    assert "there is no version to go back to" in capsys.readouterr().err
    assert person.asked == [] and not link.is_symlink()
    shutil.rmtree(person.versions.base / OLD)
    person.host.set(**STOPPED, check=[2, ""])
    assert person.upgrade() == 1  # It is the only version, so it stays for the next try.
    assert "not removed" not in capsys.readouterr().err and person.host.versions.installed() == [NEW]
    person.host.set(check=[0, ""])
    assert person.upgrade() == 0
    assert person.host.versions.installed() == [NEW]


def test_a_closed_terminal_does_not_change_the_status() -> None:
    program = "from privilege_broker import updater; updater._report('a'); updater._report('b', error=True)"
    with open("/dev/full", "wb") as full:
        assert subprocess.run([sys.executable, "-c", program], stdout=full, stderr=full, timeout=60).returncode == 0

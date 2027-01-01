"""The commands ``upgrade`` and ``return``, with a person, a fake download and a fake systemd."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("fcntl")

from test_updater_exchange import FAKE, NEW, OLD, RECORD, RESTARTING, STOPPED, UNIT, Host  # noqa: E402
from test_updater_exchange import host as exchange_host  # noqa: E402, F401
from test_updater_self import AFTER_LINK, BEFORE_LINK, OLDEST, Killed, ends  # noqa: E402
from test_updater_versions import host as versions_host  # noqa: E402, F401

from privilege_broker import updater, updater_components, updater_exchange, updater_files, updater_versions  # noqa: E402

SECRET = "synthetic-secret"
TOO_OLD = "error: unrecognized arguments: --check"
CHECK = f"""#!{sys.executable} -I
import json, os, pathlib, sys

here = pathlib.Path(__file__).parent
world = json.loads((here / "world").read_text())
opened = [os.path.realpath(f"/proc/self/fd/{{name}}") for name in os.listdir("/proc/self/fd")]
if not any(name.endswith("/releases") for name in opened) or sys.stdin.read():
    sys.exit("the lock is not inherited, or there is an input")
(here / "check").write_text(json.dumps([sys.argv[1:], world["ActiveState"]]))
print(world["check"][1], file=sys.stderr)
if world["check"][0] == 0:
    print("privilege-broker-worker: check passed")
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

    def fetch(self, version, architecture, wanted, parent, source, *, github_token=None) -> Path:
        assert not list(self.versions.base.glob("files-*")) and os.environ["HOME"] == parent
        self.wanted.append((version, architecture, wanted))
        self.source, self.github_token = source, github_token
        self.on_fetch()
        return Path(shutil.copytree(self.versions.files, f"{parent}/files-new"))

    def calls(self) -> list[str]:
        return [verb for verb, _ in self.host.world()["calls"] if verb != "cat"]

    def upgrade(self, version: str = NEW, *options: str) -> int:
        return updater.main(["upgrade", version, *options])

    def go_to_other(self, *options: str) -> int:
        return updater.main(["return", *options])


@pytest.fixture
def person(exchange_host, monkeypatch) -> Person:  # noqa: F811
    return Person(exchange_host, monkeypatch)


@pytest.fixture
def two(person) -> Person:
    """Both versions are complete, and the older one is current."""
    person.versions.build(NEW)
    return person


def refused(person: Person, capsys, reason: str, *arguments: str, asked: bool = False, command=Person.upgrade) -> str:
    """The command fails with *reason* and stops nothing. The earlier version stays current."""
    assert command(person, *arguments) == 1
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
    assert "Files from:      GitHub\n" in output and person.source is None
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
    ({}, ("1.0.9",), f"1.0.9 is older than {OLD}, which is current; nothing was changed. The command return goes"),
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
    ([1, "Failed to connect to bus: No such file or directory"],
     "check: systemd-run cannot connect to the system bus: No such file or directory; "),
    ([1, f"Failed to connect to bus: {SECRET}"], "status 1, without a reason that can be shown"),
    ([1, f"{SECRET}\nFailed to connect to bus: No such file or directory"], "status 1, without a reason"),
    ([2, f"usage: x\nprivilege-broker-worker: {TOO_OLD}"], "is too old to have --check, so nothing is known about"),
    ([1, f"privilege-broker-worker: {TOO_OLD}"], f"settings of {UNIT}: {TOO_OLD}"),  # Not from argparse.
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


@pytest.mark.parametrize(("reply", "reason"), [
    ([2, f"Traceback {SECRET}\nprivilege-broker-worker: A is not set"], f"settings of {UNIT}: A is not set; to go"),
    ([2, f"usage: x\nprivilege-broker-worker: {TOO_OLD}"], "is too old to have --check, so nothing is known about"),
])  # fmt: skip
def test_a_failed_check_of_a_return_names_the_way_by_hand(two, capsys, reply, reason) -> None:
    two.reset(check=reply)
    error = refused(two, capsys, reason, asked=True, command=Person.go_to_other)
    way = 'to go back without this check, read "Change the version by hand" in docs/component-updates.md'
    assert error.endswith(f"; {way}; {OLD} is current; nothing was stopped\n")


def test_an_interrupted_download_stops_nothing(person, capsys, monkeypatch) -> None:
    def fetch(*_, **__):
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


def test_upgrade_with_github_token_file(person, tmp_path, capsys, monkeypatch) -> None:
    token, token_file = "ghp_synthUpgradeToken", tmp_path / "github-token"
    token_file.write_text(f"{token}\n")
    token_file.chmod(0o600)
    above = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=os.getuid())
    monkeypatch.setattr(updater_files, "_ROOT_UID", os.getuid())
    monkeypatch.setattr(updater_files, "_status", lambda p: above if p in tmp_path.parents else os.lstat(p))
    assert person.upgrade(NEW, "--github-token-file", str(token_file)) == 0
    output = capsys.readouterr()
    assert person.github_token == token and token not in output.out + output.err
    assert all(token not in value for value in os.environ.values())


def test_upgrade_refuses_token_file_with_from_or_bad_mode(person, tmp_path, capsys, monkeypatch) -> None:
    token_file = tmp_path / "github-token"
    token_file.write_text("ghp_synthUpgradeToken\n")
    token_file.chmod(0o644)
    above = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=os.getuid())
    monkeypatch.setattr(updater_files, "_ROOT_UID", os.getuid())
    monkeypatch.setattr(updater_files, "_status", lambda p: above if p in tmp_path.parents else os.lstat(p))
    refused(person, capsys, "--from", NEW, "--from", str(tmp_path), "--github-token-file", str(token_file))
    refused(person, capsys, "github token:", NEW, "--github-token-file", str(token_file))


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


def test_a_first_version_needs_the_link_path_and_a_stopped_worker(person, capsys, monkeypatch, tmp_path) -> None:
    script = (person.bin / "systemctl").read_text()
    person.write("systemctl", script.replace('os.path.basename(os.readlink(here.parent / "current"))', "None"))
    link = person.versions.link
    link.unlink()
    link.mkdir()
    assert person.upgrade() == 1
    error = capsys.readouterr().err
    assert f'only if "systemctl is-active {UNIT}" says "active" or "activating" before them' in error
    assert f"  mv {link} {link}-before\n  run upgrade {NEW}\n" in error
    for command, words in ((("upgrade", NEW), NEW), (("return",), "X.Y.Z")):
        assert updater.main([*command, "--worker-unit", "my-worker.service"]) == 1
        steps = f"  run upgrade {words} --worker-unit my-worker.service\n  systemctl start my-worker.service\n"
        assert steps in capsys.readouterr().err
    monkeypatch.chdir(tmp_path)  # The person can change the directory before the next run.
    options = ("--from", "my files", "--with-mcp-server", "--worker-unit", "my-worker.service")
    assert person.upgrade(NEW, *options) == 1
    words = f"{NEW} --from '{tmp_path}/my files' --with-mcp-server --worker-unit my-worker.service"
    assert f"  run upgrade {words}\n" in capsys.readouterr().err
    monkeypatch.setattr(updater_files, "_read_github_token", lambda path: "ghp_synthValue")
    assert person.upgrade(NEW, "--github-token-file", "/etc/token") == 1
    assert f"  run upgrade {NEW} --github-token-file /etc/token" in capsys.readouterr().err
    assert person.upgrade(NEW, "--from", "files\x1b[2J") == 1  # No quoting makes it safe on a terminal.
    error = capsys.readouterr().err
    assert "upgrade: the path of --from has a character that a terminal cannot show" in error and "\x1b" not in error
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


def test_the_question_names_the_directory_of_the_copied_files(person, capsys, monkeypatch) -> None:
    monkeypatch.chdir(person.bin)
    assert person.upgrade(NEW, "--from", "../copied") == 0
    source = str(person.bin.parent / "copied")
    assert f"Files from:      the directory {source!r}, without a network\n" in capsys.readouterr().out
    assert person.source == source


def test_argparse_still_refuses_an_unknown_check_with_this_text() -> None:
    program = "import argparse; argparse.ArgumentParser(prog='privilege-broker-worker').parse_args(['--check'])"
    result = subprocess.run([sys.executable, "-c", program], capture_output=True, text=True, timeout=60)
    line = f"privilege-broker-worker: {updater_components._NO_CHECK}"
    assert (result.returncode, result.stderr.splitlines()[-1]) == (2, line)


@pytest.mark.parametrize("ran", [True, False])
def test_the_check_of_a_stopped_worker_has_its_state_directory(person, ran) -> None:
    person.reset(StateDirectory="agent", StateDirectoryMode="0700", **{} if ran else STOPPED)
    assert person.upgrade() == 0
    arguments, _ = json.loads((person.bin / "check").read_text())
    options = {"--property=StateDirectory=agent", "--property=StateDirectoryMode=0700"}
    assert options & set(arguments) == (set() if ran else options)


@pytest.mark.parametrize("state", [{}, RESTARTING, STOPPED])
def test_a_person_returns_to_the_other_version_and_back(two, capsys, monkeypatch, state) -> None:
    monkeypatch.setattr(updater_files, "fetch", None)  # No network.
    two.reset(**state)
    (two.versions.base / OLD / "bin/privilege-broker-mcp").touch()
    assert two.go_to_other() == 0
    output = capsys.readouterr().out
    for text in (
        f"Current version: {OLD}\nReturn to:       {NEW}\n", f"no, but {OLD} has it", f"must permit {NEW}: it works",
        f"{NEW} is current, and {UNIT} ran for" if state != STOPPED else "stays stopped, so there was no trial",
        "A running MCP server keeps",
    ):  # fmt: skip
        assert text in output
    assert two.asked == [f"Return to {NEW}? [y/N] "] and (UNIT + " stops now" in output) == (state != STOPPED)
    two.host.assert_done(NEW, state != STOPPED)
    program = f"{two.versions.base}/{NEW}/bin/privilege-broker-worker"
    assert json.loads((two.bin / "check").read_text())[0][-2:] == [program, "--check"]
    assert two.go_to_other() == 0 and two.host.current() == OLD
    assert two.host.versions.installed() == [OLD, NEW]


def test_a_return_needs_a_person_and_the_consent(two, monkeypatch, capsys) -> None:
    two.answer = ""
    refused(two, capsys, "return: no consent, so nothing was changed", asked=True, command=Person.go_to_other)
    two.asked.clear()
    two.reset(LoadState="not-found", **STOPPED)
    refused(two, capsys, "there is no unit other", "--worker-unit", "other", command=Person.go_to_other)
    monkeypatch.setattr(os, "isatty", lambda _: False)
    refused(two, capsys, "return: a person must run it in a terminal", command=Person.go_to_other)
    monkeypatch.setattr(updater, "_PIN_OWNER", -1)
    refused(two, capsys, "return: it must run as root", command=Person.go_to_other)


def test_a_return_needs_one_other_version(person, capsys) -> None:
    back = Person.go_to_other
    (person.versions.base / NEW).mkdir()  # Not complete.
    refused(person, capsys, f"there is no other installed version; {OLD} is current, and nothing", command=back)
    person.versions.build("1.0.0")
    person.versions.build(NEW)
    refused(person, capsys, f"more than one other installed version: 1.0.0, {NEW}; to use one", command=back)
    for version in ("1.0.0", NEW):
        shutil.rmtree(person.versions.base / version)
    person.versions.link.unlink()
    script = (person.bin / "systemctl").read_text()
    person.write("systemctl", script.replace('os.path.basename(os.readlink(here.parent / "current"))', "None"))
    assert back(person) == 1 and "return: no version is current" in capsys.readouterr().err
    assert person.asked == []


@pytest.mark.parametrize("change", ["worker", "versions"])
def test_a_change_during_the_question_of_a_return_is_refused(two, capsys, change) -> None:
    other = {"worker": lambda: two.host.set(**STOPPED), "versions": lambda: two.versions.build("1.3.0")}
    two.on_question = other[change]
    refused(two, capsys, "return: the version or the worker changed", asked=True, command=Person.go_to_other)


@pytest.mark.parametrize(("before", "during"), [
    (STOPPED, {"ActiveState": "active", "MainPID": "8", "version": OLD}), ({}, STOPPED), (RESTARTING, STOPPED),
    ({}, "1.1.5"),  # Another version is current.
])  # fmt: skip
def test_a_change_during_the_check_of_a_return_stops_nothing(two, capsys, monkeypatch, before, during) -> None:
    check, current = updater_components._check, during if isinstance(during, str) else OLD

    def change(*arguments) -> None:
        check(*arguments)
        if current == OLD:
            return two.host.set(**during)
        arguments[0].build(current, two.versions.files, mcp_server=False)  # With the lock of this run.
        two.versions.link.unlink()
        two.versions.link.symlink_to(two.versions.base / current)

    two.reset(**before)
    monkeypatch.setattr(updater_components, "_check", change)
    assert two.go_to_other() == 1
    output = capsys.readouterr()
    reason = "exchange: the version or the worker changed; run the command again"
    end = f"the return to {NEW} failed: {reason}; {current} is current; nothing was stopped\n"
    assert output.err.endswith(end) and "stops now" not in output.out
    assert two.calls() == [] and two.host.current() == current and not two.host.record.exists()
    assert two.versions.installed() == sorted({OLD, NEW, current})


def test_a_return_first_completes_an_earlier_exchange(two, capsys) -> None:
    two.host.record.write_text(json.dumps(RECORD))
    two.host.record.chmod(0o600)
    assert two.go_to_other() == 1
    error = capsys.readouterr().err
    assert f"only went back: {OLD} is current" in error and "only if you want the other version" in error
    assert two.asked == []
    two.host.assert_done(OLD, True)


def test_a_failed_return_needs_a_person(two, capsys) -> None:
    two.reset(broken=[NEW])
    assert two.go_to_other() == 1
    error = capsys.readouterr().err
    assert f"the return to {NEW} failed: worker: " in error and f"; {NEW} is current; a person must act" in error
    assert two.host.record.exists()


# Where a run ends, in the form of test_updater_self.
BEFORE = {
    "record": (os, "rename", 1, "upgrade.json", True), "build": BEFORE_LINK["build"],
    "built": (os, "rename", 1, "exchange.json", False),
}  # fmt: skip
OPEN = {"open": (os, "rename", 1, "exchange.json", True), "link": AFTER_LINK["link"]}
AFTER = {"accepted": (os, "unlink", 0, "exchange.json", True)}
AFTER |= {point: AFTER_LINK[point] for point in ("removal", "files", "removed")}


def end(person: Person, monkeypatch, point: str) -> Path:
    """Kill an update at *point*, and return the path of its record."""
    with ends(monkeypatch, point, Killed, BEFORE | OPEN | AFTER), pytest.raises(Killed):
        person.upgrade()
    return person.versions.base / "upgrade.json"


@pytest.mark.parametrize("repeats", [False, True])
@pytest.mark.parametrize("point", [*BEFORE, *OPEN, *AFTER])
def test_a_return_finds_its_version_after_a_kill(person, monkeypatch, capsys, point, repeats) -> None:
    person.versions.build(OLDEST)
    record = end(person, monkeypatch, point)
    assert record.exists() and person.host.current() == (NEW if point in AFTER or point == "link" else OLD)
    if point in OPEN:  # This run only goes back.
        assert (person.upgrade() if repeats else person.go_to_other()) == 1
        assert f"only went back: {OLD} is current" in capsys.readouterr().err and len(person.asked) == 1
        person.host.assert_done(OLD, True)
    if repeats:
        assert person.upgrade() == 0
        person.host.assert_done(NEW, True)
        assert person.versions.installed() == [OLD, NEW]
    assert person.go_to_other() == 0
    assert "This run first put the versions in order." in capsys.readouterr().out
    version, installed = (OLD, [OLD, NEW]) if repeats or point in AFTER else (OLDEST, [OLDEST, OLD])
    person.host.assert_done(version, True)
    assert person.versions.installed() == installed and not record.exists()


@pytest.mark.parametrize("point", ["build", "current", "link"])
def test_an_interrupted_first_installation_has_no_return(person, monkeypatch, capsys, point) -> None:
    script = (person.bin / "systemctl").read_text()
    person.write("systemctl", script.replace('os.path.basename(os.readlink(here.parent / "current"))', "None"))
    person.host.set(**STOPPED)
    person.versions.link.unlink()
    shutil.rmtree(person.versions.base / OLD)
    points = BEFORE | AFTER_LINK | {"current": BEFORE_LINK["built"]}
    with ends(monkeypatch, point, Killed, points), pytest.raises(Killed):
        person.upgrade()
    assert person.go_to_other() == 1
    reason = "there is no other installed version" if point == "link" else "no version is current"
    assert f"return: {reason}" in capsys.readouterr().err
    assert person.upgrade() == 0 and person.host.current() == NEW and person.versions.installed() == [NEW]


def without_a_version(person: Person) -> None:
    """No version is current or installed, and the worker is stopped."""
    script = (person.bin / "systemctl").read_text()
    person.write("systemctl", script.replace('os.path.basename(os.readlink(here.parent / "current"))', "None"))
    person.host.set(**STOPPED)
    person.versions.link.unlink()
    shutil.rmtree(person.versions.base / OLD)


@pytest.mark.parametrize("point", ["link", "removal", "files"])
def test_a_return_never_offers_a_first_version_that_failed(person, monkeypatch, capsys, point) -> None:
    without_a_version(person)
    person.host.set(check=[2, ""])
    assert person.upgrade(NEW) == 1 and person.versions.installed() == [NEW]  # It stays, but it was never current.
    person.host.set(check=[0, ""])
    points = AFTER_LINK | {
        "removal": (updater_versions.Versions, "_remove", 1, NEW, False), "files": (shutil, "rmtree", 0, NEW, False),
    }  # fmt: skip
    with ends(monkeypatch, point, Killed, points), pytest.raises(Killed):
        person.upgrade("1.3.0")
    assert person.host.current() == "1.3.0"
    person.asked.clear()
    assert person.go_to_other() == 1
    assert "return: there is no other installed version; 1.3.0 is current" in capsys.readouterr().err
    assert person.asked == [] and person.versions.installed() == ["1.3.0"]
    # An earlier updater cannot read the record of a first installation, so it must be gone now.
    assert not (person.versions.base / "upgrade.json").exists()
    assert person.upgrade("1.4.0") == 0 and person.go_to_other() == 0  # 1.3.0 was accepted.
    assert person.host.current() == "1.3.0" and person.versions.installed() == ["1.3.0", "1.4.0"]


@pytest.mark.parametrize("before", ["missing", "missing, then used", "empty", "used"])
def test_a_failed_first_download_leaves_no_new_directory(person, monkeypatch, capsys, before) -> None:
    without_a_version(person)
    base = person.versions.base
    shutil.rmtree(base)
    if before in ("empty", "used"):
        base.mkdir(mode=0o755)
    if before == "used":
        (base / "synthetic").touch()

    def fetch(*_, **__):
        if before == "missing, then used":
            (base / "synthetic").touch()
        raise updater.UpdaterError("files: synthetic failure")

    monkeypatch.setattr(updater_files, "fetch", fetch)
    assert person.upgrade() == 1
    assert "files: synthetic failure; no version is current" in capsys.readouterr().err
    assert base.exists() == (before != "missing") and (base / "synthetic").exists() == ("used" in before)
    person.answer = ""
    assert person.upgrade() == 1 and "no consent" in capsys.readouterr().err
    assert base.exists() == (before != "missing")


def test_a_version_from_before_stays_after_a_kill(two, monkeypatch) -> None:
    record = end(two, monkeypatch, "built")
    assert two.go_to_other() == 0 and two.versions.installed() == [OLD, NEW] and not record.exists()
    two.host.assert_done(NEW, True)


def test_a_failed_removal_is_repeated_by_the_return(person, capsys, monkeypatch) -> None:
    person.versions.build(OLDEST)
    with ends(monkeypatch, "removal", OSError("broken"), AFTER):
        assert person.upgrade() == 0
        assert "Older versions were not removed: removal: broken" in capsys.readouterr().out
        assert person.go_to_other() == 1 and len(person.asked) == 1
        error = capsys.readouterr().err
        assert f"removal: broken; {NEW} is current; an earlier update is not complete; read" in error
    assert person.go_to_other() == 0 and person.versions.installed() == [OLD, NEW]
    person.host.assert_done(OLD, True)


@pytest.mark.parametrize("command", [Person.upgrade, Person.go_to_other])
def test_an_unreadable_record_is_refused(two, capsys, command) -> None:
    record = two.versions.base / "upgrade.json"
    record.write_text(f'{{"earlier": "{OLD}", "new": "../x", "installed": false}}')
    record.chmod(0o600)
    error = refused(two, capsys, "upgrade.json cannot be used", command=command)
    assert '"Change the version by hand" in docs/component-updates.md' in error
    assert record.exists() and two.versions.installed() == [OLD, NEW]


def test_only_an_update_with_a_way_back_has_a_record(person) -> None:
    record, found = person.versions.base / "upgrade.json", []
    person.on_fetch = lambda: found.append(record.exists())
    person.reset(broken=[NEW])
    assert person.upgrade() == 1 and not record.exists()
    script = (person.bin / "systemctl").read_text()
    person.write("systemctl", script.replace('os.path.basename(os.readlink(here.parent / "current"))', "None"))
    person.host.set(**STOPPED)
    person.versions.link.unlink()
    assert person.upgrade() == 0 and person.host.current() == NEW
    assert found == [True, False] and not record.exists()


def test_from_inside_staging_files_directory_is_refused_without_deletion(person, capsys, tmp_path) -> None:
    staging, link = person.versions.base / "files-operator", tmp_path / "from-link"
    (sub := staging / "sub").mkdir(parents=True)
    (sentinel := sub / "keep").write_text("do not delete")
    link.symlink_to(staging)
    for candidate in (staging, sub, link):
        assert person.upgrade(NEW, "--from", str(candidate)) == 1
        assert "files-*" in capsys.readouterr().err and not person.asked and sentinel.exists()
    with person.versions.open() as versions, pytest.raises(updater.UpdaterError, match=r"files-\*"):
        updater_components._build(versions, NEW, [updater_files.PACKAGE], str(staging))
    assert sentinel.exists()


@pytest.mark.parametrize("bad_unit", ["bad; touch /tmp/x\n", "bad\x1b[2J", ""])
@pytest.mark.parametrize("command", [("upgrade", NEW), ("return",)])
def test_first_use_refuses_invalid_worker_unit(person, capsys, bad_unit, command) -> None:
    person.versions.link.unlink()
    person.versions.link.mkdir()
    assert updater.main([*command, "--worker-unit", bad_unit]) == 1
    out, err = capsys.readouterr()
    assert out == "" and "worker: the name of the unit is not valid" in err
    assert not any(s in err for s in ("systemctl", "touch", "\x1b"))


def test_sample_worker_unit_directives_are_checked_and_repeated(person) -> None:
    sample = Path(__file__).parents[1] / "examples/worker/privilege-broker-worker.service"
    keys = {"ProtectSystem", "ProtectHome", "PrivateTmp", "StateDirectory", "StateDirectoryMode"}
    props = dict(
        line.split("=", 1) for line in sample.read_text().splitlines() if "=" in line and line.split("=", 1)[0] in keys
    )
    person.reset(**props, PrivateUsers="no", CacheDirectoryMode="0755", RuntimeDirectoryPreserve="no")
    assert person.upgrade() == 0
    arguments = set(json.loads((person.bin / "check").read_text())[0])
    assert {
        "--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateTmp=yes",
        "--property=ReadWritePaths=-/var/lib/privilege-broker-agent",
    } <= arguments
    skip = ("PrivateUsers", "StateDirectory", "StateDirectoryMode", "CacheDirectoryMode", "RuntimeDirectoryPreserve")
    assert not any(arg.startswith(f"--property={name}=") for arg in arguments for name in skip)


def test_restarting_return_uses_optional_read_write_paths_for_absent_runtime_dir(two, monkeypatch) -> None:
    real_lexists = os.path.lexists
    monkeypatch.setattr(os.path, "lexists", lambda p: False if p == "/run/pb-run" else real_lexists(p))
    two.reset(**RESTARTING, ProtectSystem="strict", RuntimeDirectory="pb-run", RuntimeDirectoryMode="0700")
    assert two.go_to_other() == 0
    arguments = set(json.loads((two.bin / "check").read_text())[0])
    assert {"--property=ProtectSystem=strict", "--property=ReadWritePaths=-/run/pb-run"} <= arguments
    skip = ("RuntimeDirectory", "RuntimeDirectoryMode", "RuntimeDirectoryPreserve")
    assert not any(arg.startswith(f"--property={name}=") for arg in arguments for name in skip)


@pytest.mark.parametrize(("extra", "reason"), [
    ({"ReadWritePaths": "/var/lib/example"}, "ReadWritePaths"), ({"ReadOnlyPaths": "/etc/example"}, "ReadOnlyPaths"),
    ({"InaccessiblePaths": "/root"}, "InaccessiblePaths"), ({"PrivateUsers": "yes"}, "PrivateUsers"),
    ({"ProtectSystem": "strict", "StateDirectory": "a:b"}, "StateDirectory"),
    ({**STOPPED, "RuntimeDirectory": "pb-run", "RuntimeDirectoryPreserve": "restart"}, "RuntimeDirectoryPreserve"),
])
def test_unrepeatable_sandbox_directives_skip_worker_check(person, capsys, extra, reason) -> None:
    person.reset(**extra)
    assert person.upgrade() == 0 and not (person.bin / "check").exists()
    assert f"does NOT run, because it cannot repeat these settings of {UNIT}: {reason}\n" in capsys.readouterr().out


def test_unset_no_sandbox_directives_are_ignored(person) -> None:
    names = ("ProtectSystem", "ProtectHome", "PrivateTmp", "PrivateUsers")
    person.reset(**dict.fromkeys(names, "no"), StateDirectoryMode="0755", RuntimeDirectoryPreserve="no")
    assert person.upgrade() == 0
    args = json.loads((person.bin / "check").read_text())[0]
    skip = (*names, "StateDirectoryMode", "RuntimeDirectoryPreserve")
    assert not any(a.startswith(f"--property={n}=") for a in args for n in skip)


def test_stopped_directory_directives_modes_and_runtime_preserve(person, capsys, monkeypatch) -> None:
    real_lexists = os.path.lexists
    monkeypatch.setattr(os.path, "lexists", lambda p: p == "/run/existing" or real_lexists(p))
    person.reset(**STOPPED, RuntimeDirectory="existing", RuntimeDirectoryPreserve="no")
    assert person.upgrade() == 0 and not (person.bin / "check").exists()
    assert f"cannot repeat these settings of {UNIT}: RuntimeDirectory\n" in capsys.readouterr().out
    person.reset(**STOPPED, RuntimeDirectory="fresh", RuntimeDirectoryMode="0700", RuntimeDirectoryPreserve="no")
    assert person.upgrade() == 0
    fresh_args = set(json.loads((person.bin / "check").read_text())[0])
    assert {"--property=RuntimeDirectory=fresh", "--property=RuntimeDirectoryMode=0700"} <= fresh_args
    assert not any(arg.startswith("--property=RuntimeDirectoryPreserve=") for arg in fresh_args)
    dirs = {
        "RuntimeDirectory": "pb-run", "RuntimeDirectoryMode": "0700", "RuntimeDirectoryPreserve": "yes",
        "CacheDirectory": "pb-cache", "CacheDirectoryMode": "0750", "LogsDirectory": "pb-logs",
        "LogsDirectoryMode": "0750", "ConfigurationDirectory": "pb-conf", "ConfigurationDirectoryMode": "0750",
    }
    person.reset(**STOPPED, **dirs, StateDirectoryMode="0755")
    assert person.upgrade() == 0
    arguments = set(json.loads((person.bin / "check").read_text())[0])
    assert {f"--property={k}={v}" for k, v in dirs.items()} <= arguments
    assert not any(arg.startswith("--property=StateDirectoryMode=") for arg in arguments)


@pytest.mark.parametrize("bad_env_file", [f"/etc/{SECRET}.env", f"/etc/{SECRET}.env (ignore_errors=maybe)"])
def test_malformed_environment_files_fails_closed(person, capsys, bad_env_file) -> None:
    person.reset(EnvironmentFiles=bad_env_file)
    refused(person, capsys, "EnvironmentFiles")
    assert not (person.bin / "check").exists()

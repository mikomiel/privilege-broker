# ruff: noqa: F811
"""``upgrade`` and ``return`` on a node: the sample wrapper, the real dispatcher and a fake systemd."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest

pytest.importorskip("fcntl")

from test_pve_dispatcher import config, private_key  # noqa: E402, F401
from test_updater_components import SECRET, TOO_OLD, Person, person, refused, two  # noqa: E402, F401
from test_updater_exchange import NEW, OLD, STOPPED, UNIT  # noqa: E402
from test_updater_exchange import host as exchange_host  # noqa: E402, F401
from test_updater_versions import host as versions_host  # noqa: E402, F401

from privilege_broker import updater_components  # noqa: E402
from privilege_broker.pve.authorization import POLICY_DISPATCHER, POLICY_PRINCIPAL  # noqa: E402
from privilege_broker.pve.dispatcher import ClaimStore  # noqa: E402

SAMPLE = Path(__file__).parents[1] / "examples/node/pve-typed-dispatcher"
CLAIMS = "/var/lib/privilege-broker-dispatcher/claims.sqlite3"
BOTH = pytest.mark.parametrize("command", [Person.upgrade, Person.go_to_other])
# As systemd, it gives "$" for "$$". A variable would be replaced, so it is an error here.
RUN = f"""#!{sys.executable} -I
import json, os, pathlib, subprocess, sys

opened = [os.path.realpath(f"/proc/self/fd/{{name}}") for name in os.listdir("/proc/self/fd")]
if not any(name.endswith("/releases") for name in opened) or sys.stdin.read():
    sys.exit("the lock is not inherited, or there is an input")
pathlib.Path(__file__).with_name("check").write_text(json.dumps(sys.argv[1:]))
command = sys.argv[sys.argv.index("--") + 1 :]
if any("$" in word.replace("$$", "") for word in command):
    sys.exit("systemd replaces a variable")
sys.exit(subprocess.run([word.replace("$$", "$") for word in command]).returncode)
"""


@pytest.fixture
def node(two, config, tmp_path, monkeypatch) -> Person:
    """A node with both versions, without a worker, and with one used lease."""
    two.reset(LoadState="not-found", **STOPPED)
    two.write("systemd-run", RUN)
    for version in (OLD, NEW):
        program = two.versions.base / version / "bin/privilege-broker-dispatcher"
        program.symlink_to(Path(sys.executable).with_name(program.name))
    two.wrapper, two.config = tmp_path / "wrapper", config
    text = SAMPLE.read_text().replace("\nexec ", "\nLIMIT=30\nexec ").rstrip() + ' --command-timeout "$LIMIT"\n'
    for name, path in (
        ("/usr/local/lib/privilege-broker", two.versions.link), ("/etc/pve/lxc", config.lxc_conf_dir),
        ("/etc/privilege-broker/policy.json", config.policy_path), (CLAIMS, config.claim_db_path),
        ("/etc/privilege-broker/lease.pub", config.lease_public_key_path),
    ):  # fmt: skip
        assert text.count(name) == 1
        text = text.replace(name, str(path))
    two.wrapper.write_text(text)
    two.wrapper.chmod(0o755)
    monkeypatch.setattr(updater_components, "_WRAPPER", str(two.wrapper))
    with ClaimStore(config.claim_db_path) as store:
        store.claim("a-lease", "ct.start", 1, 1)
    return two


def change(node: Person, old: str, new: str) -> None:
    text = node.wrapper.read_text()
    assert old in text
    node.wrapper.write_text(text.replace(old, new))


def test_the_names_are_those_of_the_certificates() -> None:
    assert (updater_components._WRAPPER, updater_components._ACCOUNT) == (POLICY_DISPATCHER, POLICY_PRINCIPAL)


@BOTH
def test_the_other_dispatcher_checks_the_node_and_the_claims_stay(node, capsys, tmp_path, command) -> None:
    def files() -> dict:
        found = {path: path.stat() for path in tmp_path.rglob("claims*") if not path.name.endswith(("-wal", "-shm"))}
        return {path: (status.st_ino, status.st_mtime_ns, path.read_bytes()) for path, status in found.items()}

    before, wrapper = files(), node.wrapper.read_text()
    assert list(before) == [node.config.claim_db_path]
    assert command(node) == 0
    output = capsys.readouterr().out
    assert "Dispatcher:      no stop; its policy, lease key and claim database are checked\n" in output
    assert f"The next SSH session uses the dispatcher of {NEW}" in output and node.host.current() == NEW
    arguments = json.loads((node.bin / "check").read_text())
    assert "--property=User=pve-ai-ops" in arguments and "--property=RuntimeMaxSec=60" in arguments
    program = f"{node.versions.base}/{NEW}/bin/privilege-broker-dispatcher --check \\\n"
    assert arguments[-1] == str(node.wrapper) and program in arguments[-2]
    assert (files(), node.wrapper.read_text()) == (before, wrapper)


@BOTH
@pytest.mark.parametrize(("break_it", "reason"), [
    (lambda node: node.config.policy_path.write_text("{}"), ": policy must be an object with version 2"),
    (lambda node: node.config.lease_public_key_path.write_text(SECRET), ": lease public key is unreadable"),
    (lambda node: node.config.claim_db_path.write_text("text" * 99), ": --claim-db cannot be used: file is not"),
    (lambda node: change(node, "exec ", f"echo {SECRET} >&2; exit 1\n"), "status 1, without a reason"),
    # The program did not start.
    (lambda node: change(node, "exec ", "exit 0\n"), "status 0, without a reason"),
    (lambda node: change(node, "exec ", f"echo 'privilege-broker-dispatcher: {TOO_OLD}' >&2; exit 2\n"),
     "is too old to have --check"),
])  # fmt: skip
def test_a_failed_check_changes_nothing(node, capsys, command, break_it, reason) -> None:
    break_it(node)
    assert reason in refused(node, capsys, "check: ", asked=True, command=command)


@BOTH
def test_the_account_must_be_able_to_execute_the_wrapper(node, capsys, monkeypatch, command) -> None:
    # Root can execute each file with one execute bit, so the test removes all of them before the check.
    check = updater_components._check_dispatcher
    monkeypatch.setattr(
        updater_components, "_check_dispatcher", lambda *rest: node.wrapper.chmod(0o644) or check(*rest)
    )
    reason = f"pve-ai-ops cannot read and execute {node.wrapper}; correct the mode"
    refused(node, capsys, reason, asked=True, command=command)


def test_a_worker_and_a_dispatcher_are_both_checked(node, capsys) -> None:
    node.reset()
    worker = node.versions.base / NEW / "bin/privilege-broker-worker"
    node.write(worker, "#!/bin/sh\necho 'privilege-broker-worker: check passed'\n")
    node.config.policy_path.write_text("{}")
    refused(node, capsys, "policy must be an object", asked=True)
    node.write(worker, "#!/bin/sh\necho 'privilege-broker-worker: A is not set' >&2\nexit 1\n")
    refused(node, capsys, f"settings of {UNIT}: A is not set", asked=True)


@BOTH
@pytest.mark.parametrize(("break_it", "reason"), [
    (lambda node: node.wrapper.chmod(0o775), "without group or other write access"),
    (lambda node: node.wrapper.chmod(0o757), "without group or other write access"),
    (lambda node: node.wrapper.chmod(0o644), "no account can execute"),
    (lambda node: change(node, "#!/bin/sh", "#!/usr/bin/python3") or node.wrapper.chmod(0o644), "use chmod 0755"),
    (lambda node: node.wrapper.rename(node.wrapper.with_name("other")) and node.wrapper.symlink_to("other"), "link"),
    (lambda node: node.wrapper.unlink() or node.wrapper.mkdir(), "has the wrong type"),
    (lambda node: change(node, "#!", "#!" + "x" * 16384), "is larger than 16384 bytes"),
    (lambda node: change(node, str(node.config.claim_db_path), f"{node.versions.link}/claims"), "of a version"),
    (lambda node: change(node, "exec ", f"STATE={node.versions.link}/state\nexec "), "of a version"),
    (lambda node: change(node, f"--claim-db {node.config.claim_db_path}", f"--claim {node.versions.link}/c"),
     "of a version"),
    (lambda node: change(node, "exec ", f'cd "{node.versions.base}"\nexec '), "of a version"),
])  # fmt: skip
def test_an_unsafe_wrapper_is_refused_before_the_question(node, capsys, command, break_it, reason) -> None:
    break_it(node)
    assert refused(node, capsys, reason, command=command).startswith("privilege-broker-updater: dispatcher: ")


def test_a_comment_and_a_name_that_only_starts_the_same_are_permitted(node, capsys) -> None:
    link, base = node.versions.link, node.versions.base
    change(node, "exec ", f"  # not {link}/state or {base}\nSTATE={link}-dispatcher-state\nexec ")
    assert node.upgrade() == 0
    assert "claim database are checked\n" in capsys.readouterr().out and node.host.current() == NEW


@BOTH
def test_a_name_in_the_claim_database_cannot_control_the_terminal(node, capsys, command) -> None:
    with contextlib.closing(sqlite3.connect(node.config.claim_db_path)) as database, database:
        database.execute("PRAGMA writable_schema=ON")
        row = ("table", "\x1b[2J\x1b[8m", "claims", 0, "CREATE nonsense")
        database.execute("INSERT INTO sqlite_schema VALUES (?, ?, ?, ?, ?)", row)
    error = refused(node, capsys, "malformed database schema (?[2J?[8m)", asked=True, command=command)
    assert all(character.isprintable() for character in error.replace("\n", ""))


@pytest.mark.parametrize(("old", "new", "reason"), [
    ("#!/bin/sh", "#!/usr/bin/python3", "is not a script of sh or bash"),
    ("#!/bin/sh", "#!/bin/sh\n#\0", "is not a script of sh or bash"),
    ("exec ", "# {program} \nexec ", "exactly once"),
    ("{program} ", "/usr/bin/other ", "exactly once"),
    ("{program} ", '"{program}" ', "exactly once"),
    ("exec ", "exec other # ", "exactly once"),
    ("{program} ", "{program}-other ", "exactly once"),
])  # fmt: skip
def test_a_check_that_cannot_run_is_not_a_passed_check(node, capsys, old, new, reason) -> None:
    program = f"{node.versions.link}/bin/privilege-broker-dispatcher"
    if new.startswith("exec other"):
        change(node, " \\\n", " ")  # One line, so all of it is in the comment.
    change(node, old.replace("{program}", program), new.replace("{program}", program))
    assert node.upgrade() == 0
    output = capsys.readouterr().out
    assert "Dispatcher:      its check does NOT run, because " in output and reason in output
    assert "The dispatcher was not checked." in output and "The next SSH session" not in output
    assert not (node.bin / "check").exists()


@BOTH
def test_a_wrapper_that_changes_during_the_question_is_refused(node, capsys, command) -> None:
    node.on_question = lambda: change(node, "LIMIT=30", "LIMIT=31")
    refused(node, capsys, "changed during the question, or the wrapper", asked=True, command=command)


@pytest.mark.parametrize("mutate", [
    lambda node: change(
        node, ' --command-timeout "$LIMIT"\n',
        f' --command-timeout "$LIMIT" # {node.versions.link}/s {node.versions.base}\n',
    ),
    lambda node: change(node, "#!/bin/sh\n", "#!/bin/sh -e\n"),
    lambda node: change(node, "#!/bin/sh\n", "#!/bin/sh -eu\n"),
    lambda node: change(
        node, f"{node.versions.link}/bin/privilege-broker-dispatcher \\\n",
        f"{node.versions.link}/bin/privilege-broker-dispatcher\\\n",
    ),
    lambda node: change(
        node, "exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \\\n    ",
        'FOO="a#b" BAR=\'c#d\' ',
    ),
    lambda node: change(
        node, "exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \\\n    ", "set -e;",
    ),
    lambda node: node.wrapper.write_text(
        f"#!/bin/sh\n({node.versions.link}/bin/privilege-broker-dispatcher"
        f" --policy {node.config.policy_path} --lease-public-key {node.config.lease_public_key_path}"
        f" --claim-db {node.config.claim_db_path} --lxc-conf-dir {node.config.lxc_conf_dir})\n"
    ),
])
def test_valid_wrapper_forms_are_checked(node, capsys, mutate) -> None:
    mutate(node)
    assert node.upgrade() == 0
    output = capsys.readouterr().out
    assert "claim database are checked\n" in output
    assert (node.bin / "check").exists()
    assert node.host.current() == NEW


@pytest.mark.parametrize("body", [
    'echo " {program} "\nexit 99\n',
    "echo ' {program} '\nexit 99\n",
    "cat >/dev/null <<EOF\n {program} --help\nEOF\nexit 99\n",
    "cat >/dev/null <<-EOF\n {program} --help\n\tEOF\nexit 99\n",
    'MSG="unclosed\n{program} --help\n',
    'echo "$(echo " {program} ")"\nexit 99\n',
])
def test_quoted_heredoc_and_ambiguous_wrappers_do_not_run(node, capsys, body) -> None:
    program = f"{node.versions.link}/bin/privilege-broker-dispatcher"
    node.wrapper.write_text("#!/bin/sh\n" + body.replace("{program}", program))
    assert node.upgrade() == 0
    output = capsys.readouterr().out
    assert "Dispatcher:      its check does NOT run, because " in output
    assert "The dispatcher was not checked." in output
    assert not (node.bin / "check").exists()

"""The command ``approve``: the consent of a person in a terminal, and the report of the update."""

from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import subprocess
from types import SimpleNamespace

import pytest

pytest.importorskip("fcntl")

from test_updater_apply import prepare_host  # noqa: E402
from test_updater_steps import DIGEST, IMAGE, NEW, OLD, OLD_DIGEST, Host  # noqa: E402
from test_updater_units import _arguments  # noqa: E402

from privilege_broker import updater, updater_storage  # noqa: E402
from privilege_broker.updater_storage import State  # noqa: E402

UNIT, TIMER = "broker-updater.service", "broker-updater.timer"
OTHER, NEWER = "sha256:" + "e" * 64, "f" * 64
NEW_LINE = f"{IMAGE}:0.10.0@{DIGEST}\n"
OLD_LINE = f"{IMAGE}:0.9.0@{OLD_DIGEST}\n"


def statement(*digests: str, name: str = IMAGE) -> str:
    subject = [{"name": name, "digest": {"sha256": digest.removeprefix("sha256:")}} for digest in digests]
    return json.dumps({"payload": base64.b64encode(json.dumps({"subject": subject}).encode()).decode()}) + "\n"


class Terminal(Host):
    """The host with a person, a signed tag, and a unit that runs the real ``apply``."""

    def __init__(self, path, monkeypatch) -> None:
        super().__init__(path, monkeypatch)
        prepare_host(self, monkeypatch)
        self.pin.write_text(OLD_LINE)
        self.terminals, self.answer, self.asked, self.on_question = {0, 1}, "y", [], lambda: None
        self.tag, self.schema = statement(DIGEST), '{"database": 14, "release": 15}'
        self.unit, self.timer, self.status, self.starts, self.on_start = "inactive", "active", 0, 0, lambda: None
        self.schema_call, self.real = [], updater._tool
        monkeypatch.setattr(updater, "_tool", self.tool)
        monkeypatch.setattr(os, "isatty", lambda descriptor: descriptor in self.terminals)
        monkeypatch.setattr("builtins.input", self.input)

    def input(self, prompt: str) -> str:
        self.asked.append(prompt)
        self.on_question()
        if self.answer is None:
            raise EOFError
        return self.answer

    def tool(self, step, program, arguments, *args, **options):
        name = arguments[-1]
        if program == updater._COSIGN and name == f"{IMAGE}:0.10.0":
            reply = self.tag
        elif "schema" in arguments:
            self.schema_call, reply = arguments, self.schema
        elif name in (UNIT, TIMER) and arguments[0] == "show":
            state = self.unit if name == UNIT else self.timer
            if "--property=ExecMainStatus" in arguments:
                # systemd unloads a unit that nothing needs after its run, and the status then reads 0.
                state = str(self.status if self.timer == "active" else 0)
            if "--property=ExecStart" in arguments:
                state = f"{{ argv[]=/synthetic apply --pin {self.pin} --container broker ; ignore_errors=no ; }}"
            reply = state
        elif name == UNIT:
            self.starts += 1
            self.on_start()
            self.status = updater.main(["apply", "--pin", str(self.pin), *self.service_options()])
            reply = "" if self.status in (0, 3) else None
        else:
            return self.real(step, program, arguments, *args, **options)
        if reply is None:
            raise updater.UpdaterError(f"{step}: synthetic failure")
        return subprocess.CompletedProcess(arguments, 0, reply.encode(), b"")

    def service_options(self) -> list[str]:
        return ["--container", "broker", "--service", "broker.service", "--database", str(self.files.database)]

    def approve(self, version: str = "0.10.0", *options: str) -> int:
        command = ["approve", version, "--pin", str(self.pin), "--updater", UNIT]
        return updater.main([*command, *self.service_options(), *options])


@pytest.fixture
def host(tmp_path, monkeypatch) -> Terminal:
    return Terminal(tmp_path.resolve(), monkeypatch)


def refused(host: Terminal, capsys, message: str, *arguments: str) -> str:
    """The command fails with *message*, asks nothing, starts nothing and keeps the consent."""
    assert host.approve(*arguments) == 1
    error = capsys.readouterr().err
    assert message in error
    assert (host.asked, host.starts, host.pin.read_text()) == ([], 0, OLD_LINE)
    return error


def test_one_command_updates_without_a_copied_digest(host, capsys) -> None:
    assert host.approve() == 0
    output = capsys.readouterr().out
    for text in (
        "Running version: 0.9.0", "New version:     0.10.0", DIGEST, "step 14 -> 15.", "NEEDS THE BACKUP",
        "https://github.com/mikomiel/privilege-broker/releases/tag/v0.10.0\n", "Updated: 0.10.0 runs.",
    ):  # fmt: skip
        assert text in output
    status = host.pin.stat()
    assert (host.pin.read_text(), status.st_mode & 0o7777) == (NEW_LINE, 0o644)
    assert (status.st_uid, status.st_gid) == (os.geteuid(), os.getegid())
    assert (host.now()["container"], host.starts) == (NEW, 1)
    # The new image has no consent yet, so it cannot write into the directory of the database.
    assert f"--volume={host.files.data}:/state:ro" in host.schema_call and "--network=none" in host.schema_call


def test_the_defaults_are_the_values_of_the_sample_unit(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(updater, "approve", lambda *args: calls.append(args) or 0)
    monkeypatch.setattr(updater, "apply", lambda pin, service, **_: calls.append((pin, service)) or 0)
    assert updater.main(["approve", "1.2.3"]) == updater.main(_arguments()) == 0
    assert calls[0] == (*calls[1], "privilege-broker-updater.service", "1.2.3", None, False)


@pytest.mark.parametrize(("change", "arguments", "message"), [
    ({"owner": os.geteuid() + 1}, (), "approve: it must run as root"),
    ({"terminals": {0}}, (), "a person must run it in a terminal"),
    ({"terminals": {1}}, (), "a person must run it in a terminal"),
    ({}, ("v0.10.0",), "it needs a version X.Y.Z"),
    ({}, ("0.10.0", "--digest", "sha256:1"), "it needs a version X.Y.Z"),
    ({}, ("0.10.0", "--updater=-x"), "the name of the updater unit is not valid"),
    ({"state": State("open", image=OLD)}, (), f"first run systemctl start {UNIT}"),
    ({}, ("0.8.9",), "0.8.9 is older than the running 0.9.0"),
    ({}, ("0.10.0", "--digest", OTHER), f"the tag 0.10.0 has {DIGEST}, not the digest of --digest"),
    ({}, ("0.9.0", "--digest", OTHER), f"the running 0.9.0 does not have the digest {OTHER}"),
    ({"fail": {"cosign": "fail"}}, (), "attestation: cosign failed"),
])  # fmt: skip
def test_a_wrong_request_is_refused(host, monkeypatch, capsys, change, arguments, message) -> None:
    monkeypatch.setattr(updater, "_PIN_OWNER", change.get("owner", os.geteuid()))
    host.terminals = change.get("terminals", host.terminals)
    host.set(fail=change.get("fail", {}))
    with host.files.open() as storage:
        storage.save_state(change.get("state", State()))
    refused(host, capsys, message, *arguments)
    assert "pull" not in host.calls()


@pytest.mark.parametrize("tag", [
    None, "", statement(), statement(DIGEST, OTHER), statement(DIGEST) + statement(OTHER), "{}", "x\x1b[31m",
    statement(DIGEST, name="ghcr.io/other/image"), statement("sha256:\x1b[31m"), statement(DIGEST) + "[]",
])  # fmt: skip
def test_without_one_signed_digest_it_asks_for_a_digest(host, capsys, tag) -> None:
    host.tag = tag
    assert "\x1b" not in refused(host, capsys, "give its digest with --digest")
    assert "pull" not in host.calls()
    assert host.approve("0.10.0", "--digest", DIGEST) == 0
    assert "The tag was not compared with --digest" in capsys.readouterr().out


@pytest.mark.parametrize(("text", "shown"), [
    ("proxy http://user:synthetic@proxy.example:3128 failed", "proxy http://proxy.example:3128 failed"),
    ("proxy http://user:syn@the@tic@proxy.example:3128/ failed", "proxy http://proxy.example:3128/ failed"),
    ("http://a:syn@thetic@one.example/x@y,https://b:synth@etic@two.example", "http://one.example/x@y,https://two.example"),
    ("get https://registry.example/image@sha256:1 failed", "get https://registry.example/image@sha256:1 failed"),
])  # fmt: skip
def test_no_message_has_the_password_of_a_proxy(text, shown) -> None:
    assert str(updater._failure("pull", "podman", 1, text.encode())).endswith(f"status 1: {shown}")


@pytest.mark.parametrize(("text", "secret", "expected"), [
    ("proxy http://user:syn/thetic@proxy.example:3128 failed", "syn/thetic", "proxy http://proxy.example:3128 failed"),
    ("proxy http://user:syn@the/tic@proxy.example:3128/p failed", "the/tic", "proxy http://proxy.example:3128/p"),
    ("proxy http://alice@corp.example:syn/pw@proxy.example:3128", "syn/pw", "proxy http://proxy.example:3128"),
    ("proxy http://user:syn thetic@proxy.example:3128 failed", "thetic", "proxy http://proxy.example:3128 failed"),
    ("proxy http://user:syn\tthetic@proxy.example:3128 failed", "thetic", "proxy http://proxy.example:3128 failed"),
    ("first\nproxy http://user:syn1\nsyn2@proxy.example:3128 failed", "syn2", "proxy http://proxy.example:3128"),
    (r'parse "http://user:syn\"pw/x@proxy.example:3128": bad', "syn", 'parse "http://proxy.example:3128": bad'),
    (r'{"msg":"proxy http:\/\/user:syn\/thetic@proxy.example:3128\/ failed"}', "thetic", "proxy.example:3128"),
    ("proxy http:/user:synthetic@proxy.example:3128 failed", "synthetic", "proxy http:/proxy.example:3128 failed"),
    ("proxy user:syn/thetic@proxy.example:3128 failed", "syn/thetic", "proxy proxy.example:3128 failed"),
    ('Get "https://registry.example/v2/": proxyconnect tcp: dial tcp: lookup syn-seg: no such host',
     "syn-seg", "lookup <redacted>: no such host"),
    ("proxyconnect tcp: dial tcp: lookup syn-seg on 192.0.2.53:53: no such host",
     "syn-seg", "lookup <redacted> on 192.0.2.53:53: no such host"),
    ("proxyconnect tcp: dial tcp: lookup tcp/syn-port: unknown port", "syn-port", "lookup <redacted>: unknown port"),
    ("proxyconnect tcp: dial tcp: address user:syn-port: invalid port",
     "syn-port", "address <redacted>: invalid port"),
    ("dial tcp: lookup syn/thetic@proxy.example: no such host", "syn/thetic", "lookup <redacted>: no such host"),
    ('parse "http://user:syn1\nsyn2": net/url: invalid control character in URL',
     "syn2", 'parse "http://<redacted>": net/url: invalid control character in URL'),
])  # fmt: skip
def test_hardened_proxy_redaction_covers_special_forms(text, secret, expected) -> None:
    for rendered in (str(updater._failure("pull", "podman", 1, text.encode())), updater._plain(text)):
        assert secret not in rendered and "user:" not in rendered and expected in rendered


def test_env_proxy_host_segment_redacted_in_lookup_and_benign_messages_preserved(monkeypatch) -> None:
    monkeypatch.setenv("https_proxy", "http://user:syn@host-seg/rest@proxy.example:3128")
    error = 'Get "https://registry.example/v2/": dial tcp: lookup host-seg: no such host'
    failure = str(updater._failure("pull", "podman", 1, error.encode()))
    assert "host-seg" not in failure and "lookup <redacted>: no such host" in failure
    monkeypatch.delenv("https_proxy")
    for benign in (
        'Get "https://registry.example/v2/": dial tcp: lookup registry.example: no such host',
        f'got "{updater._IDENTITY}0.7.0"',
        "get https://registry.example:5000/image@sha256:1 failed",
        "error: contact admin@support.example",
    ):
        assert str(updater._failure("pull", "podman", 1, benign.encode())).endswith(f"status 1: {benign}")


def test_a_digest_that_had_its_attempt_names_the_command(host, capsys, monkeypatch) -> None:
    monkeypatch.setattr("sys.argv", ["/synthetic/updater"])
    with host.files.open() as storage:
        storage.save_state(State(failed=DIGEST))
    error = refused(host, capsys, "had its attempt")
    options = " ".join(host.service_options())
    command = f"/synthetic/updater apply --pin {host.pin} {options} --retry"
    assert error.endswith(f"must have {NEW_LINE.strip()}; run {command}\n")


def test_the_running_version_needs_no_consent(host, capsys) -> None:
    assert host.approve("0.9.0", "--digest", OLD_DIGEST) == 0
    assert "0.9.0 runs already" in capsys.readouterr().out
    assert (host.asked, host.starts) == ([], 0)


@pytest.mark.parametrize("options", [(), ("--later",)], ids=["start", "later"])
@pytest.mark.parametrize(("change", "message"), [
    ("none", None),
    ("consent", "changed while the command ran, so nothing was written; approve again"),
    ("timer", "result: another version runs now, not 0.9.0; read journalctl -u broker.service"),
    ("timer, not ready", "result: another version runs now, not 0.9.0; read journalctl -u broker.service"),
    ("timer, stopped", "result: it is not known which version runs: running release: "),
    ("lock", "lock: another run of the updater is active"),
])  # fmt: skip
def test_the_running_version_is_the_one_after_the_tag_lookup(
    host, monkeypatch, capsys, change, message, options
) -> None:
    """The consent of an earlier ``--later`` waits, and the timer can install it during the lookup."""
    host.pin.write_text(OLD_LINE if change == "consent" else NEW_LINE)
    with contextlib.ExitStack() as stack:

        def lookup(version: str) -> str:
            host.pin.write_text(NEW_LINE)
            if change.startswith("timer"):
                assert updater.main(["apply", "--pin", str(host.pin), *host.service_options()]) == 0
                host.set(unready=NEW if change == "timer, not ready" else None, running=change != "timer, stopped")
                host.set(fail={"exec ready": "fail"} if change == "timer, stopped" else {})
            elif change == "lock":
                stack.enter_context(host.files.open())
            return OLD_DIGEST

        monkeypatch.setattr(updater, "_tag_digest", lookup)
        assert host.approve("0.9.0", *options) == (0 if message is None else 1)
    output = capsys.readouterr()
    assert ("0.9.0 runs already" in output.out) == (message is None)
    assert (message or "") in output.err and "0.9.0 runs" not in output.err
    assert host.now()["container"] == (NEW if change.startswith("timer") else OLD)
    assert (host.asked, host.starts, host.pin.read_text()) == ([], 0, NEW_LINE)


@pytest.mark.parametrize("unready", [None, NEWER], ids=["ready", "not ready"])
def test_another_version_during_the_last_readiness_check_is_no_success(host, monkeypatch, capsys, unready) -> None:
    """The check names only the container, so it can find the version of a later approval."""
    require = updater._require_ready

    def replaced(*arguments) -> None:
        host.set(container=NEWER, unready=unready, images=host.world["images"] | {NEWER: ["0.11.0", OTHER]})
        require(*arguments)

    monkeypatch.setattr(updater, "_require_ready", replaced)
    assert host.approve() == 1
    output = capsys.readouterr()
    assert "result: another version runs now, not 0.10.0; read journalctl -u broker.service" in output.err
    assert "0.10.0 runs" not in output.err and "Updated: " not in output.out


@pytest.mark.parametrize("answer", ["", "n", "yea", None])
def test_only_a_yes_is_a_consent(host, capsys, answer) -> None:
    host.answer = answer
    assert host.approve() == 1
    assert "no consent, so nothing was changed" in capsys.readouterr().err
    assert (len(host.asked), host.starts, host.pin.read_text()) == (1, 0, OLD_LINE)


@pytest.mark.parametrize("options", [(), ("--later",)], ids=["start", "later"])
@pytest.mark.parametrize(("change", "message"), [
    ("version", "changed while the command ran"),
    ("consent", "changed while the command ran"),
    ("attempt", "changed while the command ran"),
    ("unfinished", f"first run systemctl start {UNIT}, then approve again"),
    ("lock", "lock: another run of the updater is active"),
])  # fmt: skip
def test_a_change_during_the_question_keeps_the_consent(host, capsys, change, message, options) -> None:
    with contextlib.ExitStack() as stack:

        def question() -> None:
            if change == "version":
                host.set(container=NEWER, images=host.world["images"] | {NEWER: ["0.11.0", OTHER]})
            elif change == "consent":
                host.pin.write_text(f"{IMAGE}:0.11.0@{OTHER}\n")
            elif change == "lock":
                stack.enter_context(host.files.open())
            else:
                with host.files.open() as storage:
                    storage.save_state(State(failed=DIGEST) if change == "attempt" else State("open", image=OLD))

        host.on_question = question
        assert host.approve("0.10.0", *options) == 1
    output = capsys.readouterr()
    assert message in output.err and "The consent" not in output.out
    expected = f"{IMAGE}:0.11.0@{OTHER}\n" if change == "consent" else OLD_LINE
    assert (len(host.asked), host.starts, host.pin.read_bytes()) == (1, 0, expected.encode())


def test_the_consent_is_written_under_the_lock(host, monkeypatch) -> None:
    write = updater_storage.write_consent

    def locked(*arguments) -> None:
        with pytest.raises(updater.UpdaterError, match="another run"), host.files.open():
            pass
        write(*arguments)

    monkeypatch.setattr(updater_storage, "write_consent", locked)
    host.pin.unlink()  # The first consent has no earlier one.
    assert host.approve("0.10.0", "--later") == 0
    assert host.pin.read_text() == NEW_LINE


@pytest.mark.parametrize(("schema", "text"), [
    ('{"database": 15, "release": 15}', "step 15, no change."),
    ('{"database": 16, "release": 15}', "does not start with this database."),
    ('{"database": "\\u001b[31m", "release": 15}', "the change is not known."),
    ("", "the change is not known."),
])  # fmt: skip
def test_the_person_sees_the_schema_change(host, capsys, schema, text) -> None:
    host.schema, host.answer = schema, "n"
    host.approve()
    output = capsys.readouterr().out
    assert text in output and "\x1b" not in output


@pytest.mark.parametrize("write", [updater_storage.write_consent, lambda *_: None], ids=["directory", "content"])
def test_without_a_safe_consent_file_nothing_starts(host, monkeypatch, capsys, write) -> None:
    monkeypatch.setattr(updater_storage, "write_consent", write)
    host.pin.parent.chmod(0o775)
    assert host.approve() == 1
    assert re.search("consent: (its directory must belong|.* does not have the approved)", capsys.readouterr().err)
    assert (host.starts, host.pin.read_text()) == (0, OLD_LINE)


def test_an_interrupted_write_keeps_the_earlier_line(host, monkeypatch) -> None:
    monkeypatch.setattr(updater_storage, "write_all", None)  # The call fails after the open of the new file.
    with pytest.raises(TypeError):
        updater_storage.write_consent(str(host.pin), NEW_LINE)
    assert host.pin.read_text() == OLD_LINE and not host.pin.with_name("pin.tmp").exists()


@pytest.mark.parametrize(("timer", "text"), [("active", "the timer starts"), ("inactive", f"enable --now {TIMER}")])
def test_later_and_work_in_progress_leave_the_start_to_the_timer(host, capsys, timer, text) -> None:
    host.timer = timer
    assert host.approve("0.10.0", "--later") == 0
    assert text in capsys.readouterr().out
    assert (host.starts, host.pin.read_text()) == (0, NEW_LINE)
    host.set(in_progress=3)
    assert host.approve() == 3
    output = capsys.readouterr().out
    assert "0.9.0 still runs" in output and text in output and "Updated" not in output
    assert (host.starts, host.pin.read_text()) == (1, NEW_LINE)


def test_without_the_timer_a_wait_is_no_failure(host, capsys) -> None:
    host.timer = "inactive"
    host.set(in_progress=3)
    assert host.approve() == 3
    output = capsys.readouterr()
    assert "0.9.0 still runs" in output.out and "update failed" not in output.err
    again = f"so no timer starts the update. Run: systemctl enable --now {TIMER}, or later: systemctl start {UNIT}\n"
    assert output.out.endswith(again)
    host.set(in_progress=0, unready=NEW)  # A real failure stays one.
    assert host.approve() == 1
    assert "result: the update failed, and 0.9.0 runs" in capsys.readouterr().err


@pytest.mark.parametrize("options", [(), ("--later",)])
@pytest.mark.parametrize(("argument", "status"), [
    ("--pin {other}", 1), ("--pin={other}", 1), ("--pin {other}; x", 3), ("--pin {pin} --pin {other}", 3),
    ("--pin {pin}", 3), ("--pin={pin}", 3),
    ("--pin $PIN", 3), ("", 3),
])  # fmt: skip
def test_a_unit_with_another_consent_gets_no_promise(host, monkeypatch, capsys, argument, status, options) -> None:
    other = host.pin.with_name("other-pin")
    other.write_text(OLD_LINE)
    argument = argument.format(pin=host.pin, other=other)
    command = f"{{ path=/synthetic ; argv[]=/synthetic apply {argument} --container broker ; ignore_errors=no ; }}"
    fake = updater._tool

    def tool(step, program, arguments, *args, **kwargs):
        if "--property=ExecStart" in arguments:
            return subprocess.CompletedProcess(arguments, 0, command.encode(), b"")
        return fake(step, program, arguments, *args, **kwargs)

    monkeypatch.setattr(updater, "_tool", tool)
    if status == 1:
        monkeypatch.setattr(updater, "apply", lambda *_, **__: 0)  # The other consent is installed already.
    else:
        host.set(in_progress=3)
    assert host.approve("0.10.0", *options) == (0 if options and status == 3 else status)
    output = capsys.readouterr()
    unknown = "PIN" in argument or ";" in argument or argument.count("--pin") != 1
    promised = "the timer starts the update" in output.out
    assert promised == (status == 3 and not unknown)
    assert ("Work is in progress" in output.out) == (promised and not options)
    assert ("could not be compared" in output.out) == unknown == (f"the timer starts {UNIT}" in output.out)
    if status == 1:
        assert f"{UNIT} does not read {host.pin}" in output.err and "compare --pin with ExecStart" in output.err
    assert host.pin.read_text() == NEW_LINE


def test_a_failed_run_with_another_consent_promises_no_further_try(host, monkeypatch, capsys) -> None:
    monkeypatch.setattr(updater, "_unit_property", lambda unit, name: (
        "{ argv[]=/synthetic apply --pin /synthetic/missing ; }" if name == "ExecStart" else "inactive"
    ))  # fmt: skip
    monkeypatch.setattr(updater, "apply", lambda *_, **__: 1)
    assert host.approve() == 1
    error = capsys.readouterr().err
    assert "compare --pin with ExecStart" in error and "tries again" not in error


def test_a_failed_run_of_an_unknown_command_promises_no_further_try(host, monkeypatch, capsys) -> None:
    monkeypatch.setattr(updater, "_unit_property", lambda unit, name: (
        "{ argv[]=/synthetic/wrapper ; }" if name == "ExecStart" else "inactive"
    ))  # fmt: skip
    monkeypatch.setattr(updater, "apply", lambda *_, **__: 1)
    assert host.approve() == 1
    output = capsys.readouterr()
    assert "could not be compared" in output.out
    assert f"a run tries again only if {UNIT} reads {host.pin}" in output.err and "timer" not in output.err


def test_a_run_for_another_consent_is_no_wait(host, monkeypatch, capsys) -> None:
    """Another person can write the consent after this approval. A success of that run is not a wait."""
    host.on_start = lambda: host.pin.write_text(f"{IMAGE}:0.11.0@{OTHER}\n")
    monkeypatch.setattr(updater, "apply", lambda *_, **__: 0)
    assert host.approve() == 1
    output = capsys.readouterr()
    assert "result: the consent changed during the run, and 0.9.0 runs; read journalctl" in output.err
    assert "still runs" not in output.out


def test_a_run_with_the_earlier_consent_gets_one_further_start(host, capsys) -> None:
    """The active run read the consent before the approval. Its success says nothing about the new version."""
    host.unit = "activating"

    def start() -> None:
        host.pin.write_text(OLD_LINE if host.starts == 1 else NEW_LINE)

    host.on_start = start
    assert host.approve() == 0
    assert "Updated: 0.10.0 runs." in capsys.readouterr().out
    assert host.starts == 2


NOT_READY = "result: 0.10.0 runs, but it is not ready: ready: synthetic failure; read journalctl -u broker.service"


@pytest.mark.parametrize(("unit", "second", "message"), [
    ("inactive", None, "0.10.0 runs, but without a proven success: start: synthetic failure; read"),
    ("activating", None, "0.10.0 runs, but without a proven success: start: synthetic failure; read"),
    ("activating", 0, NOT_READY),
], ids=["one run", "two runs", "the unit reports a success"])  # fmt: skip
def test_a_new_version_that_is_not_ready_after_the_opening_is_no_success(
    host, monkeypatch, capsys, unit, second, message
) -> None:
    ready, healthy = updater._ready, []

    def not_ready_when_open(container: str, *, closed: bool = False) -> None:
        if not closed and not healthy and host.now()["container"] == NEW:
            raise updater.UpdaterError("ready: synthetic failure")
        ready(container, closed=closed)

    def start() -> None:
        if host.starts == 2 and second is not None:
            patch.setattr(updater, "apply", lambda *_, **__: second)

    monkeypatch.setattr(updater, "_ready", not_ready_when_open)
    host.unit, host.on_start = unit, start
    with monkeypatch.context() as patch:
        assert host.approve() == 1
    output = capsys.readouterr()
    assert message in output.err and "Updated: " not in output.out
    assert (host.now()["container"], host.state()) == (NEW, State())
    starts = host.starts
    for options in ((), ("--later",)):  # The person repeats the approval.
        assert host.approve("0.10.0", *options) == 1
        output = capsys.readouterr()
        assert NOT_READY in output.err and "runs already" not in output.out
    healthy.append(True)
    assert host.approve() == 0
    assert "0.10.0 runs already" in capsys.readouterr().out
    assert (len(host.asked), host.starts, host.pin.read_text()) == (1, starts, NEW_LINE)


@pytest.mark.parametrize(("end", "message"), [
    ("failed", "the update failed, and 0.9.0 runs; no run tries this digest again without --retry"),
    ("invalid setting", "the update failed, and 0.9.0 runs; the consent stays, and the next run"),
    ("unfinished", "the update is not complete"),
    ("stopped", "result: not known"),
])  # fmt: skip
def test_only_a_complete_update_is_a_success(host, monkeypatch, capsys, end, message) -> None:
    def start() -> None:
        if end in ("unfinished", "stopped"):  # The unit reports a success, but the host shows something else.
            host.set(container=NEW, running=end == "unfinished")
            with host.files.open() as storage:
                storage.save_state(State("open", image=NEW) if end == "unfinished" else State())
            monkeypatch.setattr(updater, "apply", lambda *_, **__: 0)

    host.set(unready=NEW, check={"check-config": [1, "synthetic"]} if end == "invalid setting" else {})
    host.on_start = start
    assert host.approve() == 1
    output = capsys.readouterr()
    assert message in output.err and "Updated" not in output.out
    assert f"read journalctl -u {UNIT}" in output.err


KEY, OTHER_KEY = "SHA256:" + "A" * 43, "SHA256:" + "B" * 43
START = 1_800_000_000


class After:
    """The replies of ``facts`` before and after the update, and a clock that only a sleep moves."""

    def __init__(self, host, monkeypatch) -> None:
        self.now, self.old, self.new = START, self.reply(seen=START - 10), lambda: self.reply()
        self.host, self.tool, self.interrupt = host, updater._tool, False
        self.duration, self.late, self.polls = 0, 0, []
        monkeypatch.setattr(updater, "_tool", self.call)
        clock = SimpleNamespace(monotonic=lambda: self.now, time=lambda: self.now, sleep=self.sleep)
        monkeypatch.setattr(updater, "time", clock)

    @staticmethod
    def reply(key: str = KEY, seen: int = 0) -> str:
        return json.dumps({"lease_key": key, "last_calls": {"worker": seen, "bridge": 0, "mcp_server": 0}})

    def sleep(self, seconds: float) -> None:
        if self.interrupt:
            raise KeyboardInterrupt
        self.now += (seconds or 1) + self.late

    def call(self, step, program, arguments, *args, **options):
        if arguments[-1] != "facts":
            return self.tool(step, program, arguments, *args, **options)
        old = self.host.now()["container"] == OLD
        if not old:
            self.polls.append((self.now, args[0]))
            self.now += min(self.duration, args[0])
            if self.duration > args[0]:
                raise updater.UpdaterError(f"facts: podman did not end in {args[0]} seconds")
        reply = self.old if old else self.new()
        if isinstance(reply, updater.UpdaterError):
            raise reply
        status = reply if isinstance(reply, int) else 0
        assert status in options["statuses"] and options["quiet"]
        return subprocess.CompletedProcess(arguments, status, b"" if status else reply.encode(), b"")

    def approve(self, capsys) -> str:
        """Each result of the check keeps the status 0, and the line of the success comes first."""
        assert self.host.approve() == 0
        output = capsys.readouterr()
        assert output.err == ""
        return output.out.split("Updated: 0.10.0 runs.\n")[1]


@pytest.fixture
def after(host, monkeypatch) -> After:
    return After(host, monkeypatch)


def test_after_the_update_the_key_is_the_same_and_the_worker_calls_again(after, capsys) -> None:
    after.new = lambda: after.reply(seen=after.now if after.now >= START + 7 else 0)
    text = after.approve(capsys)
    assert text.startswith("The lease key is unchanged.\nWait for a call of the worker, at most 60 seconds.")
    assert text.endswith("\nA worker called 0.10.0.\n") and START + 7 <= after.now < START + 60


def test_a_worker_that_does_not_call_ends_the_wait(after, capsys) -> None:
    text = after.approve(capsys)
    assert "No worker called 0.10.0 yet." in text and "journalctl -u privilege-broker-worker.service" in text
    # The last call starts so that it has 5 seconds to end.
    assert after.now == after.polls[-1][0] == START + 55 and after.polls[-1][1] == 5


@pytest.mark.parametrize("last", ["fails", "works", "finds a call"])
def test_only_a_failure_of_the_last_poll_makes_the_result_unknown(after, capsys, last) -> None:
    def reply():
        if len(after.polls) == 1:
            return after.reply()
        if last == "fails" or len(after.polls) == 2:
            return FAILED
        return after.reply(seen=START if last == "finds a call" else 0)

    after.new = reply
    text = after.approve(capsys)
    unknown = "It is not known whether a worker called 0.10.0: facts: podman failed with status 1.\n"
    end = {"fails": unknown, "works": "on its host.\n", "finds a call": "A worker called 0.10.0.\n"}[last]
    assert text.startswith("The lease key is unchanged.\n") and text.endswith(end)
    assert (unknown in text, "No worker called" in text) == (last == "fails", last == "works")
    assert "were not checked" not in text


@pytest.mark.parametrize(("duration", "late"), [(0.7, 0), (3, 0), (19, 0), (100, 0), (3, 1.5), (0, 58.5), (0, 90)])
def test_the_wait_starts_no_command_that_can_pass_its_limit(after, capsys, monkeypatch, duration, late) -> None:
    monkeypatch.setattr(updater, "_RETRY_SECONDS", 2)
    # The first read works in each case; the later ones take *duration*.
    call = after.call

    def timed(step, program, arguments, *args, **options):
        after.duration, after.late = (duration, late) if after.polls else (0, late)
        return call(step, program, arguments, *args, **options)

    monkeypatch.setattr(updater, "_tool", timed)
    after.approve(capsys)
    assert all(started + seconds <= START + 60 for started, seconds in after.polls)
    if late < 50:  # A last call is near the end, also when the calls are slow.
        assert after.now <= START + 60 and after.now >= START + 55


def test_a_changed_lease_key_is_a_clear_warning(after, capsys) -> None:
    after.new = lambda: after.reply(OTHER_KEY, START)
    text = after.approve(capsys)
    assert f"WARNING: THE LEASE KEY CHANGED from {KEY} to {OTHER_KEY}. Each dispatcher" in text
    assert "unchanged" not in text and "A worker called 0.10.0." in text


@pytest.mark.parametrize("seen", [0, START - 301])
def test_a_worker_without_a_recent_call_is_not_awaited(after, capsys, seen) -> None:
    after.old = after.reply(seen=seen)
    assert "The worker was not checked: it made no call" in after.approve(capsys)
    assert after.now == START


FAILED = updater.UpdaterError("facts: podman failed with status 1")


@pytest.mark.parametrize(("side", "reply", "reason"), [
    ("old", 2, "the earlier version does not have this check"),
    ("new", 2, "0.10.0 does not have this check"),
    ("old", FAILED, "facts: podman failed with status 1"),
    ("new", FAILED, "facts: podman failed with status 1"),
    *(("new", reply, "0.10.0 gave no usable data") for reply in (
        "", "[]", "{}", "[" * 100_000, After.reply("\x1b[31m"), After.reply(None), After.reply(seen="1"),
        After.reply(seen=-1),
    )),
])  # fmt: skip
def test_without_the_facts_it_says_once_that_nothing_was_checked(after, capsys, side, reply, reason) -> None:
    setattr(after, side, reply if side == "old" else lambda: reply)
    assert after.approve(capsys) == f"The lease key and the worker were not checked: {reason}.\n"
    assert after.now == START


def test_an_interrupt_ends_only_the_wait(after, capsys) -> None:
    after.interrupt = True
    assert after.approve(capsys).endswith("The check was stopped. The update is complete.\n")

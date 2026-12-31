"""The command ``doctor``: one line and one correction for each check, and no change."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

pytest.importorskip("fcntl")

from test_updater_steps import CURRENT, DIGEST, IMAGE, NEW, OLD, OLD_DIGEST, Host  # noqa: E402

from privilege_broker import updater, updater_storage  # noqa: E402
from privilege_broker.core.version import package_version  # noqa: E402
from privilege_broker.updater_storage import State  # noqa: E402

UNIT, TIMER = "broker-updater.service", "broker-updater.timer"
SECRET = "synthetic-secret"
CHECKS = [
    "root", "Podman", "cosign", "service unit", "container", "running image", "current tag",
    "image of the container", "settings check before an update", "database", "closed file",
    "database of the container", "readiness", "free space",
    "consent file", "approved release", "consent directory", "updater unit", "updater timer", "update state",
]  # fmt: skip


class Doctor(Host):
    """A healthy host: the units are loaded and the timer is enabled."""

    def __init__(self, path, monkeypatch) -> None:
        super().__init__(path, monkeypatch)
        self.pin.write_text(f"{IMAGE}:0.9.0@{OLD_DIGEST}\n")
        self.units = {
            (name, key): value
            for name in ("broker.service", UNIT, TIMER)
            for key, value in (("LoadState", "loaded"), ("ActiveState", "active"), ("UnitFileState", "enabled"))
        }
        self.version, self.ran, real = "4.8.0", [], updater._tool
        self.cosign, self.schema = "GitVersion:    v3.0.2\n", '{"database": 16, "release": 17}'

        def tool(step, program, arguments, *args, **options):
            self.ran.append(arguments)
            if arguments[0] == "show":
                reply = self.units[arguments[-1], arguments[1].removeprefix("--property=")]
            elif arguments[0] == "version" and program == "podman":
                reply = self.version
            elif arguments[0] == "exec" and arguments[3] == "schema":
                command = ["privilege-broker-state", "schema", "--database", "/state/broker.sqlite3"]
                assert arguments[1:] == ["broker", *command]
                reply = self.schema
            elif program == updater._COSIGN:
                real(step, program, arguments, *args, **options)
                reply = self.cosign
            else:
                return real(step, program, arguments, *args, **options)
            if reply is None:
                raise updater.UpdaterError(f"{step}: {SECRET}")
            return subprocess.CompletedProcess(arguments, 0, reply.encode(), b"")

        monkeypatch.setattr(updater, "_tool", tool)

    def run(self, capsys) -> tuple[int, dict[str, str]]:
        files = ["--pin", str(self.pin), "--database", str(self.files.database)]
        names = ["--container", "broker", "--service", "broker.service", "--updater", UNIT]
        status = updater.main(["doctor", *files, *names])
        output, error = capsys.readouterr()
        assert error == "" and SECRET not in output
        first, *rest = output.splitlines()
        assert first == f"Updater {package_version()}"
        lines = {line.split(": ", 1)[1].split(":")[0].split(" (")[0]: line for line in rest}
        assert list(lines) == CHECKS
        return status, lines


@pytest.fixture
def host(tmp_path, monkeypatch) -> Doctor:
    return Doctor(tmp_path.resolve(), monkeypatch)


def not_ok(lines: dict[str, str], start: str) -> list[str]:
    return [name for name, line in lines.items() if line.startswith(start)]


def snapshot(host: Doctor) -> dict:
    """Each file of the host except the substitutes and their log."""
    root = host.files.state.parent
    return {
        path: (path.lstat().st_mode, path.lstat().st_mtime_ns, path.is_file() and path.read_bytes())
        for path in root.rglob("*")
        if host.tools not in (path, *path.parents)
    }


@pytest.mark.parametrize("ran", [False, True], ids=["before the first run", "after a run"])
def test_a_healthy_host_passes_and_nothing_changes(host, capsys, ran) -> None:
    if ran:
        assert host.state() == State()
    before, world = snapshot(host), host.now()
    status, lines = host.run(capsys)
    assert (status, not_ok(lines, "ok: ")) == (0, CHECKS)
    assert (snapshot(host), host.now()) == (before, world)
    assert set(host.calls()) == {"cosign", "container inspect", "image inspect", "exec ready"}
    assert {arguments[0] for arguments in host.ran} == {"version", "show", "container", "image", "exec"}


@pytest.mark.parametrize("options", [["--user", SECRET], ["-v", f"/{SECRET}:/b:Z"]], ids=["user", "volume"])
def test_options_that_turn_off_the_settings_check_are_named_without_a_failure(host, capsys, options) -> None:
    host.set(create=["podman", "run", *options, *host.now()["create"][2:]])
    status, lines = host.run(capsys)
    name = "settings check before an update"
    assert (status, not_ok(lines, "ok: ")) == (0, [check for check in CHECKS if check != name])
    reason = "the options of the service container cannot be repeated, so only the closed trial protects an update"
    assert lines[name] == f"not checked: {name} ({reason})"


def world(**changes):
    return lambda host: host.set(**changes)


def unit(name: str, key: str, value: str | None):
    return lambda host: host.units.update({(name, key): value})


def saved(state: State):
    def change(host: Doctor) -> None:
        with host.files.open() as storage:
            storage.save_state(state)

    return change


def approved(version: str, digest: str):
    return lambda host: host.pin.write_text(f"{IMAGE}:{version}@{digest}\n")


def failed_attempt(host: Doctor) -> None:
    approved("0.10.0", DIGEST)(host)
    saved(State(failed=DIGEST))(host)


def bad_state_file(host: Doctor) -> None:
    saved(State())(host)
    (host.files.state / "state.json").write_text(SECRET)


def open_state_directory(host: Doctor) -> None:
    saved(State())(host)
    host.files.state.chmod(0o777)


def no_digest(host: Doctor) -> None:
    program = host.tools / "podman"
    program.write_text(program.read_text().replace('"RepoDigests": ["', '"RepoDigests": ["other/'))


# The change, the check that fails, and a part of its correction.
FAILURES = [
    (lambda host: setattr(host, "version", "4.7.2"), "Podman", "install Podman 4.8 or later"),
    (lambda host: setattr(host, "version", None), "Podman", "install Podman 4.8 or later"),
    (lambda host: (host.tools / "cosign").chmod(0o644), "cosign", "install -o root -g root -m 0755 cosign "),
    (world(fail={"cosign": "fail"}), "cosign", "Install cosign"),
    (unit("broker.service", "LoadState", "not-found"), "service unit", "/etc/containers/systemd/broker.container"),
    (unit("broker.service", "ActiveState", "failed"), "service unit", "systemctl start broker.service"),
    (world(running=False), "container", "set ContainerName=broker"),
    (
        world(images={OLD: ["latest", OLD_DIGEST]}),
        "running image",
        f"tag {IMAGE}@sha256:DIGEST {CURRENT} && systemctl restart broker.service",
    ),
    (no_digest, "running image", f"podman pull {IMAGE}@sha256:DIGEST"),
    (world(tags={CURRENT: NEW}), "current tag", f"podman tag {OLD} {CURRENT}"),
    (world(create=["podman", "run", "other"]), "image of the container", f"set Image={CURRENT}"),
    (lambda host: host.files.database.unlink(), "database", "give --database the path"),
    (lambda host: (host.files.data / "closed").touch(), "closed file", '/data/closed, see "Closed state"'),
    (
        lambda host: (host.files.data / "closed-by-updater").touch(),
        "closed file",
        "/data/closed-by-updater until a person knows that the running version and the database belong together",
    ),
    (world(mounts={}), "database of the container", "give --database the host file"),
    (world(unready=OLD), "readiness", "podman exec broker privilege-broker-state ready"),
    (lambda host: host.patch.setattr(updater, "_MARGIN", 1 << 62), "free space", "free space on the file systems"),
    (lambda host: host.pin.chmod(0o666), "consent file", "with mode 0644 and the one line"),
    (lambda host: host.pin.write_text(SECRET), "consent file", "with mode 0644 and the one line"),
    (approved("0.8.9", OLD_DIGEST), "approved release", "with a newer release, or write the running one"),
    (approved("0.9.0", DIGEST), "approved release", "with a newer release, or write the running one"),
    (lambda host: host.pin.parent.chmod(0o777), "consent directory", "install -d -o root -g root -m 0755 "),
    (unit(UNIT, "LoadState", "not-found"), "updater unit", f"/etc/systemd/system/{UNIT}"),
    (unit(TIMER, "LoadState", "not-found"), "updater timer", f"/etc/systemd/system/{TIMER}"),
    (unit(TIMER, "UnitFileState", "disabled"), "updater timer", f"systemctl enable --now {TIMER}"),
    (unit(TIMER, "ActiveState", "inactive"), "updater timer", f"systemctl start {TIMER}"),
    (saved(State("open", image=OLD)), "update state", f"systemctl start {UNIT}"),
    (failed_attempt, "update state", "approve X.Y.Z with a newer release"),
    (bad_state_file, "update state", "Manual recovery"),
    (open_state_directory, "update state", "install -d -o root -g root -m 0700 "),
]


@pytest.mark.parametrize(("change", "name", "correction"), FAILURES, ids=[case[1] for case in FAILURES])
def test_each_failure_has_one_correction_and_changes_nothing(
    host, capsys, monkeypatch, change, name, correction
) -> None:
    host.patch = monkeypatch
    change(host)
    before = snapshot(host), host.now()
    status, lines = host.run(capsys)
    assert (status, not_ok(lines, "FAIL: ")) == (1, [name])
    assert lines[name].count("Correction: ") == 1 and correction in lines[name]
    assert (snapshot(host), host.now()) == before


@pytest.mark.parametrize(
    ("version", "digest", "failed"),
    [("0.10.0", DIGEST, None), ("0.10.0", DIGEST, "sha256:" + "e" * 64), ("0.9.0", OLD_DIGEST, OLD_DIGEST)],
    ids=["a pending update", "another digest failed", "the failed digest runs"],
)
def test_an_approval_that_the_next_run_accepts_is_ok(host, capsys, version, digest, failed) -> None:
    approved(version, digest)(host)
    saved(State(failed=failed))(host)
    status, lines = host.run(capsys)
    assert (status, not_ok(lines, "ok: ")) == (0, CHECKS)


VERSIONED = ["Podman", "cosign", "running image", "database", "approved release"]


@pytest.mark.parametrize(
    ("pin", "waits"),
    [(("0.9.0", OLD_DIGEST), "0.9.0, it runs"), (("0.10.0", DIGEST), "0.10.0, the update waits")],
    ids=["equal versions", "a waiting update"],
)
def test_the_lines_name_the_checked_versions_also_before_a_later_failure(host, capsys, pin, waits) -> None:
    approved(*pin)(host)
    host.units[TIMER, "UnitFileState"] = "disabled"
    _, lines = host.run(capsys)
    details = ["4.8.0", "3.0.2", "0.9.0", "schema step 16", waits]
    assert [lines[name] for name in VERSIONED] == [f"ok: {name} ({text})" for name, text in zip(VERSIONED, details)]


@pytest.mark.parametrize(
    ("version", "cosign", "schema"),
    [
        (f"4.8.0-{SECRET}", f"GitVersion:    v3.0.2-{SECRET}\n", f'{{"database": "{SECRET}"}}'),
        (f"4.8.0\n{SECRET}", SECRET, SECRET),
        ("4.8", "", None),
    ],
    ids=["a suffix", "other text", "no answer"],
)
def test_an_unexpected_version_text_is_not_printed_and_changes_no_result(
    host, capsys, version, cosign, schema
) -> None:
    host.version, host.cosign, host.schema = version, cosign, schema
    status, lines = host.run(capsys)
    assert (status, not_ok(lines, "ok: ")) == (0, CHECKS)
    assert [lines[name] for name in VERSIONED[:2] + ["database"]] == ["ok: Podman", "ok: cosign", "ok: database"]


def test_without_a_valid_approval_an_earlier_attempt_is_not_judged(host, capsys) -> None:
    saved(State(failed=DIGEST))(host)
    host.pin.write_text(SECRET)
    _, lines = host.run(capsys)
    assert not_ok(lines, "FAIL: ") == ["consent file"]
    assert not_ok(lines, "not checked: ") == ["approved release", "update state"]


def test_the_closed_file_of_an_incomplete_update_needs_the_next_run(host, capsys) -> None:
    with host.files.open() as storage:
        storage.save_state(State("open", image=OLD, failed=DIGEST))
        storage.create_closed_file()
    status, lines = host.run(capsys)
    assert (status, not_ok(lines, "FAIL: ")) == (1, ["closed file", "update state"])
    assert lines["closed file"].endswith(f"not complete. Correction: systemctl start {UNIT}")


def test_another_account_checks_what_it_can(host, capsys, monkeypatch) -> None:
    monkeypatch.setattr(updater, "_PIN_OWNER", os.geteuid() + 1)
    status, lines = host.run(capsys)
    assert (status, not_ok(lines, "FAIL: ")) == (1, ["root", "consent file"])
    assert not_ok(lines, "ok: ") == ["cosign", "service unit", "updater unit", "updater timer"]
    assert "sudo " in lines["root"] and not host.calls().count("container inspect")


def test_several_failures_appear_in_one_run_without_a_repetition(host, capsys) -> None:
    host.set(container=None)
    host.units["broker.service", "ActiveState"] = "inactive"
    shutil.rmtree(host.files.data)
    host.units[TIMER, "UnitFileState"] = "disabled"
    status, lines = host.run(capsys)
    assert (status, not_ok(lines, "FAIL: ")) == (1, ["service unit", "database", "updater timer"])
    assert lines["container"] == "not checked: container (needs: service unit)"
    assert lines["readiness"] == "not checked: readiness (needs: container)"
    assert lines["free space"] == "not checked: free space (needs: database)"


def test_without_systemd_only_one_line_fails(host, capsys) -> None:
    host.units["broker.service", "LoadState"] = None
    status, lines = host.run(capsys)
    assert (status, not_ok(lines, "FAIL: ")) == (1, ["service unit"])
    assert not_ok(lines, "not checked: ") == ["updater unit", "updater timer"]
    assert updater_storage._STATE_DIRECTORY == str(host.files.state) and not host.files.state.exists()

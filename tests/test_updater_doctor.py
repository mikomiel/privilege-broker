"""The command ``doctor``: one line and one correction for each check, and no change."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

pytest.importorskip("fcntl")

from test_updater_steps import CURRENT, IMAGE, NEW, OLD, OLD_DIGEST, Host  # noqa: E402

from privilege_broker import updater, updater_storage  # noqa: E402
from privilege_broker.updater_storage import State  # noqa: E402

UNIT, TIMER = "broker-updater.service", "broker-updater.timer"
SECRET = "synthetic-secret"
CHECKS = [
    "root", "Podman", "cosign", "service unit", "container", "running image", "current tag",
    "image of the container", "database", "closed file", "database of the container", "readiness", "free space",
    "consent file", "consent directory", "updater unit", "updater timer", "update state",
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

        def tool(step, program, arguments, *args, **options):
            self.ran.append(arguments)
            if arguments[0] == "show":
                reply = self.units[arguments[-1], arguments[1].removeprefix("--property=")]
            elif arguments[0] == "version" and program == "podman":
                reply = self.version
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
        lines = {line.split(": ", 1)[1].split(":")[0].split(" (")[0]: line for line in output.splitlines()}
        assert list(lines) == CHECKS
        return status, lines


@pytest.fixture
def host(tmp_path, monkeypatch) -> Doctor:
    return Doctor(tmp_path.resolve(), monkeypatch)


def not_ok(lines: dict[str, str], start: str) -> list[str]:
    return [name for name, line in lines.items() if line.startswith(start)]


def snapshot(host: Doctor) -> dict:
    """Each file of the host except the substitutes and their log."""
    root = host.pin.parent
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


def world(**changes):
    return lambda host: host.set(**changes)


def unit(name: str, key: str, value: str | None):
    return lambda host: host.units.update({(name, key): value})


def saved(state: State):
    def change(host: Doctor) -> None:
        with host.files.open() as storage:
            storage.save_state(state)

    return change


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
    (world(mounts={}), "database of the container", "give --database the host file"),
    (world(unready=OLD), "readiness", "podman exec broker privilege-broker-state ready"),
    (lambda host: host.patch.setattr(updater, "_MARGIN", 1 << 62), "free space", "free space on the file systems"),
    (lambda host: host.pin.chmod(0o666), "consent file", "with mode 0644 and the one line"),
    (lambda host: host.pin.write_text(SECRET), "consent file", "with mode 0644 and the one line"),
    (lambda host: host.pin.parent.chmod(0o777), "consent directory", "install -d -o root -g root -m 0755 "),
    (unit(UNIT, "LoadState", "not-found"), "updater unit", f"/etc/systemd/system/{UNIT}"),
    (unit(TIMER, "LoadState", "not-found"), "updater timer", f"/etc/systemd/system/{TIMER}"),
    (unit(TIMER, "UnitFileState", "disabled"), "updater timer", f"systemctl enable --now {TIMER}"),
    (saved(State("open", image=OLD)), "update state", f"systemctl start {UNIT}"),
    (saved(State(failed=OLD_DIGEST)), "update state", "approve X.Y.Z with a newer release"),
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

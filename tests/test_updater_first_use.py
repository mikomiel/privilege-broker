"""The commands of the guide for the layout of the updater, with real environments and synthetic wheels."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("fcntl")

from test_updater_units import GUIDE, UNIT  # noqa: E402
from test_updater_versions import host as versions_host  # noqa: E402, F401
from test_updater_versions import write_wheel  # noqa: E402

from privilege_broker import updater_files, updater_self, updater_storage  # noqa: E402

OLD, NEW = "0.13.0", "1.2.0"


def blocks(heading: str) -> list[str]:
    section = re.search(rf"^#+ {heading}\n(.*?)(?=^#+ [A-Z])", GUIDE, re.MULTILINE | re.DOTALL)[1]
    return re.findall(r"^ *```sh\n(.*?)^ *```$", section, re.MULTILINE | re.DOTALL)


SUM, BUILD, LINK = blocks("Install the updater")
LOOK, STOP, SWITCH, ENABLE, START, BACK = blocks("First use of self-upgrade")
(BY_HAND,) = blocks("Change the version of the updater by hand")

SET_NEW = BUILD.splitlines(keepends=True)[1]
# The file "timer" has the two answers for the timer. Without the file, the host does not have the unit.
SYSTEMCTL = """
systemctl() {
    local timer=privilege-broker-updater.timer enabled=not-found active=inactive
    if [ -e timer ]; then read -r enabled active < timer; fi
    case "$*" in
        "is-enabled $timer") echo "$enabled"; [ "$enabled" = enabled ]; return ;;
        "is-active $timer") echo "$active"; [ "$active" = active ] || return 3; return 0 ;;
        "is-active privilege-broker-updater.service") echo inactive; return 3 ;;
    esac
    [ -e timer ] || return 5
    case "$*" in
        "disable --now $timer") enabled=disabled active=inactive ;;
        "enable --now $timer") enabled=enabled active=active ;;
        "enable $timer") enabled=enabled ;;
        "start $timer") active=active ;;
        *) return 64 ;;
    esac
    echo "$enabled $active" > timer
}
"""


class Shell:
    """It runs blocks of the guide below a temporary directory, in one shell and with a fake systemctl."""

    def __init__(self, path: Path) -> None:
        self.path, self.link = path, path / "privilege-broker-updater"
        self.base, self.state = path / "privilege-broker-updater-releases", path / "state"
        for version in (OLD, NEW):
            write_wheel(path, version)

    def run(self, status: int, *commands: str, version: str = NEW) -> list[str]:
        """Run the commands. The last one must end with *status*."""
        python = os.path.realpath(sys._base_executable)
        text = "".join(commands).replace("X.Y.Z", version).replace("/usr/local/lib/", f"{self.path}/")
        text = text.replace(updater_storage._STATE_DIRECTORY, str(self.state))
        assert "/usr/" not in text and "/var/" not in text
        text = f'{SYSTEMCTL}python3() {{ {python} "$@"; }}\n{text}'
        environment = {"PATH": os.defpath, "HOME": str(self.path), "PIP_NO_CACHE_DIR": "1"}
        result = subprocess.run(
            ["bash", "-c", text], cwd=self.path, env=environment, capture_output=True, text=True, timeout=300
        )
        assert result.returncode == status, result.stdout + result.stderr
        return result.stdout.splitlines()

    def version(self) -> str | None:
        program = self.link / "bin/privilege-broker-updater"
        try:
            return subprocess.run([program, "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
        except OSError:
            return None


@pytest.fixture
def shell(versions_host, tmp_path, monkeypatch) -> Shell:  # noqa: F811
    fake = Shell(tmp_path)
    monkeypatch.setattr(updater_self, "_BASE", str(fake.base))
    monkeypatch.setattr(updater_self, "_LINK", str(fake.link))
    return fake


def look() -> tuple:
    """What ``self-upgrade`` finds."""
    with updater_self._open() as versions:
        return updater_self._look(versions)


def test_a_new_installation_has_the_layout(shell) -> None:
    assert shell.run(0, SUM, BUILD, LINK)[-2:] == [f"{shell.base}/{NEW}/complete", NEW]
    assert look() == (NEW, ())
    write_wheel(shell.path, "1.3.0")
    shell.run(0, BUILD, BY_HAND, version="1.3.0")
    assert look() == ("1.3.0", (NEW,)) and shell.version() == "1.3.0"


def test_the_first_use_and_its_way_back(shell) -> None:
    # The installation of the guide of 0.13.0.
    old = f"python3 -m venv {shell.link}\n{shell.link}/bin/pip install --no-deps --no-index ./*-{OLD}-*.whl\n"
    shell.run(0, old)
    with pytest.raises(updater_self.UpdaterError, match="is a directory and not a link"):
        look()
    built = shell.run(0, BUILD)
    assert built[-1] == f"{shell.base}/{NEW}/complete" and shell.version() == OLD  # The present one is complete.
    assert shell.run(0, SET_NEW, SWITCH) == [NEW]
    assert look() == (NEW, ())
    assert shell.run(0, BACK)[0] == OLD and shell.version() == OLD and not shell.link.is_symlink()
    # A failure between the two changes, and one before them.
    shell.run(0, SET_NEW, SWITCH.partition(" &&")[0])
    assert shell.version() is None
    assert shell.run(0, BACK)[0] == OLD
    assert shell.run(0, BACK)[0] == OLD and not shell.link.is_symlink()
    shell.run(0, SET_NEW, SWITCH)
    assert look() == (NEW, ())


@pytest.mark.parametrize("before", ["enabled active", "disabled inactive", "enabled inactive", None])
@pytest.mark.parametrize("path", [SWITCH, BACK, BY_HAND], ids=["success", "way back", "by hand"])
def test_the_timer_gets_its_earlier_state(shell, before, path) -> None:
    timer = shell.path / "timer"
    for directory in (shell.link, shell.base / NEW):
        (directory / "bin").mkdir(parents=True)
        (directory / "complete").touch()
        (directory / "bin/privilege-broker-updater").write_text("#!/bin/sh\n")
        (directory / "bin/privilege-broker-updater").chmod(0o755)
    if path == BY_HAND:
        shell.link.rename(shell.path / "earlier")
        shell.link.symlink_to("earlier")
    if before:
        timer.write_text(f"{before}\n")
    enabled, active = (before or "not-found inactive").split()
    assert shell.run(0 if active == "active" else 3, LOOK) == [enabled, active]
    shell.run(1, STOP)  # It ends with the state file, which is missing here.
    assert not before or timer.read_text() == "disabled inactive\n"
    shell.run(0, SET_NEW, *([SWITCH, BACK] if path == BACK else [path]))
    # Step 5, as the person does it with the two answers.
    for command in [ENABLE] * (enabled == "enabled") + [START] * (active == "active"):
        shell.run(0, command)
    assert (timer.read_text() if timer.exists() else None) == (before and f"{before}\n")


def test_an_interrupted_rebuild_is_not_a_version(shell) -> None:
    (shell.base / NEW).mkdir(parents=True)
    (shell.base / NEW / "complete").touch()
    # The marker must be gone, also from the disk, before venv removes anything.
    stops = 'sync() { test -e "$new/complete" || echo synced; }\npython3() { exit 130; }\n'
    assert shell.run(130, stops, BUILD) == ["synced"]
    assert not (shell.base / NEW / "complete").exists()


def test_a_failed_build_is_not_a_version(shell) -> None:
    write_wheel(shell.path, "1.3.0")
    (shell.path / "privilege_broker-1.3.0-py3-none-any.whl").write_bytes(b"damaged")
    assert shell.run(1, BUILD, version="1.3.0")[-1:] != [f"{shell.base}/1.3.0/complete"]
    assert not (shell.base / "1.3.0/complete").exists()


def test_a_version_without_its_python_is_built_again(shell) -> None:
    shell.run(0, BUILD, LINK)
    python = shell.base / NEW / "bin/python3"
    for name in python.parent.glob("python*"):
        name.unlink()
    python.symlink_to("missing")  # An upgrade of the operating system removed it.
    assert not shell.version() and look() == (NEW, ())
    wheel = shell.path / f"privilege_broker-{NEW}-py3-none-any.whl"
    content = wheel.read_bytes()
    wheel.write_bytes(b"damaged")
    assert not any(line.endswith("/complete") for line in shell.run(1, BUILD))  # The earlier one is gone.
    wheel.write_bytes(content)
    assert shell.run(0, BUILD)[-1] == f"{shell.base}/{NEW}/complete"
    assert look() == (NEW, ()) and shell.version() == NEW


def test_the_guide_gets_the_file_of_from_and_its_attestation() -> None:
    download, attestation = blocks("Update the updater")[1].splitlines()
    name = updater_files._NAMES[updater_files.PACKAGE].format(version="X.Y.Z")
    assert download.split()[-1] == f"'{name}'" and f"gh attestation download {name} " in attestation


def test_the_unit_and_the_guide_use_the_link() -> None:
    program = f"{updater_self._LINK}/bin/privilege-broker-updater"
    assert f"ExecStart={program} apply" in UNIT and f"{program} self-upgrade X.Y.Z\n" in GUIDE
    for name in (updater_self._FIRST_USE, updater_self._BY_HAND):
        assert f"### {name.split(chr(34))[1]}\n" in GUIDE
    assert f"new={updater_self._BASE}/X.Y.Z\n" in BUILD

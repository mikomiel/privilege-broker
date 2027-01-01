"""The sample units and the guide of the updater must agree with the program."""

import re
import shlex
from pathlib import Path

import pytest

pytest.importorskip("fcntl")

from test_updater_apply import apply, prepare_host  # noqa: E402
from test_updater_steps import NEW, OLD, Host  # noqa: E402

from privilege_broker import updater  # noqa: E402
from privilege_broker.updater_storage import State  # noqa: E402

ROOT = Path(__file__).parents[1]
UNIT = (ROOT / "examples/updater/privilege-broker-updater.service").read_text()
GUIDE = (ROOT / "docs/updater.md").read_text()
# Read before a test replaces them.
OPEN, TRIAL, RETRY = updater._OPEN_SECONDS, updater._TRIAL_SECONDS, updater._RETRY_SECONDS


def _setting(name: str) -> str:
    (value,) = re.findall(rf"^{name}=(.*)$", UNIT, re.MULTILINE)
    return value


def _arguments() -> list[str]:
    """The command of ExecStart, which continues with a backslash."""
    (value,) = re.findall(r"^ExecStart=((?:.*\\\n)*.*)$", UNIT, re.MULTILINE)
    command = shlex.split(value.replace("\\\n", ""))
    assert command[0].endswith("/bin/privilege-broker-updater")
    return command[1:]


def test_the_unit_uses_the_options_of_apply(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(updater, "apply", lambda pin, service, *, retry: calls.append((pin, service, retry)) or 0)
    assert updater.main(_arguments()) == 0
    ((pin, service, retry),) = calls
    assert Path(pin).is_absolute() and Path(service.database).is_absolute()
    assert retry is False  # A timer must not repeat a failed digest.
    assert _setting("Type") == "oneshot"


def test_only_work_in_progress_is_also_success(monkeypatch) -> None:
    def status(error: type[Exception]) -> int:
        def fail(*_: object, **__: object) -> int:
            raise error("synthetic")

        monkeypatch.setattr(updater, "apply", fail)
        return updater.main(_arguments())

    waits, failed = status(updater.WorkInProgress), status(updater.UpdaterError)
    assert waits != failed
    assert _setting("SuccessExitStatus").split() == [str(waits)]


def test_the_unit_requires_the_mount_of_the_database() -> None:
    arguments = _arguments()
    database = Path(arguments[arguments.index("--database") + 1])
    assert _setting("RequiresMountsFor").split() == [str(database.parent)]


def test_the_time_limit_is_longer_than_the_longest_run(tmp_path, monkeypatch) -> None:
    """Add the limit of each command and each wait of the longest run.

    It completes the opening of an earlier run, tries the new version, and returns.
    Each command is counted as if it ended at its limit and still succeeded.
    """
    host = Host(tmp_path.resolve(), monkeypatch)
    prepare_host(host, monkeypatch)
    with host.files.open() as storage:
        storage.save_state(State("open", image=OLD))
        storage.create_closed_file()
    host.set(container=NEW, unready=NEW)  # Open must first stop it; the trial fails.
    spent = []

    def counted(name: str, seconds) -> None:
        real = getattr(updater, name)

        def call(*args, **kwargs):
            spent.append(seconds(args))
            return real(*args, **kwargs)

        monkeypatch.setattr(updater, name, call)

    counted("_tool", lambda args: args[3])
    counted("_copy_output", lambda args: args[3])
    counted("_wait", lambda args: OPEN + RETRY)
    # The last check can start at the end of the trial. It has four commands, and the two that fail here are counted.
    counted("_try", lambda args: TRIAL + RETRY + updater._PODMAN_SECONDS + updater._COMMAND_SECONDS)
    assert apply(host) == 1
    assert host.state().phase == "idle" and host.calls().count("run backup") == 1
    # The verification of the update can fail and be repeated, with a wait before each further call.
    longest = sum(spent) + (updater._COSIGN_ATTEMPTS - 1) * (updater._COSIGN_SECONDS + RETRY)

    amount, unit = re.fullmatch(r"(\d+)(s|min|h)", _setting("TimeoutStartSec")).groups()
    assert int(amount) * {"s": 1, "min": 60, "h": 3600}[unit] > longest
    assert f"The longest run has {longest} seconds" in UNIT


def test_the_guide_uses_the_cosign_of_the_tests() -> None:
    workflow = (ROOT / ".github/workflows/updater-attestation.yml").read_text()
    version = re.search(r"download/(v[\d.]+)/cosign-linux-amd64", workflow).group(1)
    digest = re.search(r"'([0-9a-f]{64})' \\", workflow).group(1)
    assert f"download/{version}/cosign-linux-amd64" in GUIDE and digest in GUIDE
    trial = (ROOT / "scripts/release_trial.sh").read_text()
    pins = dict(re.findall(r"arch=(\w+) hash=([0-9a-f]{64}) ", trial))
    assert f"download/{version}/cosign-linux-$arch" in trial and pins["amd64"] == digest and pins["arm64"] in GUIDE


def test_the_guide_checks_with_the_values_of_the_unit(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(updater, "check", lambda pin, container, notice, **_: calls.append((pin, container)) or 0)
    (command,) = re.findall(r"^\S*/bin/privilege-broker-updater (check (?:.*\\\n)*.*)$", GUIDE, re.MULTILINE)
    assert updater.main(shlex.split(command.replace("\\\n", ""))) == 0
    arguments = _arguments()
    assert calls == [tuple(arguments[arguments.index(option) + 1] for option in ("--pin", "--container"))]

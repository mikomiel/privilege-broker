"""The trial script, the guide and the sample files must use the same names, paths and commands.

The script itself runs only on a disposable host, never in a test.
"""

import re
import shlex
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("fcntl")

from test_updater_units import GUIDE, ROOT, UNIT, _arguments  # noqa: E402

from privilege_broker import updater, updater_storage  # noqa: E402

SCRIPT = (ROOT / "scripts/updater_trial.sh").read_text()
QUADLET = (ROOT / "examples/updater/privilege-broker.container").read_text()
RECOVERY = GUIDE.split("\n## Manual recovery\n")[1].split("\n### ")[0]


def _option(name: str) -> str:
    arguments = _arguments()
    return arguments[arguments.index(name) + 1]


def _values(text: str) -> list[str]:
    """The arrays and constants before the first function of the script."""
    constants = SCRIPT.split("\nfail()")[0]
    return subprocess.check_output(["bash", "-c", f"{constants}\nprintf '%s\\n' {text}"], text=True).splitlines()


def test_the_script_uses_the_command_and_the_paths_of_the_program() -> None:
    program, *arguments = _values('"${APPLY[@]}"')
    assert arguments == _arguments()
    assert f"ExecStart={program} apply" in UNIT and f"{program} check" in GUIDE
    state = f"{updater_storage._STATE_DIRECTORY}/{updater_storage._STATE}"
    assert _values('"$IMAGE" "$COSIGN" "$STATE"') == [updater._IMAGE, updater._COSIGN, state]


def test_the_sample_service_has_what_the_updater_expects() -> None:
    settings = [line for line in QUADLET.splitlines() if "=" in line and not line.startswith("#")]
    directory = str(Path(_option("--database")).parent)
    inside = f"/state/{Path(_option('--database')).name}"
    for setting in (
        f"ContainerName={_option('--container')}",
        f"Image={updater._CURRENT}",
        "Pull=never",
        f"RequiresMountsFor={directory}",
        f"Volume={directory}:/state",
        f"Environment={updater._DATABASE_SETTING}={inside}",
    ):
        assert setting in settings
    assert _option("--service") == "privilege-broker.service"  # From the name of the Quadlet file.


def test_the_trial_follows_the_manual_recovery_of_the_guide() -> None:
    blocks = re.findall(r"^ *```sh\n(.*?)^ *```$", RECOVERY, re.MULTILINE | re.DOTALL)
    commands = [line.strip() for block in blocks for line in block.splitlines()]
    assert commands[0] == "systemctl disable --now privilege-broker-updater.timer"
    state_file = f"{updater_storage._STATE_DIRECTORY}/{updater_storage._STATE}"
    assert f'if [ -e {state_file} ]; then cp {state_file} "$evidence/"; fi' in commands
    assert commands[-1] == f"rm -f {state_file}"
    body = SCRIPT.split("\nrecover() {")[1].split("\n}\n")[0]
    # The script repeats this one command until it succeeds.
    lines = [re.sub(r"^wait_for \d+ ", "", line.strip()) for line in body.splitlines()]
    positions = [lines.index(command) for command in commands if command not in ("done", "fi")]
    assert positions == sorted(positions)


def test_the_guide_and_the_substitute_use_the_cosign_call_of_the_updater(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(updater, "_tool", lambda *args, **_: calls.append(args[2]))
    updater.verify_attestation(updater.Release("X.Y.Z", "sha256:DIGEST"))
    (written,) = re.findall(r"^ +(cosign verify-attestation (?:.*\\\n)*.*)$", GUIDE, re.MULTILINE)
    assert shlex.split(written.replace("\\\n", "")) == ["cosign", *calls[0]]
    line = (
        " ".join(calls[0])
        .replace("X.Y.Z", "$1")
        .replace("ghcr.io/mikomiel/privilege-broker@sha256:DIGEST", "$IMAGE@$digest")
    )
    assert f'echo "{line}" >>"$TRIAL/attested"' in SCRIPT

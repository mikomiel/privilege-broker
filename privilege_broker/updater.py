"""Command that reports an approved and attested newer release of the service.

``check`` reads the approved image from a file, reads the running release from
Podman and verifies the attestation of a newer release. It changes nothing.
It imports only the standard library, so it runs without the dependencies.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass

# These are not options, because an option could turn the attestation check off.
_IMAGE = "ghcr.io/mikomiel/privilege-broker"
_IDENTITY = "https://github.com/mikomiel/privilege-broker/.github/workflows/release.yml@refs/tags/v"
_ISSUER = "https://token.actions.githubusercontent.com"
_COSIGN = "/usr/local/bin/cosign"
_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# No other variable reaches a tool: cosign has variables that change its trust root.
_PASSED_VARIABLES = ("HOME", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY")
_PODMAN_SECONDS = 60
_COSIGN_SECONDS = 300
_PIN_OWNER = 0
# Longer than every valid line, so a file that is cut here never matches.
_PIN_LIMIT = 256

_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_VERSION = rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}"
_PIN = re.compile(rf"{re.escape(_IMAGE)}:({_VERSION})@(sha256:[0-9a-f]{{64}})\n?")


class UpdaterError(RuntimeError):
    """A step failed; the message names it."""


@dataclass(frozen=True)
class Release:
    version: str
    digest: str


def approved_release(pin: str) -> Release:
    """Return the release that has consent. The pin file is the only source."""
    try:
        # O_NONBLOCK: the open of a FIFO must not wait for a writer.
        with open(pin, "rb", opener=lambda path, flags: os.open(path, flags | os.O_NONBLOCK | os.O_CLOEXEC)) as file:
            status = os.fstat(file.fileno())
            if not stat.S_ISREG(status.st_mode):
                raise UpdaterError("consent: the pin file is not a regular file")
            if status.st_uid != _PIN_OWNER or status.st_mode & 0o022:
                raise UpdaterError("consent: the pin file must belong to root, without group or other write access")
            content = file.read(_PIN_LIMIT)
    except OSError as exc:
        raise UpdaterError(f"consent: the pin file cannot be read: {exc.strerror}") from exc
    match = _PIN.fullmatch(content.decode("ascii", errors="replace"))
    if match is None:
        raise UpdaterError(f"consent: the pin file must be one line {_IMAGE}:X.Y.Z@sha256:DIGEST")
    return Release(*match.groups())


def _tool(step: str, program: str, arguments: list[str], seconds: float) -> bytes:
    """Run one tool without a shell and return its standard output."""
    name = os.path.basename(program)
    executable = shutil.which(program, path=_PATH)
    if executable is None:
        raise UpdaterError(f"{step}: {name} is not installed")
    environment = {key: os.environ[key] for key in _PASSED_VARIABLES if key in os.environ}
    environment["PATH"] = _PATH
    try:
        result = subprocess.run(
            [executable, *arguments], env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds
        )
    except subprocess.TimeoutExpired:
        raise UpdaterError(f"{step}: {name} did not end in {seconds} seconds") from None
    except OSError as exc:
        raise UpdaterError(f"{step}: {name} cannot be started: {exc.strerror}") from exc
    if result.returncode != 0:
        message = f"{step}: {name} failed with status {result.returncode}"
        lines = result.stderr.decode(errors="replace").strip().splitlines()
        if lines:
            # The end of a long line has the cause.
            message += ": " + "".join(char if char.isprintable() else "?" for char in lines[-1][-300:])
        raise UpdaterError(message)
    return result.stdout


def _inspect(kind: str, name: str) -> dict:
    step = f"running release: {kind} inspect"
    output = _tool(step, "podman", [kind, "inspect", "--", name], _PODMAN_SECONDS)
    try:
        entries = json.loads(output)
    except ValueError:
        entries = None
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        raise UpdaterError(f"{step}: podman gave no usable JSON")
    return entries[0]


def running_release(container: str) -> tuple[str, list[str]]:
    """Return the version and the repository digests of the image that runs."""
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", container):
        raise UpdaterError("running release: the container name is not valid")
    entry = _inspect("container", container)
    state = entry.get("State")
    if not isinstance(state, dict) or state.get("Running") is not True:
        raise UpdaterError("running release: the container does not run")
    image_id = entry.get("Image")
    if not isinstance(image_id, str) or not re.fullmatch(r"[0-9a-f]{64}", image_id):
        raise UpdaterError("running release: the container has no usable image ID")
    # The labels of the image count. A person can set any label on a container.
    image = _inspect("image", image_id)
    labels = image.get("Labels")
    version = labels.get("org.opencontainers.image.version") if isinstance(labels, dict) else None
    if not isinstance(version, str) or not re.fullmatch(_VERSION, version):
        raise UpdaterError("running release: the image has no usable version label")
    digests = image.get("RepoDigests")
    if not isinstance(digests, list):
        raise UpdaterError("running release: the image has no list of repository digests")
    return version, digests


def verify_attestation(release: Release) -> None:
    """Fail unless the release workflow of this version attested this digest."""
    identity = ["--certificate-identity", f"{_IDENTITY}{release.version}", "--certificate-oidc-issuer", _ISSUER]
    arguments = ["verify-attestation", "--type", "slsaprovenance1", *identity, f"{_IMAGE}@{release.digest}"]
    _tool("attestation", _COSIGN, arguments, _COSIGN_SECONDS)


def _order(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def check(pin: str, container: str) -> int:
    """Return 0 when the approved version runs and 3 when an attested update waits."""
    release = approved_release(pin)
    version, digests = running_release(container)
    if _order(release.version) < _order(version):
        raise UpdaterError(f"version: the approved {release.version} is older than the running {version}")
    if release.version == version:
        if f"{_IMAGE}@{release.digest}" not in digests:
            raise UpdaterError(f"version: the running {version} does not have the approved digest")
        print(f"The approved version {version} runs.")
        return 0
    verify_attestation(release)
    print(f"Approved update: {version} -> {release.version} {release.digest}")
    return 3


def main(argv: list[str] | None = None) -> int:
    """Return the status of the command; 1 for a failed step."""
    parser = argparse.ArgumentParser(prog="privilege-broker-updater", description="Update the broker service.")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("check", help="report an approved newer release and change nothing")
    command.add_argument("--pin", required=True, metavar="FILE", help="file with the approved image")
    command.add_argument("--container", required=True, metavar="NAME", help="container of the service")
    arguments = parser.parse_args(argv)
    try:
        return check(arguments.pin, arguments.container)
    except UpdaterError as exc:
        print(f"privilege-broker-updater: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

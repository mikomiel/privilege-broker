"""Download the published components of the previous minor release for the version-rule test.

Usage: previous_release.py DIRECTORY (new or empty). It needs Linux on amd64 and ``gh``
with a token or a login. It verifies the attestation of each file before it uses it.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "mikomiel/privilege-broker"


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def previous_release(version: str, changelog: str) -> str:
    """Return the last patch of the minor release before the minor release of *version*.

    release-please writes the changelog, so a new release needs no edit here. A release
    pull request already has its new version, which has no published files yet, but
    that version is not an earlier minor release, so it is never the answer.
    """
    released = re.findall(r"^## \[?(\d+\.\d+\.\d+)\b", changelog, re.MULTILINE)
    earlier = [found for found in released if _numbers(found)[:2] < _numbers(version)[:2]]
    if not earlier:
        raise ValueError(f"the changelog has no release before the minor release of {version}")
    return max(earlier, key=_numbers)


def expected_release() -> str:
    """Return the previous minor release of this source tree."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    return previous_release(project["version"], (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


def _run(*arguments: object) -> None:
    subprocess.run([str(argument) for argument in arguments], check=True)


def main(directory: Path) -> None:
    version = expected_release()
    directory.mkdir(parents=True, exist_ok=True)
    if any(directory.iterdir()):
        raise SystemExit(f"{directory} is not empty")
    wheel = directory / f"privilege_broker-{version}-py3-none-any.whl"
    archive = directory / f"privilege-broker-mcp_{version}_linux_amd64.tar.gz"
    _run("gh", "release", "download", f"v{version}", "--repo", REPOSITORY, "--dir", directory,
         "--pattern", wheel.name, "--pattern", archive.name)
    for file in (wheel, archive):
        _run("gh", "attestation", "verify", file, "--repo", REPOSITORY,
             "--signer-workflow", f"{REPOSITORY}/.github/workflows/release.yml",
             "--source-ref", f"refs/tags/v{version}")
    with tarfile.open(archive) as packed:
        packed.extractall(directory, filter="data")
    (directory / archive.name.removesuffix(".tar.gz") / "privilege-broker-mcp").rename(
        directory / "privilege-broker-mcp"
    )
    _run(sys.executable, "-m", "venv", directory / "venv")
    _run(directory / "venv" / "bin" / "pip", "install", "--quiet", "--disable-pip-version-check", wheel)
    print(f"components of release {version} are in {directory}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(Path(sys.argv[1]).resolve())

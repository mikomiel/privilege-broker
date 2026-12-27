#!/usr/bin/env python3
"""Build the wheel archive of a release for amd64 and arm64.

Each archive holds the given wheel of the package and the wheels of its base dependencies
(no extras) for every supported CPython on glibc, so a host installs without an index:

    uv build --wheel --out-dir dist
    python3 scripts/build_wheel_archives.py --wheel dist/*.whl --out dist/archives

The dependencies and their hashes come from uv.lock. pip reads the public index through
uv. Any difference from the lock file stops the build.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHONS = ("3.11", "3.12", "3.13", "3.14")
# Only these tags, so every wheel runs with glibc 2.17 or newer. A dependency that drops
# them stops the build, and a person then decides which newer glibc to require.
ARCHITECTURES = {"amd64": "x86_64", "arm64": "aarch64"}
PIP = "pip==26.3.1"
WHEEL_NAME = re.compile(r"[A-Za-z0-9_.+]+(-[A-Za-z0-9_.+]+){4,5}\.whl")


class Refused(Exception):
    pass


def platforms(arch: str) -> tuple[str, str]:
    machine = ARCHITECTURES[arch]
    return f"manylinux_2_17_{machine}", f"manylinux2014_{machine}"


def locked_dependencies(lock: dict) -> dict[str, dict]:
    """The packages that the base of privilege-broker needs, by name, from uv.lock."""
    packages = {package["name"]: package for package in lock["package"]}
    found: dict[str, dict] = {}
    pending = [entry["name"] for entry in packages["privilege-broker"].get("dependencies", [])]
    while pending:
        name = pending.pop()
        if name not in found:
            found[name] = packages[name]
            pending += [entry["name"] for entry in packages[name].get("dependencies", [])]
    return found


def runs_on(filename: str, python: str, arch: str) -> bool:
    """Whether pip can install this wheel on CPython *python* and *arch*."""
    pythons, abis, tags = (part.split(".") for part in filename.removesuffix(".whl").split("-")[-3:])
    if "any" not in tags and not set(tags) & set(platforms(arch)):
        return False
    minor = int(python.split(".")[1])
    exact = f"cp3{minor}"
    for tag in pythons:
        if "none" in abis and tag in ("py3", f"py3{minor}"):
            return True
        if tag == exact and exact in abis:
            return True
        if "abi3" in abis and tag.startswith("cp3") and tag[3:].isdigit() and int(tag[3:]) <= minor:
            return True
    return False


def check_content(files: list[Path], package: Path, arch: str, lock: dict) -> None:
    """Refuse a file that uv.lock does not name, and a Python version without its wheel."""
    dependencies = locked_dependencies(lock)
    hashes = {
        wheel["url"].rsplit("/", 1)[1]: (name, wheel["hash"])
        for name, entry in dependencies.items()
        for wheel in entry.get("wheels", [])
    }
    found: dict[str, list[str]] = {name: [] for name in dependencies}
    for path in files:
        if path.name == package.name:
            if path.read_bytes() != package.read_bytes():
                raise Refused(f"package_changed: {path.name} is not the given wheel")
            continue
        name, digest = hashes.get(path.name, (None, None))
        if name is None or digest != "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest():
            raise Refused(f"file_unexpected: uv.lock does not have {path.name} with this content")
        found[name].append(path.name)
    if package.name not in [path.name for path in files]:
        raise Refused(f"package_missing: {package.name}")
    for name, wheels in found.items():
        for python in PYTHONS:
            if not any(runs_on(wheel, python, arch) for wheel in wheels):
                raise Refused(f"wheel_missing: {name} for Python {python} on {arch}")


def write_archive(target: Path, files: list[Path]) -> None:
    """A flat zip that has the same bytes for the same files."""
    for path in files:
        if path.is_symlink() or not path.is_file() or not WHEEL_NAME.fullmatch(path.name):
            raise Refused(f"file_unexpected: {path.name} is not a wheel file")
    with zipfile.ZipFile(target, "w") as archive:  # stored: a wheel is already compressed
        for path in sorted(files, key=lambda item: item.name):
            entry = zipfile.ZipInfo(path.name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, path.read_bytes())


def download(requirements: Path, arch: str, directory: Path) -> None:
    for python in PYTHONS:
        command = ["uv", "run", "--no-project", "--with", PIP, "python", "-m", "pip", "download"]
        command += ["--only-binary=:all:", "--require-hashes", "--requirement", str(requirements)]
        command += ["--implementation", "cp", "--python-version", python, "--abi", "cp" + python.replace(".", "")]
        for tag in platforms(arch):
            command += ["--platform", tag]
        subprocess.run([*command, "--dest", str(directory)], check=True)


def build(wheel: Path, out: Path) -> list[Path]:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    expected = f"privilege_broker-{version}-py3-none-any.whl"
    if wheel.name != expected or not wheel.is_file():
        raise Refused(f"package_version: the wheel must be the file {expected}")
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    out.mkdir(parents=True, exist_ok=True)
    archives = []
    with tempfile.TemporaryDirectory() as temporary:
        requirements = Path(temporary) / "requirements.txt"
        export = ["uv", "export", "--frozen", "--no-dev", "--no-emit-project", "--quiet"]
        subprocess.run([*export, "--output-file", str(requirements)], cwd=ROOT, check=True)
        for arch in ARCHITECTURES:
            directory = Path(temporary) / arch
            directory.mkdir()
            download(requirements, arch, directory)
            shutil.copyfile(wheel, directory / wheel.name)
            files = list(directory.iterdir())
            check_content(files, wheel, arch, lock)
            archives.append(out / f"privilege-broker-wheels_{version}_linux_{arch}.zip")
            write_archive(archives[-1], files)
    return archives


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--wheel", type=Path, required=True, help="the built wheel of privilege-broker")
    parser.add_argument("--out", type=Path, required=True, help="the directory for the two archives")
    options = parser.parse_args(argv)
    try:
        for archive in build(options.wheel.resolve(), options.out):
            print(archive)
    except Refused as refusal:
        print(f"wheel_archive_refused: {refusal}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""scripts/build_wheel_archives.py without the network: pip is replaced by files that a test makes."""

from __future__ import annotations

import hashlib
import importlib.util
import tomllib
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("wheel_archives", ROOT / "scripts" / "build_wheel_archives.py")
assert SPEC is not None and SPEC.loader is not None
script = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(script)

VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
PACKAGE = f"privilege_broker-{VERSION}-py3-none-any.whl"
PLAIN = "plain-1.0-py3-none-any.whl"
STABLE = "stable-1.0-cp39-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl"
EACH = [f"each-1.0-cp3{minor}-cp3{minor}-manylinux2014_x86_64.whl" for minor in (11, 12, 13, 14)]


def made(directory: Path, *names: str) -> list[Path]:
    directory.mkdir(exist_ok=True)
    for name in names:
        (directory / name).write_bytes(name.encode())
    return [directory / name for name in names]


def lock_of(**packages: list[str]) -> dict:
    """A lock file in which each wheel has its own name as content."""
    entries = [
        {
            "name": name,
            "wheels": [
                {"url": f"https://files.example.test/{wheel}",
                 "hash": "sha256:" + hashlib.sha256(wheel.encode()).hexdigest()}
                for wheel in wheels
            ],
        }
        for name, wheels in packages.items()
    ]
    root = {"name": "privilege-broker", "dependencies": [{"name": name} for name in packages]}
    return {"package": [root, *entries]}


LOCK = lock_of(plain=[PLAIN], stable=[STABLE], each=EACH)


def check(tmp_path: Path, *names: str, lock: dict = LOCK) -> None:
    files = made(tmp_path, *names)
    script.check_content(files, tmp_path / PACKAGE, "amd64", lock)


def test_a_complete_set_passes(tmp_path) -> None:
    check(tmp_path, PACKAGE, PLAIN, STABLE, *EACH)


@pytest.mark.parametrize("missing", [PLAIN, STABLE, *EACH])
def test_a_python_version_without_its_wheel_is_refused(tmp_path, missing: str) -> None:
    names = [name for name in (PACKAGE, PLAIN, STABLE, *EACH) if name != missing]
    with pytest.raises(script.Refused, match="wheel_missing"):
        check(tmp_path, *names)


def test_a_wheel_of_the_other_architecture_does_not_count(tmp_path) -> None:
    files = made(tmp_path, PACKAGE, PLAIN, STABLE, *EACH)
    with pytest.raises(script.Refused, match="wheel_missing: .* on arm64"):
        script.check_content(files, tmp_path / PACKAGE, "arm64", LOCK)


@pytest.mark.parametrize("name", ["other-1.0-py3-none-any.whl", "plain-1.0.tar.gz"])
def test_a_file_that_the_lock_does_not_name_is_refused(tmp_path, name: str) -> None:
    with pytest.raises(script.Refused, match="file_unexpected"):
        check(tmp_path, PACKAGE, PLAIN, STABLE, *EACH, name)


def test_a_wheel_with_other_content_than_the_lock_is_refused(tmp_path) -> None:
    files = made(tmp_path, PACKAGE, PLAIN, STABLE, *EACH)
    (tmp_path / PLAIN).write_bytes(b"changed")
    with pytest.raises(script.Refused, match="file_unexpected"):
        script.check_content(files, tmp_path / PACKAGE, "amd64", LOCK)


def test_the_package_wheel_must_be_the_given_file(tmp_path) -> None:
    files = made(tmp_path / "set", PACKAGE, PLAIN, STABLE, *EACH)
    (given,) = made(tmp_path / "given", PACKAGE)
    given.write_bytes(b"a second build")
    with pytest.raises(script.Refused, match="package_changed"):
        script.check_content(files, given, "amd64", LOCK)
    with pytest.raises(script.Refused, match="package_missing"):
        script.check_content(files[1:], given, "amd64", LOCK)


def test_the_archive_is_flat_sorted_and_reproducible(tmp_path) -> None:
    files = made(tmp_path / "in", STABLE, PACKAGE, PLAIN)
    script.write_archive(tmp_path / "one.zip", files)
    for path in files:
        path.chmod(0o700)
    script.write_archive(tmp_path / "two.zip", files[::-1])
    assert (tmp_path / "one.zip").read_bytes() == (tmp_path / "two.zip").read_bytes()
    with zipfile.ZipFile(tmp_path / "one.zip") as archive:
        assert archive.namelist() == sorted([STABLE, PACKAGE, PLAIN])
        for entry in archive.infolist():
            assert (entry.external_attr >> 16, entry.date_time) == (0o100644, (1980, 1, 1, 0, 0, 0))
            assert archive.read(entry) == entry.filename.encode()


@pytest.mark.parametrize("kind", ["source", "directory", "link"])
def test_the_archive_refuses_what_is_not_a_wheel_file(tmp_path, kind: str) -> None:
    (tmp_path / "in").mkdir()
    path = tmp_path / "in" / ("plain-1.0.tar.gz" if kind == "source" else PLAIN)
    if kind == "directory":
        path.mkdir()
    elif kind == "link":
        path.symlink_to(made(tmp_path / "other", PLAIN)[0])
    else:
        path.write_bytes(b"x")
    with pytest.raises(script.Refused, match="file_unexpected"):
        script.write_archive(tmp_path / "out.zip", [path])
    assert not (tmp_path / "out.zip").exists()


@pytest.mark.parametrize("name", ["privilege_broker-0.0.0-py3-none-any.whl", "privilege_broker.whl"])
def test_a_wheel_of_another_version_is_refused(tmp_path, capsys, name: str) -> None:
    (wheel,) = made(tmp_path, name)
    assert script.main(["--wheel", str(wheel), "--out", str(tmp_path / "out")]) == 1
    assert "package_version" in capsys.readouterr().err


def test_the_build_asks_for_every_python_from_the_lock_and_names_both_files(tmp_path, monkeypatch) -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    dependencies = script.locked_dependencies(lock)
    assert sorted(dependencies) == ["cffi", "cryptography", "pycparser"]
    calls = []

    def run(command, **options):
        calls.append(command)

    monkeypatch.setattr(script.subprocess, "run", run)
    monkeypatch.setattr(script, "check_content", lambda files, package, arch, found: None)
    (wheel,) = made(tmp_path, PACKAGE)
    archives = script.build(wheel, tmp_path / "out")
    assert [path.name for path in archives] == [
        f"privilege-broker-wheels_{VERSION}_linux_amd64.zip",
        f"privilege-broker-wheels_{VERSION}_linux_arm64.zip",
    ]
    export, *downloads = calls
    assert export[:5] == ["uv", "export", "--frozen", "--no-dev", "--no-emit-project"]
    assert [command[command.index("--python-version") + 1] for command in downloads] == [*script.PYTHONS] * 2
    for command in downloads:
        assert {"--only-binary=:all:", "--require-hashes"} <= set(command)


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
def test_the_lock_has_a_wheel_for_every_python_and_architecture(arch: str) -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    for name, entry in script.locked_dependencies(lock).items():
        names = [wheel["url"].rsplit("/", 1)[1] for wheel in entry["wheels"]]
        for python in script.PYTHONS:
            assert any(script.runs_on(wheel, python, arch) for wheel in names), (name, python)

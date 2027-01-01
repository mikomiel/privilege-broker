"""One directory for each version, with a fake Python, and one real build without a network."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("fcntl")

from privilege_broker import updater, updater_files, updater_storage, updater_versions  # noqa: E402
from privilege_broker.updater_versions import NoVersionDirectories, UpdaterError, open_versions  # noqa: E402

# It makes the files of venv and pip, and logs its arguments, its variables and its open directories.
PYTHON = f"""#!{sys.executable} -I
import json, os, pathlib, shutil, sys

here = pathlib.Path(sys.argv[0])
opened = [os.path.realpath(f"/proc/self/fd/{{name}}") for name in os.listdir("/proc/self/fd")]
with open(os.environ["HOME"] + "/log", "a") as log:
    log.write(json.dumps([sys.argv[1:], dict(os.environ), opened]) + "\\n")
if "venv" in sys.argv:
    target = pathlib.Path(sys.argv[-1], "bin")
    target.mkdir()
    shutil.copy(here, target / "python")
elif "pip" in sys.argv:
    here.with_name("installed").write_text(sys.argv[-1].partition("==")[2])
    shutil.copy(here, here.with_name("privilege-broker-updater"))
else:
    print(here.with_name("installed").read_text())
"""


class Host:
    def __init__(self, path: Path) -> None:
        self.base, self.link, self.files = path / "releases", path / "current", path / "files"
        self.python, self.log = path / "python", path / "log"
        self.python.write_text(PYTHON)
        self.python.chmod(0o755)
        (self.files / "wheels").mkdir(parents=True)
        (self.files / "wheels/synthetic.whl").write_bytes(b"wheel")
        (self.files / "privilege-broker-mcp").write_text(PYTHON)  # It also answers --version.

    def open(self):
        return open_versions(str(self.base), str(self.link))

    def build(self, version: str = "1.2.0", **options) -> Path:
        with self.open() as versions:
            return Path(versions.build(version, self.files, **options))

    def installed(self) -> list[str]:
        with self.open() as versions:
            return versions.installed()

    def calls(self) -> list:
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []


INTERPRETER = updater_versions._interpreter


def stop(*_, **__):
    raise KeyboardInterrupt


@pytest.fixture
def host(tmp_path, monkeypatch) -> Host:
    tmp_path.chmod(0o755)
    monkeypatch.setattr(updater_files, "_ROOT_UID", os.getuid())
    above = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=os.getuid())
    monkeypatch.setattr(updater_files, "_status", lambda path: above if path in tmp_path.parents else os.lstat(path))
    monkeypatch.setenv("HOME", str(tmp_path))  # The fake Python writes its log there.
    fake = Host(tmp_path)
    monkeypatch.setattr(updater_versions, "_interpreter", lambda: str(fake.python))
    return fake


def test_a_version_is_built_at_its_path_without_settings_of_the_host(host, monkeypatch) -> None:
    for name in ("PIP_INDEX_URL", "PIP_CONFIG_FILE", "PYTHONPATH", "PYTHONUSERBASE"):
        monkeypatch.setenv(name, "/synthetic")
    previous = os.umask(0o077)
    try:
        path = host.build(mcp_server=True)
    finally:
        assert os.umask(previous) == 0o077
    assert path == host.base / "1.2.0"
    environment, installation, *checks = host.calls()
    assert environment[0] == ["-I", "-m", "venv", str(path)]
    assert installation[0][:4] == ["-I", "-m", "pip", "--isolated"]
    assert installation[0][4:] == [
        "install", "--no-index", "--find-links", str(host.files / "wheels"), "--only-binary=:all:", "--no-cache-dir",
        "privilege-broker==1.2.0",
    ]
    assert [call[0] for call in checks] == [["--version"], ["--version"]]
    for _, variables, opened in host.calls():
        assert variables["PIP_CONFIG_FILE"] == os.devnull
        assert not {name for name in variables if name.startswith(("PIP_", "PYTHON"))} - {"PIP_CONFIG_FILE"}
        assert str(host.base) in opened  # So the lock stays while the program runs.
    assert (path / "bin/privilege-broker-mcp").read_text() == PYTHON
    for part in (host.base, path, path / "bin", path / "bin/python", path / "bin/privilege-broker-mcp"):
        assert stat.S_IMODE(part.stat().st_mode) == 0o755


def test_files_that_the_host_lets_others_write_are_not_writable_in_a_version(host, tmp_path) -> None:
    outside = tmp_path / "outside"
    outside.touch()
    outside.chmod(0o777)
    # As venv, which gives a script the mode of its template on the host.
    copy = '    shutil.copy(here, target / "python")\n'
    script = '    (target / "activate").touch()\n    (target / "activate").chmod(0o777)\n'
    link = '    (target / "outside").symlink_to(os.environ["HOME"] + "/outside")\n'
    host.python.write_text(PYTHON.replace(copy, copy + script + link))
    path = host.build()
    assert stat.S_IMODE((path / "bin/activate").stat().st_mode) == 0o755
    assert stat.S_IMODE(outside.stat().st_mode) == 0o777  # A link is not followed.


def modes_after_steps(host, monkeypatch) -> dict:
    """Record the mode of the directory of version 1.2.0 after each tool of its build."""
    run, modes = updater._tool, {}

    def observed(step, *arguments, **options):
        result = run(step, *arguments, **options)
        modes[step] = stat.S_IMODE((host.base / "1.2.0").stat().st_mode)
        return result

    monkeypatch.setattr(updater, "_tool", observed)
    return modes


def test_a_version_is_private_until_its_files_are_secured(host, monkeypatch) -> None:
    modes = modes_after_steps(host, monkeypatch)
    path = host.build()
    private = dict.fromkeys(["environment", "installation", "version", "permissions"], 0o700)
    assert modes == private | {"sync": 0o755}
    assert stat.S_IMODE(path.stat().st_mode) == 0o755


def test_a_complete_version_is_used_again(host) -> None:
    path = host.build()
    assert not (path / "bin/privilege-broker-mcp").exists()
    inode, calls = path.stat().st_ino, len(host.calls())
    host.build(mcp_server=True)
    assert path.stat().st_ino == inode and len(host.calls()) == calls + 2  # Only the checks of the versions.
    assert stat.S_IMODE((path / "bin/privilege-broker-mcp").stat().st_mode) == 0o755
    (path / "bin/installed").write_text("1.1.0")
    with pytest.raises(UpdaterError, match="^version: .*/privilege-broker-updater does not answer .* 1.2.0"):
        host.build()


def test_a_complete_version_does_not_get_a_server_that_fails_its_check(host) -> None:
    path, names = host.build(), host.files / "names"
    # It notes the names next to it: a run that is killed during the check must also not leave the server.
    note = f"import os\nopen('{names}', 'w').write(' '.join(os.listdir('{path}/bin')))\nprint('1.1.0')\n"
    (host.files / "privilege-broker-mcp").write_text(f"#!{sys.executable} -I\n{note}")
    with pytest.raises(UpdaterError, match="^version: .*privilege-broker-mcp.* does not answer --version with 1.2.0"):
        host.build(mcp_server=True)
    assert "python" in names.read_text().split() and "privilege-broker-mcp" not in names.read_text().split()
    assert host.installed() == ["1.2.0"] and not list((path / "bin").glob("privilege-broker-mcp*"))


@pytest.mark.parametrize("program", ["privilege-broker-updater", "privilege-broker-mcp"])
@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        ("print('1.1.0')", "does not answer --version"),
        ("print('1.2.0 ')", "does not answer --version"),
        ("sys.exit(2)", "does not answer --version .* too old to have --version"),
        ("print('1.2.0'); sys.exit(2)", "does not answer --version"),
        ("sys.exit('broken')", "failed with status 1: broken"),
        (None, "is not installed"),
    ],
)
def test_a_program_without_the_version_is_not_a_version(host, monkeypatch, program, answer, reason) -> None:
    run = updater._tool

    def replaced(step, path, *arguments, **options):
        if step == "version" and path.endswith(f"/{program}"):
            if answer is None:
                os.unlink(path)
            else:
                Path(path).write_text(f"#!{sys.executable} -I\nimport sys\n{answer}\n")
        return run(step, path, *arguments, **options)

    monkeypatch.setattr(updater, "_tool", replaced)
    with pytest.raises(UpdaterError, match=f"^version: .*{program} {reason}"):
        host.build(mcp_server=True)
    assert host.installed() == []


@pytest.mark.parametrize("following", ["1.2.0", "1.3.0"])
@pytest.mark.parametrize("last", ["environment", "installation", "version", "sync", "marker"])
def test_an_interrupted_build_is_not_a_version(host, monkeypatch, last, following) -> None:
    """The run ends after the step *last*, or before the file "complete" has its name."""
    run = updater._tool

    def interrupted(step, *arguments, **options):
        result = run(step, *arguments, **options)
        return stop() if step == last else result

    with monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(updater, "_tool", interrupted)
        if last == "marker":
            patch.setattr(os, "rename", stop)
        host.build()
    assert host.installed() == []
    (host.base / "1.2.0/rest").touch()
    host.build(following)
    assert host.installed() == [following] == os.listdir(host.base)
    assert not (host.base / following / "rest").exists()


def test_the_content_is_on_the_disk_before_the_version_counts(host, monkeypatch) -> None:
    run, write, events = updater._tool, updater_storage._write_file, []
    monkeypatch.setattr(updater, "_tool", lambda *rest, **more: events.append(rest[0]) or run(*rest, **more))
    monkeypatch.setattr(updater_storage, "_write_file", lambda *rest: events.append(rest[1]) or write(*rest))
    host.build(mcp_server=True)
    checks = ["version", "version"]  # Of the updater and of the MCP server.
    steps = ["environment", "installation", "privilege-broker-mcp", *checks, "permissions", "sync", "complete"]
    assert events == steps


def test_a_failed_tool_or_a_wrong_version_is_not_a_version(host) -> None:
    script = host.python.read_text()
    host.python.write_text(script.replace("    here.with_name", "    sys.exit('no wheel')\n    here.with_name", 1))
    with pytest.raises(UpdaterError, match="^installation: python failed with status 1: no wheel"):
        host.build()
    host.python.write_text(script.replace('partition("==")[2]', 'partition("==")[0]'))
    with pytest.raises(UpdaterError, match="^version: .* does not answer --version with 1.2.0"):
        host.build()
    assert host.installed() == []


def test_a_full_disk_and_a_wrong_version_are_refused_before_the_build(host, monkeypatch) -> None:
    with pytest.raises(UpdaterError, match="not X.Y.Z"):
        host.build("../1.2.0")
    monkeypatch.setattr(os, "fstatvfs", lambda _: SimpleNamespace(f_bavail=64 << 8, f_frsize=4096))
    with pytest.raises(UpdaterError, match="^free space: .* needs 64 MiB"):
        host.build()
    assert host.calls() == [] and os.listdir(host.base) == []


def test_the_link_names_the_current_version(host) -> None:
    host.build("1.10.0")
    host.build("1.9.0")
    with host.open() as versions:
        assert versions.installed() == ["1.9.0", "1.10.0"] and versions.current() is None
        for target in (host.base / "1.10.0", "releases/1.10.0"):
            host.link.unlink(missing_ok=True)
            host.link.symlink_to(target)
            assert versions.current() == "1.10.0"


@pytest.mark.parametrize("target", ["releases/1.3.0", "releases/1.2.0/bin", "alias", "other/1.2.0"])
def test_a_link_to_something_else_is_refused(host, target) -> None:
    host.build()
    (host.base / "1.3.0").mkdir()  # Incomplete, as a directory that a person made.
    host.link.with_name("alias").symlink_to("releases/1.2.0")
    host.link.with_name("other").symlink_to("releases")
    host.link.symlink_to(target)
    with pytest.raises(UpdaterError, match="does not name a complete version"):
        host.build("1.4.0")
    assert sorted(os.listdir(host.base)) == ["1.2.0", "1.3.0"]  # So the current files stay.


def test_a_real_directory_at_the_link_path_is_refused_without_a_change(host) -> None:
    host.link.mkdir()
    with pytest.raises(NoVersionDirectories, match="is a directory and not a link"):
        host.build()
    assert not host.base.exists()


def test_other_versions_are_removed(host, tmp_path) -> None:
    for version in ("1.1.0", "1.2.0", "1.3.0"):
        host.build(version)
    with host.open() as versions, pytest.raises(UpdaterError, match="^removal: "):
        versions.keep_only([])  # Also without a current version.
    host.link.symlink_to("releases/1.3.0")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file").touch()
    (host.base / "1.1.0/link").symlink_to(outside)
    (host.base / "record").touch()
    with host.open() as versions:
        for keep in ([], ["1.1.0", "1.2.0"], ["1.3.0", "1.0.0"]):
            with pytest.raises(UpdaterError, match="^removal: "):
                versions.keep_only(keep)
        assert len(versions.installed()) == 3
        versions.keep_only(["1.3.0", "1.2.0"])
        assert versions.installed() == ["1.2.0", "1.3.0"]
        (host.base / "1.0.0").symlink_to(outside)
        with pytest.raises(UpdaterError, match="^removal: "):
            versions.keep_only(["1.3.0", "1.2.0"])
    assert (outside / "file").exists() and (host.base / "record").exists()


def test_an_interrupted_removal_does_not_leave_a_version(host, monkeypatch) -> None:
    host.build("1.1.0")
    host.build("1.2.0")

    with monkeypatch.context() as patch, host.open() as versions, pytest.raises(KeyboardInterrupt):
        patch.setattr(shutil, "rmtree", stop)
        versions.keep_only(["1.2.0"])
    assert host.installed() == ["1.2.0"]


def test_a_second_run_and_an_unsafe_base_are_refused(host) -> None:
    with host.open(), pytest.raises(UpdaterError, match="^lock: another run"):
        host.build()
    for mode, reason in ((0o775, "must belong to root"), (0o700, "other accounts cannot use")):
        host.base.chmod(mode)
        with pytest.raises(UpdaterError, match=reason):
            host.build()


@pytest.mark.parametrize(
    ("version", "mode", "ensurepip", "reason"),
    [
        ((3, 13), 0o755, True, None), ((3, 15), 0o755, True, "supports only 3.11 to 3.14"),
        ((3, 13), 0o700, True, "other accounts cannot use"), ((3, 13), 0o777, True, "must belong to root"),
        ((3, 13), 0o755, False, "the package python3.13-venv"),
    ],
)
def test_the_python_of_the_host_is_used(host, tmp_path, monkeypatch, version, mode, ensurepip, reason) -> None:
    program = tmp_path / "bin/python{}.{}".format(*version)
    program.parent.mkdir(mode=0o755)
    program.touch()
    program.chmod(mode)
    monkeypatch.setattr(sys, "base_prefix", str(tmp_path))
    monkeypatch.setattr(sys, "version_info", (*version, 1, "final", 0))
    monkeypatch.setattr(updater_versions.importlib.util, "find_spec", lambda name: ensurepip or None)
    if reason is None:
        assert INTERPRETER() == str(program)
    else:
        with pytest.raises(UpdaterError, match=f"^python: .*{reason}"):
            INTERPRETER()


def write_wheel(directory: Path, version: str, more: str = "") -> None:
    """A real wheel of a program that only prints its version. *more* is for its metadata."""
    information = f"privilege_broker-{version}.dist-info"
    with zipfile.ZipFile(directory / f"privilege_broker-{version}-py3-none-any.whl", "w") as wheel:
        wheel.writestr("privilege_broker/__init__.py", f"def main():\n    print('{version}')\n")
        metadata = f"Metadata-Version: 2.1\nName: privilege-broker\nVersion: {version}\n{more}"
        wheel.writestr(f"{information}/METADATA", metadata)
        wheel.writestr(f"{information}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        scripts = "[console_scripts]\nprivilege-broker-updater = privilege_broker:main\n"
        wheel.writestr(f"{information}/entry_points.txt", scripts)
        wheel.writestr(f"{information}/RECORD", "")


@pytest.mark.parametrize("only_package", [False, True])
def test_a_real_environment_is_built_without_a_network(host, monkeypatch, only_package) -> None:
    monkeypatch.setattr(updater_versions, "_interpreter", lambda: os.path.realpath(sys._base_executable))
    # A configuration file of the host that would make the installation fail.
    configuration = host.files / "home/.config/pip/pip.conf"
    configuration.parent.mkdir(parents=True)
    configuration.write_text("[install]\nrequire-hashes = true\n")
    monkeypatch.setenv("HOME", str(host.files / "home"))
    if only_package:  # The single wheel names its dependencies, which are not there.
        write_wheel(host.files, "1.2.0", "Requires-Dist: missing\n")
    else:
        write_wheel(host.files / "wheels", "1.2.0")
    # The entry script runs without -I, so a PYTHON* setting of the host must not reach it.
    other = host.files / "other/privilege_broker"
    other.mkdir(parents=True)
    (other / "__init__.py").write_text("def main():\n    print('of the host')\n")
    monkeypatch.setenv("PYTHONPATH", str(other.parent))
    modes = modes_after_steps(host, monkeypatch)
    path = host.build(only_package=only_package)
    monkeypatch.delenv("PYTHONPATH")
    # The real venv and pip do not change the mode of the existing directory.
    assert [modes[step] for step in ("environment", "installation", "version")] == [0o700] * 3
    assert stat.S_IMODE(path.stat().st_mode) == 0o755
    assert host.installed() == ["1.2.0"]
    host.link.symlink_to(path)
    program = host.link / "bin/privilege-broker-updater"
    result = subprocess.run([program, "--version"], capture_output=True, text=True, timeout=60, check=True)
    assert result.stdout == "1.2.0\n"
    (path / "complete").unlink()  # Only for the updater.
    assert {part.lstat().st_mode & 0o027 for part in path.rglob("*") if not part.is_symlink()} == {0o004, 0o005}


@pytest.mark.parametrize("replaced", [False, True])
def test_a_lock_of_a_removed_directory_is_refused(tmp_path, monkeypatch, replaced: bool) -> None:
    """A failed first installation removes its empty directory, and another run can have opened it before."""
    base = tmp_path / "versions"
    base.mkdir()
    lock = updater_versions.fcntl.flock

    def late(directory: int, operation: int) -> None:
        base.rename(tmp_path / "removed")
        if replaced:
            base.mkdir()
        lock(directory, operation)

    monkeypatch.setattr(updater_versions.fcntl, "flock", late)
    with pytest.raises(UpdaterError, match="another run replaced" if replaced else "versions: "):
        with updater_versions.locked(str(base)):
            pytest.fail("the lock has no effect on the present directory")

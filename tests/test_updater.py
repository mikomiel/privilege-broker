"""``privilege-broker-updater check`` with fake ``podman`` and ``cosign`` programs."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

import pytest

from privilege_broker import updater, updater_storage

ROOT = Path(__file__).resolve().parents[1]
ROOT_OWNER = updater._PIN_OWNER
IMAGE = "ghcr.io/mikomiel/privilege-broker"
DIGEST = "sha256:" + "a" * 64
PLATFORM_DIGEST = "sha256:" + "b" * 64
OTHER_DIGEST = "sha256:" + "c" * 64
IMAGE_ID = "d" * 64
LINE = f"{IMAGE}:0.8.0@{DIGEST}"
# It logs each call and answers from the files "<tool>-<first argument>.*" beside it.
FAKE = f"""#!{sys.executable} -I
import json, os, pathlib, sys, time

here = pathlib.Path(__file__).parent
tool = pathlib.Path(__file__).name
with open(here / "calls", "a") as log:
    log.write(json.dumps([tool, sys.argv[1:], dict(os.environ)]) + "\\n")
answer = here / (tool + "-" + sys.argv[1])
if answer.with_suffix(".hang").exists():
    time.sleep(60)
if answer.with_suffix(".once").exists():
    sys.stderr.write(answer.with_suffix(".once").read_text())
    answer.with_suffix(".once").unlink()
    sys.exit(1)
if answer.with_suffix(".out").exists():
    print(answer.with_suffix(".out").read_text())
if answer.with_suffix(".err").exists():
    sys.stderr.write(answer.with_suffix(".err").read_text())
    sys.exit(1)
"""


class Host:
    """A pin file, fake tools and the answers of a host that runs 0.7.0."""

    def __init__(self, path: Path) -> None:
        self.tools = path / "bin"
        self.tools.mkdir()
        for name in ("podman", "cosign"):
            (self.tools / name).write_text(FAKE)
            (self.tools / name).chmod(0o755)
        self.pin = path / "pin"
        self.approve(f"{LINE}\n")
        self.container()
        self.image()

    def approve(self, content: str) -> None:
        self.pin.write_text(content, encoding="utf-8")
        self.pin.chmod(0o644)

    def answer(self, name: str, text: str) -> None:
        (self.tools / name).write_text(text)

    def container(self, running: bool = True) -> None:
        entry = {"State": {"Running": running}, "Image": IMAGE_ID, "Config": {"Labels": {}}}
        self.answer("podman-container.out", json.dumps([entry]))

    def image(self, version: str | None = "0.7.0") -> None:
        labels = {} if version is None else {"org.opencontainers.image.version": version}
        digests = [f"{IMAGE}@{DIGEST}", f"{IMAGE}@{PLATFORM_DIGEST}"]
        self.answer("podman-image.out", json.dumps([{"Labels": labels, "RepoDigests": digests}]))

    def calls(self) -> list:
        log = self.tools / "calls"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def check(self) -> int:
        return updater.main(["check", "--pin", str(self.pin), "--container", "broker"])


@pytest.fixture
def host(tmp_path, monkeypatch) -> Host:
    fake = Host(tmp_path)
    monkeypatch.setattr(updater, "_PATH", str(fake.tools))
    monkeypatch.setattr(updater, "_COSIGN", str(fake.tools / "cosign"))
    monkeypatch.setattr(updater, "_PIN_OWNER", os.getuid())
    monkeypatch.setattr(updater, "_RETRY_SECONDS", 0)  # The pause between two calls of cosign.
    monkeypatch.setattr(updater_storage, "_STATE_DIRECTORY", str(tmp_path / "updater-state"))
    return fake


def refused(host: Host, capsys, start: str) -> str:
    assert host.check() == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err.startswith(f"privilege-broker-updater: {start}"), output.err
    assert output.err.count("\n") == 1
    return output.err


def test_a_newer_attested_release_waits(host, capsys, monkeypatch) -> None:
    monkeypatch.setenv("SIGSTORE_ROOT_FILE", "synthetic")
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    assert host.check() == 3
    assert capsys.readouterr().out == f"Approved update: 0.7.0 -> 0.8.0 {DIGEST}\n"
    calls = host.calls()
    identity = "https://github.com/mikomiel/privilege-broker/.github/workflows/release.yml@refs/tags/v0.8.0"
    cosign = ["verify-attestation", "--type", "slsaprovenance1", "--certificate-identity", identity]
    cosign += ["--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", f"{IMAGE}@{DIGEST}"]
    podman = [["podman", ["container", "inspect", "--", "broker"]], ["podman", ["image", "inspect", "--", IMAGE_ID]]]
    assert [call[:2] for call in calls] == [*podman, ["cosign", cosign]]
    for _, _, environment in calls:
        # Python itself can add LC_CTYPE in the fake tool.
        allowed = {"PATH", "HOME", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"}
        assert set(environment) - {"LC_CTYPE"} <= allowed
        assert environment["HTTPS_PROXY"] == "http://proxy.example:3128"
        assert environment["PATH"] == str(host.tools)


def test_check_pins_home_to_state_directory(host, tmp_path, monkeypatch) -> None:
    state = str(tmp_path / "state")
    monkeypatch.setattr(updater_storage, "_STATE_DIRECTORY", state)
    for caller_home in ("/synthetic-caller-home", None):
        monkeypatch.setenv("HOME", caller_home) if caller_home else monkeypatch.delenv("HOME", raising=False)
        assert host.check() == 3
        assert {environment["HOME"] for _, _, environment in host.calls()} == {state}
        assert os.environ.get("HOME") == caller_home


def test_lowercase_proxy_variables_reach_tools(host, monkeypatch) -> None:
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("https_proxy", "http://proxy.example:3128")
    monkeypatch.setenv("http_proxy", "http://http-proxy.example:3128")
    monkeypatch.setenv("no_proxy", "localhost,.example")
    assert host.check() == 3
    for _, _, environment in host.calls():
        assert environment["https_proxy"] == "http://proxy.example:3128"
        assert environment["http_proxy"] == "http://http-proxy.example:3128"
        assert environment["no_proxy"] == "localhost,.example"


@pytest.mark.parametrize(
    "content",
    [
        f"ghcr.io/other/privilege-broker:0.8.0@{DIGEST}", f"{IMAGE}:0.8.0", f"{IMAGE}@{DIGEST}",
        f"{IMAGE}:0.8.0@sha256:{'A' * 64}", f"{IMAGE}:0.8.0@sha256:{'a' * 63}",
        f"{LINE}\n{LINE}\n", f"{LINE}\n\n", f"{LINE}\r\n", f" {LINE}", f"{LINE} ", f"{LINE}\u00e9",
        f"{IMAGE}:0.08.0@{DIGEST}", f"{IMAGE}:0.\u0668.0@{DIGEST}", f"{IMAGE}:v0.8.0@{DIGEST}",
        f"{IMAGE}:0.8.0-rc.1@{DIGEST}", "", f"{LINE}\n" + "#" * 1000,
    ],
)
def test_other_pin_content_is_refused(host, capsys, content) -> None:
    host.approve(content)
    refused(host, capsys, "consent: the pin file must be one line")
    assert host.calls() == []


@pytest.mark.parametrize("mode", [0o664, 0o646])
def test_a_pin_that_others_can_write_is_refused(host, capsys, mode) -> None:
    host.pin.chmod(mode)
    refused(host, capsys, "consent: the pin file must belong to root")


def test_a_pin_of_another_owner_is_refused(host, capsys, monkeypatch) -> None:
    assert ROOT_OWNER == 0
    fstat, ino, uid = os.fstat, host.pin.stat().st_ino, os.getuid() + 1
    monkeypatch.setattr(
        updater.os, "fstat", lambda fd: os.stat_result((*s[:4], uid, *s[5:])) if (s := fstat(fd)).st_ino == ino else s
    )
    refused(host, capsys, "consent: the pin file must belong to root")


def test_a_pin_symlink_or_hard_link_is_refused(host, capsys, tmp_path) -> None:
    target = tmp_path / "target"
    target.write_text(f"{LINE}\n", encoding="utf-8")
    target.chmod(0o644)
    host.pin.unlink()
    host.pin.symlink_to(target)
    refused(host, capsys, "consent: the pin file cannot be read")
    host.pin.unlink()
    host.approve(f"{LINE}\n")
    os.link(host.pin, tmp_path / "second-name")
    refused(host, capsys, "consent: the pin file has more than one hard link")


@pytest.mark.parametrize(("case", "expected"), [
    ("leaf-group", "consent: its directory must belong to root"),
    ("leaf-sticky", "consent: its directory must belong to root"),
    ("ancestor-group", "consent: its directory must belong to root"),
    ("dir-link", "consent: "), ("ancestor-link", "consent: "),
    ("owner", "consent: its directory must belong to root"),
])  # fmt: skip
def test_a_pin_in_an_unsafe_directory_or_ancestor_is_refused(host, capsys, tmp_path, monkeypatch, case, expected):
    ancestor = tmp_path / "ancestor"
    consent_dir = ancestor / "consent"
    consent_dir.mkdir(parents=True)
    host.pin = consent_dir / "pin"
    host.approve(f"{LINE}\n")
    if case in ("leaf-group", "leaf-sticky"):
        consent_dir.chmod(0o775 if case == "leaf-group" else 0o1777)
    elif case == "ancestor-group":
        ancestor.chmod(0o775)
    elif case in ("dir-link", "ancestor-link"):
        target = consent_dir if case == "dir-link" else ancestor
        moved = target.with_name(f"real-{target.name}")
        target.rename(moved)
        target.symlink_to(moved)
    else:
        monkeypatch.setattr(updater, "_PIN_OWNER", os.getuid() + 1)
    refused(host, capsys, expected)
    assert host.calls() == []


@pytest.mark.parametrize("case", ["link", "writable", "sticky", "ancestor", "owner"])
def test_check_refuses_unsafe_state_directory_before_running_tools(host, capsys, tmp_path, monkeypatch, case) -> None:
    ancestor, state = tmp_path / "state-parent", tmp_path / "state-parent/state"
    state.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(updater_storage, "_STATE_DIRECTORY", str(state))
    if case == "link":
        state.rename(moved := ancestor / "real")
        state.symlink_to(moved)
    elif case in ("writable", "sticky"):
        state.chmod(0o770 if case == "writable" else 0o1777)
    elif case == "ancestor":
        ancestor.chmod(0o775)
    else:
        fstat, ino, uid = os.fstat, state.stat().st_ino, os.geteuid() + 1
        monkeypatch.setattr(
            updater_storage.os,
            "fstat",
            lambda fd: os.stat_result((*s[:4], uid, *s[5:])) if (s := fstat(fd)).st_ino == ino else s,
        )
    refused(host, capsys, "lock: ")
    assert host.calls() == []


@pytest.mark.parametrize("seen", [-1, -100])
def test_facts_refuses_negative_worker_timestamp(monkeypatch, seen) -> None:
    payload = json.dumps({"lease_key": "SHA256:" + "A" * 43, "last_calls": {"worker": seen}}).encode()
    monkeypatch.setattr(updater, "_tool", lambda *_, **__: subprocess.CompletedProcess([], 0, payload, b""))
    service = updater.Service("broker.service", "broker", "/data/broker.sqlite3")
    with pytest.raises(updater.UpdaterError, match="0.10.0 gave no usable data"):
        updater._facts(service, "0.10.0")


@pytest.mark.parametrize(
    ("make", "reason"),
    [(Path.mkdir, "cannot be read"), (os.mkfifo, "is not a regular file"), (lambda path: None, "cannot be read")],
)
def test_a_pin_that_is_not_a_file_is_refused(host, capsys, make, reason) -> None:
    host.pin.unlink()
    make(host.pin)
    refused(host, capsys, f"consent: the pin file {reason}")


@pytest.mark.parametrize(
    ("running", "approved", "status"),
    [("0.7.0", "0.7.1", 3), ("0.9.0", "0.10.0", 3), ("0.10.0", "0.9.0", 1), ("1.0.0", "0.9.9", 1)],
)
def test_only_a_newer_version_is_an_update(host, running, approved, status) -> None:
    host.image(running)
    host.approve(f"{IMAGE}:{approved}@{OTHER_DIGEST}\n")
    assert host.check() == status
    assert any(tool == "cosign" for tool, _, _ in host.calls()) == (status == 3)


@pytest.mark.parametrize(("digest", "status"), [(DIGEST, 0), (PLATFORM_DIGEST, 0), (OTHER_DIGEST, 1)])
def test_the_same_version_needs_a_digest_of_the_running_image(host, capsys, digest, status) -> None:
    host.approve(f"{IMAGE}:0.7.0@{digest}")  # The final newline is optional.
    assert host.check() == status
    assert capsys.readouterr().out == ("" if status else "The approved version 0.7.0 runs.\n")
    assert [tool for tool, _, _ in host.calls()] == ["podman", "podman"]


@pytest.mark.parametrize(
    ("break_host", "start"),
    [
        (lambda host: host.container(running=False), "running release: the container does not run"),
        (lambda host: host.answer("podman-container.out", "{"), "running release: container inspect: podman gave no"),
        (lambda host: host.answer("podman-image.out", "[]"), "running release: image inspect: podman gave no"),
        (lambda host: host.image(None), "running release: the image has no usable version label"),
    ],
    ids=["stopped", "invalid JSON", "no image", "no label"],
)
def test_an_unusable_running_release_is_refused(host, capsys, break_host, start) -> None:
    break_host(host)
    refused(host, capsys, start)


@pytest.mark.parametrize("name", ["-a", "--latest", "", "a b", "a\n"])
def test_an_invalid_container_name_reaches_no_tool(host, capsys, name) -> None:
    assert updater.main(["check", "--pin", str(host.pin), f"--container={name}"]) == 1
    assert capsys.readouterr().err == "privilege-broker-updater: running release: the container name is not valid\n"
    assert host.calls() == []


def test_a_refused_attestation_shows_the_end_of_the_error(host, capsys) -> None:
    host.answer("cosign-verify-attestation.err", "first\n" + "x" * 400 + "\x1b[31m\n\n")
    error = refused(host, capsys, "attestation: cosign failed with status 1: xxx")
    assert error.rstrip("\n").split("; the registry")[0].endswith(": " + "x" * 295 + "?[31m")


def cosign_calls(host: Host) -> list:
    return [arguments for tool, arguments, _ in host.calls() if tool == "cosign"]


def test_a_cosign_that_fails_once_is_called_again(host, capsys) -> None:
    host.answer("cosign-verify-attestation.once", "no valid bundles exist in registry\n")
    assert host.check() == 3
    assert capsys.readouterr().out == f"Approved update: 0.7.0 -> 0.8.0 {DIGEST}\n"
    first, second = cosign_calls(host)
    assert first == second


def test_a_cosign_that_always_fails_is_called_three_times(host, capsys) -> None:
    host.answer("cosign-verify-attestation.err", "no valid bundles exist in registry\n")
    error = refused(host, capsys, "attestation: cosign failed with status 1: no valid bundles exist in registry; ")
    assert "the registry can fail for a short time, and you can run the same command again" in error
    first, second, third = cosign_calls(host)
    assert first == second == third


def test_a_missing_cosign_is_a_failure(host, capsys) -> None:
    (host.tools / "cosign").unlink()
    refused(host, capsys, "attestation: cosign is not installed")


def test_a_cosign_that_hangs_is_a_failure(host, capsys, monkeypatch) -> None:
    host.answer("cosign-verify-attestation.hang", "")
    monkeypatch.setattr(updater, "_COSIGN_SECONDS", 1)
    refused(host, capsys, "attestation: cosign did not end in 1 seconds")
    assert len(cosign_calls(host)) == 1


def test_the_module_needs_only_the_standard_library() -> None:
    code = f"""
import sys

sys.path.insert(0, {str(ROOT)!r})
import privilege_broker.updater
import privilege_broker.updater_components

names = {{name.partition(".")[0] for name in sys.modules}}
print(sorted(names - sys.stdlib_module_names - {{"__main__", "privilege_broker"}}))
"""
    result = subprocess.run([sys.executable, "-I", "-S", "-c", code], capture_output=True, text=True, timeout=30)
    assert result.stdout == "[]\n", result.stderr


def test_the_version_is_printed_alone(capsys) -> None:
    with pytest.raises(SystemExit) as ended:
        updater.main(["--version"])
    assert ended.value.code == 0
    assert capsys.readouterr() == (f"{version('privilege-broker')}\n", "")

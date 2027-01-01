"""The verified files of a release, with a fake ``cosign`` and fake HTTPS replies."""

from __future__ import annotations

import base64
import email
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import urllib.request
import urllib.response
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("fcntl")

from privilege_broker import updater, updater_files, updater_storage  # noqa: E402
from privilege_broker.updater_files import MCP_SERVER, PACKAGE, WHEELS, UpdaterError, fetch  # noqa: E402

ZIP = "privilege-broker-wheels_1.2.0_linux_amd64.zip"
TAR = "privilege-broker-mcp_1.2.0_linux_amd64.tar.gz"
TOP = TAR.removesuffix(".tar.gz")
WHEEL = "privilege_broker-1.2.0-py3-none-any.whl"
OTHER = "synthetic-1.0-cp311-abi3-manylinux2014_x86_64.whl"
URL = f"https://github.com/mikomiel/privilege-broker/releases/download/v1.2.0/{ZIP}"
IDENTITY = "https://github.com/mikomiel/privilege-broker/.github/workflows/release.yml@refs/tags/v"
# As the real one, it compares the identity, the type and the hash, but not the name of the file.
# It also accepts the old format, ignores unknown fields there and compares names without case.
COSIGN = f"""#!{sys.executable} -I
import base64, hashlib, json, pathlib, sys

with open(pathlib.Path(__file__).with_name("calls"), "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
options = dict(zip(sys.argv[2:-1:2], sys.argv[3:-1:2]))
bundle = json.loads(pathlib.Path(options["--bundle"]).read_text())
old = {{key.lower(): value for key, value in bundle.items()}}
if "base64signature" in old:
    envelope, identity = json.loads(base64.b64decode(old["base64signature"])), old["cert"]
else:
    envelope, identity = bundle["dsseEnvelope"], bundle["verificationMaterial"]["certificate"]["rawBytes"]
statement = json.loads(base64.b64decode(envelope["payload"]))
digest = hashlib.sha256(pathlib.Path(sys.argv[-1]).read_bytes()).hexdigest()
if identity != options["--certificate-identity"]:
    sys.exit("wrong identity")
if statement["predicateType"] != "https://slsa.dev/provenance/v1" or options["--type"] != "slsaprovenance1":
    sys.exit("wrong type")
if digest not in [subject["digest"]["sha256"] for subject in statement["subject"]]:
    sys.exit("wrong digest")
"""


def bundle(content: bytes, name: str, version="1.2.0", predicate="https://slsa.dev/provenance/v1") -> dict:
    subject = [{"name": name, "digest": {"sha256": hashlib.sha256(content).hexdigest()}}]
    payload = base64.b64encode(json.dumps({"predicateType": predicate, "subject": subject}).encode()).decode()
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"certificate": {"rawBytes": IDENTITY + version}, "tlogEntries": []},
        "dsseEnvelope": {"payload": payload, "payloadType": "application/vnd.in-toto+json", "signatures": []},
    }


def old_bundle(content: bytes, name: str) -> dict:
    """The old format of cosign, with the signed statement for *name*."""
    envelope = json.dumps(bundle(content, name)["dsseEnvelope"]).encode()
    return {"base64Signature": base64.b64encode(envelope).decode(), "cert": IDENTITY + "1.2.0", "rekorBundle": {}}


def zipped(*names: str, mode: int = stat.S_IFREG | 0o644, compression: int = zipfile.ZIP_STORED) -> bytes:
    with zipfile.ZipFile(target := io.BytesIO(), "w") as archive:
        for name in names:
            entry = zipfile.ZipInfo("x")
            entry.filename, entry.create_system, entry.external_attr = name, 3, mode << 16
            archive.writestr(entry, b"synthetic", compression)
    return target.getvalue()


def patched(content: bytes, offset: int, value: bytes) -> bytes:
    """Change the first entry in the directory of a zip."""
    start = content.index(b"PK\1\2") + offset
    return content[:start] + value + content[start + len(value) :]


def tarred(*entries: tuple[str, bytes]) -> bytes:
    with tarfile.open(fileobj=(target := io.BytesIO()), mode="w:gz") as archive:
        for name, kind in entries:
            entry = tarfile.TarInfo(name)
            entry.type, entry.linkname = kind, "target"
            entry.size = 9 if kind == tarfile.REGTYPE else 0
            archive.addfile(entry, io.BytesIO(b"synthetic"))
    return target.getvalue()


PROGRAM = [(TOP, tarfile.DIRTYPE), (f"{TOP}/licenses/LICENSE", tarfile.REGTYPE)]
PROGRAM += [(f"{TOP}/privilege-broker-mcp", tarfile.REGTYPE)]


class Release:
    """The replies of GitHub by URL, and the same files in a directory."""

    def __init__(self, path: Path) -> None:
        self.parent, self.source, self.root = path / "parent", path / "source", path / "etc/sigstore-root.json"
        for directory in (self.parent, self.source, self.root.parent):
            directory.mkdir()
            directory.chmod(0o755)
        self.root.write_text("{}")
        self.root.chmod(0o644)
        self.log = path / "calls"
        self.requests: list[urllib.request.Request] = []
        self.replies: dict[str, tuple[int, str, bytes | io.BytesIO]] = {}
        for name, content in ((ZIP, zipped(WHEEL, OTHER)), (TAR, tarred(*PROGRAM)), (WHEEL, b"wheel")):
            self.add(name, content)

    def add(self, name: str, content: bytes, bundles: list | None = None) -> None:
        if bundles is None:
            bundles = [bundle(content, name, predicate="release"), bundle(content, name)]
        digest = "sha256:" + hashlib.sha256(content).hexdigest()
        reply = json.dumps({"attestations": [{"bundle": entry} for entry in bundles]}).encode()
        self.replies[URL.replace(ZIP, name)] = (200, "", content)
        api = "https://api.github.com/repos/mikomiel/privilege-broker/attestations/"
        self.replies[api + digest] = (200, "", reply)
        (self.source / name).write_bytes(content)
        (self.source / f"{digest}.jsonl").write_text("".join(json.dumps(entry) + "\n" for entry in bundles))

    def answer(self, request: urllib.request.Request) -> urllib.response.addinfourl:
        status, headers, content = self.replies[request.full_url]
        self.requests.append(request)
        body = io.BytesIO(content) if isinstance(content, bytes) else content
        return urllib.response.addinfourl(body, email.message_from_string(headers), request.full_url, status)

    def fetch(self, *wanted: str, copied: bool = False, github_token: str | None = None) -> Path:
        source = str(self.source) if copied else None
        return fetch("1.2.0", "amd64", wanted or (WHEELS,), str(self.parent), source, github_token=github_token)

    def refuse(self, reason: str, *wanted: str, copied: bool = False) -> None:
        with pytest.raises(UpdaterError, match=reason):
            self.fetch(*wanted, copied=copied)
        assert list(self.parent.iterdir()) == []

    def calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []


@pytest.fixture
def release(tmp_path, monkeypatch) -> Release:
    fake = Release(tmp_path)
    fake.state = tmp_path / "updater-state"
    fake.state.mkdir(mode=0o700)
    (tmp_path / "cosign").write_text(COSIGN)
    (tmp_path / "cosign").chmod(0o755)
    monkeypatch.setattr(updater, "_COSIGN", str(tmp_path / "cosign"))
    monkeypatch.setattr(updater_storage, "_STATE_DIRECTORY", str(fake.state))
    monkeypatch.setattr(updater_files, "_TRUSTED_ROOT", str(fake.root))
    monkeypatch.setattr(updater_files, "_ROOT_UID", os.getuid())
    # The directories above belong to the test run and not to root.
    above = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=os.getuid())
    monkeypatch.setattr(updater_files, "_status", lambda path: above if path in tmp_path.parents else os.lstat(path))
    monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", fake.answer)
    monkeypatch.setattr(urllib.request.HTTPHandler, "http_open", fake.answer)
    for name in [name for name in os.environ if name.lower().endswith("_proxy")]:
        monkeypatch.delenv(name)
    return fake


@pytest.mark.parametrize("copied", [False, True])
def test_verified_files_are_unpacked(release, copied) -> None:
    if copied:
        release.replies.clear()  # So each network call fails.
    directory = release.fetch(WHEELS, MCP_SERVER, PACKAGE, copied=copied)
    found = {str(path.relative_to(directory)): path for path in directory.rglob("*") if path.is_file()}
    assert set(found) == {ZIP, TAR, WHEEL, f"wheels/{WHEEL}", f"wheels/{OTHER}", "privilege-broker-mcp"}
    assert found["privilege-broker-mcp"].read_bytes() == found[f"wheels/{OTHER}"].read_bytes() == b"synthetic"
    assert directory.parent == release.parent and stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert {stat.S_IMODE(path.stat().st_mode) for path in found.values()} == {0o600}
    assert len(release.calls()) == 6
    root = ["--trusted-root", str(directory / "trusted-root.json")] if copied else []
    identity = ["--certificate-identity", f"{IDENTITY}1.2.0", "--certificate-oidc-issuer"]
    identity += ["https://token.actions.githubusercontent.com"]
    for call in release.calls():
        assert call[:-3] == ["verify-blob-attestation", "--type", "slsaprovenance1", *identity, *root]
        assert Path(call[-1]).parent == directory


@pytest.mark.parametrize("copied", [False, True])
@pytest.mark.parametrize(
    ("bundles", "reason"),
    [
        (lambda content: [bundle(content, ZIP, version="1.1.0")], "wrong identity"),
        (lambda content: [bundle(content + b"x", ZIP)], "wrong digest"),
        (lambda content: [bundle(content, ZIP, predicate="release")], "wrong type"),
        (lambda content: [bundle(content, ZIP.replace("amd64", "arm64"))], "does not name"),
        (lambda content: [bundle(content, ZIP)] * 11, "more than 10 statements"),
        (lambda content: [], "there is no statement"),
    ],
    ids=["identity", "changed file", "no provenance", "other file of the release", "too many", "none"],
)
def test_a_file_without_its_provenance_is_not_opened(release, monkeypatch, copied, bundles, reason) -> None:
    monkeypatch.setattr(updater_files, "_unpack_wheels", lambda *_: pytest.fail("the archive was opened"))
    content = zipped(WHEEL)
    release.add(ZIP, content, bundles(content))
    release.refuse(reason, copied=copied)


def test_no_archive_is_opened_before_all_files_are_verified(release, monkeypatch) -> None:
    for unpacker in ("_unpack_wheels", "_unpack_program"):
        monkeypatch.setattr(updater_files, unpacker, lambda *_: pytest.fail("an archive was opened"))
    release.add(WHEEL, b"wheel", [bundle(b"other", WHEEL)])
    release.refuse("wrong digest", WHEELS, MCP_SERVER, PACKAGE)
    assert [Path(call[-1]).name for call in release.calls()] == [ZIP, ZIP, TAR, TAR, WHEEL]


@pytest.mark.parametrize("case", ["only the envelope", "all new keys", "other case"])
def test_a_false_envelope_in_the_old_format_is_refused(release, case) -> None:
    signed, false = old_bundle(b"synthetic", TAR), bundle(b"synthetic", ZIP)
    if case == "only the envelope":
        false = {"dsseEnvelope": false["dsseEnvelope"]}
    elif case == "other case":
        signed = {key.upper(): value for key, value in signed.items()}
    release.add(ZIP, b"synthetic", [signed | false])
    release.refuse("does not have the expected format")
    assert release.calls() == []


@pytest.mark.parametrize("other", [None, list(bundle(b"", "")), {}, old_bundle(b"wheels", ZIP)])
def test_a_statement_in_another_format_does_not_stop_the_next_one(release, other) -> None:
    content = zipped(WHEEL)
    release.add(ZIP, content, [other, bundle(content, ZIP)])
    release.fetch()
    assert len(release.calls()) == 1


@pytest.mark.parametrize(
    ("version", "architecture", "wanted", "reason"),
    [
        ("1.2.0/../../v1.1.0", "amd64", [PACKAGE], "version"), ("1.2.0", "riscv64", [PACKAGE], "architecture"),
        ("1.2.0", "amd64", [], "list of files"), ("1.2.0", "amd64", ["other"], "list of files"),
    ],
)
def test_other_arguments_are_refused(release, version, architecture, wanted, reason) -> None:
    with pytest.raises(UpdaterError, match=f"^files: .*{reason}"):
        fetch(version, architecture, wanted, str(release.parent))


@pytest.mark.parametrize("change", ["mode", "directory above", "owner", "link"])
def test_a_target_that_another_account_can_change_is_refused(release, monkeypatch, change) -> None:
    if change == "owner":
        monkeypatch.setattr(updater_files, "_ROOT_UID", os.getuid() + 1)
    elif change == "link":
        release.parent.rename(release.parent.with_name("other"))
        release.parent.symlink_to("other")
    else:
        (release.parent if change == "mode" else release.parent.parent).chmod(0o775)
    release.refuse("^files: .* " + ("is a link" if change == "link" else "must belong to root"))


@pytest.mark.parametrize("reply", [b"{", b"[]", b'{"attestations": [1]}', b"[" * 100000])
def test_an_unusable_reply_is_refused(release, reply) -> None:
    for url in release.replies:
        if url.startswith("https://api.github.com/"):
            release.replies[url] = (200, "", reply)
    release.refuse("the reply for .* cannot be read")


@pytest.mark.parametrize(
    "content",
    [
        zipped(WHEEL, f"../{OTHER}"), zipped(WHEEL, f"/{OTHER}"), zipped(WHEEL, "setup.py"),
        zipped(WHEEL, f".{OTHER}"), zipped(WHEEL, f"{OTHER}\0.py"), zipped(WHEEL, OTHER, mode=stat.S_IFLNK | 0o777),
        zipped(WHEEL, f"{OTHER}\n"), zipped(WHEEL, OTHER, OTHER.capitalize()), zipped(OTHER), b"PK",
        patched(zipped(WHEEL, compression=zipfile.ZIP_DEFLATED), 24, b"\x0b"), patched(zipped(WHEEL), 8, b"\1"),
        patched(zipped(WHEEL), 24, b"\xff"), patched(zipped(WHEEL), 20, b"\xff\0\0\0\xff"), None,
    ],
    ids=[
        "parent", "absolute", "suffix", "hidden", "NUL", "link", "control character", "case", "no package", "no zip",
        "compressed", "encrypted", "false size", "size after the end", "duplicate",
    ],
)
def test_an_unexpected_wheel_archive_is_refused(release, content) -> None:
    if content is None:
        with pytest.warns(UserWarning, match="Duplicate"):
            content = zipped(WHEEL, OTHER, OTHER)
    release.add(ZIP, content)
    release.refuse(f"^archive: {re.escape(ZIP)} (has an unexpected entry|does not have|cannot be read)")


@pytest.mark.parametrize(
    "entries",
    [
        [*PROGRAM, (f"{TOP}/../x", tarfile.REGTYPE)], [*PROGRAM, ("other/x", tarfile.REGTYPE)],
        [*PROGRAM, (f"{TOP}/x", tarfile.SYMTYPE)], [*PROGRAM, PROGRAM[-1]], PROGRAM[:-1],
        [(f"{TOP}/privilege-broker-mcp", tarfile.LNKTYPE)], [(f"{TOP}/privilege-broker-mcp", tarfile.DIRTYPE)],
    ],
    ids=["parent", "other top", "link", "duplicate", "no program", "linked program", "directory"],
)
def test_an_unexpected_server_archive_is_refused(release, entries) -> None:
    release.add(TAR, tarred(*entries))
    release.refuse(f"^archive: {re.escape(TAR)} (has an unexpected entry|does not have)", MCP_SERVER)


@pytest.mark.parametrize(
    ("wanted", "limit", "reason"),
    [
        (WHEELS, "_CONTENT_LIMIT", f"{WHEEL} is larger than"), (WHEELS, "_ENTRY_LIMIT", "more than 1 entries"),
        # The complete tar is limited, not only the program in it.
        (MCP_SERVER, "_CONTENT_LIMIT", "archive.tar is larger than"), (MCP_SERVER, "_ENTRY_LIMIT", "unexpected entry"),
    ],
)
def test_the_unpacked_size_and_number_are_limited(release, monkeypatch, wanted, limit, reason) -> None:
    monkeypatch.setattr(updater_files, limit, 1)
    release.refuse(f"^archive: .*{reason}", wanted)


def test_a_change_after_the_copy_has_no_effect(release, monkeypatch) -> None:
    verify = updater_files._verify

    def change(path: Path, *arguments: object) -> None:
        (release.source / ZIP).write_bytes(zipped("changed.py"))
        release.root.write_text("changed")
        assert Path(arguments[-1][1]).read_text() == "{}"
        verify(path, *arguments)
        (release.source / ZIP).write_bytes(zipped("changed.py"))

    monkeypatch.setattr(updater_files, "_verify", change)
    assert {path.name for path in (release.fetch(copied=True) / "wheels").iterdir()} == {WHEEL, OTHER}


def test_a_source_that_grows_is_refused(release, monkeypatch) -> None:
    write = updater_files.write_all

    def grow(descriptor: int, chunk: bytes) -> None:
        write(descriptor, chunk)
        with (release.source / WHEEL).open("ab") as file:
            file.write(b"x" * (100 if file.tell() < 10000 else 0))

    monkeypatch.setattr(updater_files, "write_all", grow)
    monkeypatch.setattr(updater_files, "_FILE_LIMIT", 1000)
    release.refuse("is larger than 1000 bytes", PACKAGE, copied=True)


def test_a_source_that_is_not_a_regular_file_is_refused(release) -> None:
    (release.source / ZIP).rename(release.source / "other")
    (release.source / ZIP).symlink_to("other")
    release.refuse("symbolic links", copied=True)
    (release.source / ZIP).unlink()
    os.mkfifo(release.source / ZIP)
    release.refuse("not a regular file", copied=True)


def test_a_copied_trusted_root_is_named_and_not_used(release, capsys) -> None:
    (release.source / "trusted_root.json").write_text("{}")
    release.fetch(copied=True)
    assert "trusted_root.json in the copied directory is not used" in capsys.readouterr().err
    assert not any(str(release.source) in argument for call in release.calls() for argument in call)
    for path in release.parent.iterdir():
        updater_files.shutil.rmtree(path)
    release.root.unlink()
    release.refuse("trusted root: .* cannot be read", copied=True)
    assert "trusted_root.json in the copied directory is not used" in capsys.readouterr().err


@pytest.mark.parametrize("change", ["file", "directory", "owner", "link"])
def test_a_trusted_root_that_another_account_can_change_is_refused(release, monkeypatch, change) -> None:
    if change == "link":
        release.root.rename(release.root.with_name("other"))
        release.root.symlink_to("other")
    elif change == "owner":
        status = updater_files._status
        other = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=os.getuid() + 1)
        monkeypatch.setattr(updater_files, "_status", lambda path: other if path == release.root else status(path))
    else:
        (release.root if change == "file" else release.root.parent).chmod(0o775)
    release.refuse("^trusted root: .* " + ("is a link" if change == "link" else "must belong to root"), copied=True)
    assert release.calls() == []


@pytest.mark.parametrize("copied", [False, True])
@pytest.mark.parametrize("limit", ["_FILE_LIMIT", "_REPLY_LIMIT"])
def test_an_oversize_file_or_reply_is_refused(release, monkeypatch, copied, limit) -> None:
    monkeypatch.setattr(updater_files, limit, 100)
    release.refuse("is larger than 100 bytes", copied=copied)
    assert release.calls() == []


def test_a_redirect_is_a_new_request_without_the_password_of_the_proxy(release, monkeypatch) -> None:
    monkeypatch.setenv("https_proxy", "http://user:synthetic-password@proxy.example:3128")
    monkeypatch.setenv("no_proxy", "files.example")
    target = "https://files.example/file"
    release.replies |= {URL: (302, f"Location: {target}\n\n", b""), target: release.replies[URL]}
    release.fetch()
    first, second = release.requests[:2]
    assert first.host == "proxy.example:3128" and first.has_header("Proxy-authorization")
    assert second.host == "files.example" and not second.has_header("Proxy-authorization")


def test_the_body_of_a_redirect_is_not_read(release) -> None:
    class Unread(io.BytesIO):
        def read(self, *_: object) -> bytes:
            pytest.fail("the body was read")

    # The target can be relative.
    release.replies["https://github.com/file"] = release.replies[URL]
    release.replies[URL] = (302, "Location: /file\n\n", Unread())
    release.fetch()


@pytest.mark.parametrize(
    ("status", "headers", "reason"),
    [
        (302, "Location: http://files.example/file\n\n", "a redirect does not go to an HTTPS address"),
        (302, "Location: file:///etc/hostname\n\n", "a redirect does not go to an HTTPS address"),
        (302, "", "status 302 and no file"), (404, "Location: https://files.example/file\n\n", "status 404"),
        (302, f"Location: {URL}\n\n", "more than 5 redirects"),
    ],
    ids=["http", "file", "no target", "not a redirect", "too many"],
)
def test_another_redirect_is_refused(release, status, headers, reason) -> None:
    release.replies |= {URL: (status, headers, b""), "http://files.example/file": (200, "", b"wheels")}
    release.replies["https://files.example/file"] = (200, "", b"wheels")
    release.refuse(f"^download of {ZIP}: .*{reason}")
    assert len(release.requests) == (6 if "more than" in reason else 1)


def test_a_failed_transfer_does_not_show_the_proxy(release, monkeypatch) -> None:
    monkeypatch.setenv("https_proxy", "http:/user:synthetic-password@proxy.example")
    with pytest.raises(UpdaterError) as error:
        release.fetch()
    assert "ValueError" in str(error.value) and "synthetic-password" not in str(error.value)


def test_a_slow_transfer_ends(release, monkeypatch) -> None:
    monkeypatch.setattr(updater_files, "_DOWNLOAD_SECONDS", 0.1)
    monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", lambda *_: updater.time.sleep(5))
    release.refuse("did not end in 0.1 seconds")


@pytest.mark.parametrize("copied", [False, True])
@pytest.mark.parametrize("caller_home", ["/synthetic-caller-home", None])
def test_fetch_pins_home_to_state_directory_for_cosign(release, tmp_path, monkeypatch, copied, caller_home) -> None:
    monkeypatch.setenv("HOME", caller_home) if caller_home else monkeypatch.delenv("HOME", raising=False)
    home_log, cosign = tmp_path / "cosign-homes", tmp_path / "cosign"
    snippet = f'import os\nopen({str(home_log)!r}, "a").write((os.environ.get("HOME") or "") + "\\n")\n'
    cosign.write_text(cosign.read_text().replace("import base64", f"{snippet}import base64", 1))
    release.fetch(copied=copied)
    assert set(home_log.read_text().splitlines()) == {str(release.state)}
    assert os.environ.get("HOME") == caller_home


@pytest.mark.parametrize("case", ["link", "writable", "sticky", "ancestor", "owner"])
def test_fetch_refuses_unsafe_state_directory_before_cosign(release, tmp_path, monkeypatch, case) -> None:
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
    release.refuse("^lock: ")
    assert release.calls() == []


def test_github_token_is_sent_only_to_github_api_and_never_to_cosign(release, tmp_path, monkeypatch) -> None:
    token = "ghp_synthToken123"
    env_log, cosign = tmp_path / "cosign-env", tmp_path / "cosign"
    snippet = f'import os, sys\nopen({str(env_log)!r}, "a").write(repr((sys.argv, dict(os.environ))) + "\\n")\n'
    cosign.write_text(cosign.read_text().replace("import base64", f"{snippet}import base64", 1))
    release.fetch()
    assert not any(req.has_header("Authorization") for req in release.requests)
    release.requests.clear()
    release.fetch(github_token=token)
    api = [req for req in release.requests if req.full_url.startswith("https://api.github.com/")]
    files = [req for req in release.requests if req.full_url.startswith("https://github.com/")]
    assert api and all(req.get_header("Authorization") == f"Bearer {token}" for req in api)
    assert files and not any(req.has_header("Authorization") for req in files)
    assert token not in env_log.read_text()


@pytest.mark.parametrize(
    "target",
    [
        "https://objects.githubusercontent.com/attestations",
        "https://api.github.com:8443/attestations",
        "https://api.github.com.evil.example/attestations",
    ],
)
def test_github_token_is_dropped_on_redirect_off_api_github(release, tmp_path, target) -> None:
    token, start = "ghp_synthToken123", "https://api.github.com/repos/mikomiel/privilege-broker/attestations/sha256:x"
    release.replies |= {start: (302, f"Location: {target}\n\n", b""), target: (200, "", b"{}")}
    updater_files._download(start, tmp_path / "out", 1024, 5, github_token=token)
    first, second = release.requests
    assert first.get_header("Authorization") == f"Bearer {token}"
    assert not second.has_header("Authorization")


@pytest.mark.parametrize(("mode", "content"), [(0o600, b"ghp_synthToken123\n"), (0o400, b"ghp_synthToken123\r\n")])
def test_read_github_token_accepts_root_only_files(release, tmp_path, mode, content) -> None:
    path = tmp_path / "github-token"
    path.write_bytes(content)
    path.chmod(mode)
    assert updater_files._read_github_token(str(path)) == "ghp_synthToken123"


@pytest.mark.parametrize(
    "case",
    [
        "rel", "link", "dir_link", "owner", "0640", "0644", "0604", "fifo",
        "big", "empty", "ws", "nl", "ctl", "non_ascii",
    ],
)
def test_read_github_token_refuses_unsafe_or_malformed_files(release, tmp_path, monkeypatch, case) -> None:
    secret, path = "ghp_synthSecret99", tmp_path / "github-token"
    if case == "rel":
        target = "github-token"
    elif case == "link":
        real = tmp_path / "real"
        real.write_text(f"{secret}\n")
        real.chmod(0o600)
        path.symlink_to(real)
        target = str(path)
    elif case == "dir_link":
        real_dir = tmp_path / "real-dir"
        real_dir.mkdir(mode=0o700)
        (real_dir / "github-token").write_text(f"{secret}\n")
        (real_dir / "github-token").chmod(0o600)
        (link_dir := tmp_path / "link-dir").symlink_to(real_dir)
        target = str(link_dir / "github-token")
    elif case == "fifo":
        os.mkfifo(path, 0o600)
        target = str(path)
    else:
        payloads = {
            "big": b"x" * (updater_files._TOKEN_LIMIT + 1), "empty": b"", "ws": f"{secret} extra\n".encode(),
            "nl": f"{secret}\nsecond\n".encode(), "ctl": f"{secret}\x00\n".encode(),
            "non_ascii": f"{secret}\xff".encode(),
        }
        path.write_bytes(payloads.get(case, f"{secret}\n".encode()))
        path.chmod(int(case, 8) if case.isdigit() else 0o600)
        if case == "owner":
            status = updater_files._status
            other = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=os.getuid() + 1)
            monkeypatch.setattr(updater_files, "_status", lambda p: other if p == path else status(p))
        target = str(path)
    with pytest.raises(UpdaterError) as error:
        updater_files._read_github_token(target)
    assert secret not in str(error.value)


API = "https://api.github.com/repos/mikomiel/privilege-broker/attestations/sha256:x"
SPENT = "download of out: the quota of the GitHub API is used up"
REMEDY = "; --github-token-file gives a larger quota"


def refusal(release, tmp_path, url: str, status: int, headers: str, token: str | None) -> str:
    """Return the message of a download that gets this reply."""
    release.replies[url] = (status, headers + "\n", b"")
    with pytest.raises(UpdaterError) as error:
        updater_files._download(url, tmp_path / "out", 1024, 5, github_token=token)
    return str(error.value)


@pytest.mark.parametrize("token", ["ghp_synthToken123", None])
def test_a_status_401_names_the_token_file_only_with_a_token(release, tmp_path, token) -> None:
    message = refusal(release, tmp_path, API, 401, "", token)
    if token:
        assert message == "download of out: GitHub refused the token; check the file of --github-token-file"
    else:
        assert message == "download of out: the server answered with status 401 and no file"


@pytest.mark.parametrize("status", [403, 429])
@pytest.mark.parametrize("token", ["ghp_synthToken123", None])
def test_a_used_up_quota_is_named_with_its_end(release, tmp_path, status, token) -> None:
    headers = "x-ratelimit-remaining: 0\nx-ratelimit-reset: 1798761600\n"
    expected = f"{SPENT} until 2027-01-01 00:00:00 UTC" + ("" if token else REMEDY)
    assert refusal(release, tmp_path, API, status, headers, token) == expected


@pytest.mark.parametrize(
    "reset", [None, "", "-1", "+5", "1.5", "1e9", "0x10", "12345678901", "9" * 5000, "1798761600 x", "\u0661"]
)
def test_an_unusable_end_of_the_quota_is_left_out(release, tmp_path, reset) -> None:
    headers = "x-ratelimit-remaining: 0\n" + ("" if reset is None else f"x-ratelimit-reset: {reset}\n")
    assert refusal(release, tmp_path, API, 403, headers, None) == SPENT + REMEDY


@pytest.mark.parametrize(
    ("url", "status", "remaining"),
    [
        (API, 403, "1"),
        (API, 429, None),
        (API, 500, "0"),
        (URL, 403, "0"),
        ("https://api.github.com:8443/x", 429, "0"),
    ],
)
def test_another_refusal_is_not_a_used_up_quota(release, tmp_path, url, status, remaining) -> None:
    headers = "" if remaining is None else f"x-ratelimit-remaining: {remaining}\n"
    message = refusal(release, tmp_path, url, status, headers, None)
    assert message == f"download of out: the server answered with status {status} and no file"


def test_a_token_path_that_a_terminal_cannot_show_is_not_repeated(release, tmp_path) -> None:
    with pytest.raises(UpdaterError, match="has a character that a terminal cannot show") as error:
        updater_files._read_github_token(str(tmp_path / "token\x1b[2J"))
    assert "\x1b" not in str(error.value) and "[2J" not in str(error.value)


def test_a_token_in_place_of_its_file_is_not_repeated() -> None:
    with pytest.raises(UpdaterError, match="must be absolute") as error:
        updater_files._read_github_token("ghp_synthValue")
    assert "ghp_synthValue" not in str(error.value)

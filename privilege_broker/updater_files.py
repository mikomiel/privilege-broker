"""The verified files of a release, for an update of the components or of the updater.

:func:`fetch` gets the files from the public GitHub release, or copies them from a
directory that a person filled. It then has the only copy that counts, in a new
directory that only root can read. ``cosign`` must accept each file as made by the
release workflow of exactly this version before an archive is opened.

A directory for a host without internet access has the release files with their names,
and for each file its attestation as ``gh attestation download FILE --repo
mikomiel/privilege-broker`` writes it: ``sha256:<hash of the file>.jsonl``, with one
bundle in each line. The trusted root of Sigstore is never read from that directory.

It imports only the standard library.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import stat
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager, nullcontext
from pathlib import Path

from . import updater, updater_storage
from .updater_storage import UpdaterError, write_all

_RELEASES = "https://github.com/mikomiel/privilege-broker/releases/download"
_ATTESTATIONS = "https://api.github.com/repos/mikomiel/privilege-broker/attestations"
_TRUSTED_ROOT = "/etc/privilege-broker/sigstore-root.json"
# Usual names of a trusted root. A person must know that a copied one is not used.
_COPIED_ROOTS = ("sigstore-root.json", "trusted_root.json", "trusted_root.jsonl", "trusted-root.json", "root.json")
_ROOT_UID = 0
_ARCHITECTURES = ("amd64", "arm64")
WHEELS, MCP_SERVER, PACKAGE = "wheels", "mcp-server", "package"
_NAMES = {
    WHEELS: "privilege-broker-wheels_{version}_linux_{architecture}.zip",
    MCP_SERVER: "privilege-broker-mcp_{version}_linux_{architecture}.tar.gz",
    PACKAGE: "privilege_broker-{version}-py3-none-any.whl",
}
_PROGRAM = "privilege-broker-mcp"
_FILE_LIMIT = 256 << 20
_REPLY_LIMIT = 4 << 20
_CONTENT_LIMIT = 512 << 20  # Of all files in one archive.
_ENTRY_LIMIT = 500
_BUNDLE_KEYS = {"mediaType", "verificationMaterial", "dsseEnvelope"}
_STATEMENT_LIMIT = 10  # GitHub returns two for a release file.
_REDIRECT_LIMIT = 5
_DOWNLOAD_SECONDS = 900
_REPLY_SECONDS = 60
_SOCKET_SECONDS = 30
_TOKEN_LIMIT = 4096
_TOKEN = re.compile(r"[\x21-\x7e]+")
_WHEEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+]*(-[A-Za-z0-9_.+]+){4,5}\.whl")
_UNREADABLE = (EOFError, RuntimeError, ValueError, zlib.error, zipfile.BadZipFile, tarfile.TarError)


def fetch(
    version: str,
    architecture: str,
    wanted: Collection[str],
    parent: str,
    source: str | None = None,
    *,
    github_token: str | None = None,
) -> Path:
    """Return a new directory in *parent* with the *wanted* verified files of a release.

    *wanted* has ``WHEELS``, ``MCP_SERVER`` or ``PACKAGE``. The release files keep their
    names. ``wheels/`` has the content of the wheel archive, and ``privilege-broker-mcp``
    is the MCP server. No file is executable. *source* is the directory of ``--from``.

    The caller removes the directory. After a failure, it is removed here if possible. A
    killed process or a failed removal leaves a directory ``files-*`` in *parent*.
    """
    if re.fullmatch(updater._VERSION, version) is None:
        raise UpdaterError("files: the version is not X.Y.Z")
    if architecture not in _ARCHITECTURES:
        raise UpdaterError(f"files: the architecture must be one of {', '.join(_ARCHITECTURES)}")
    if not wanted or not set(wanted) <= set(_NAMES):
        raise UpdaterError("files: there is no valid list of files")
    _require_only_root("files", parent, stat.S_ISDIR)
    names = {kind: name.format(version=version, architecture=architecture) for kind, name in _NAMES.items()}
    with updater_storage._step("files"):
        directory = Path(tempfile.mkdtemp(prefix="files-", dir=parent))  # It has the mode 0700.
        try:
            with _origin(version, source, directory, github_token=github_token) as (get_file, get_bundles, options):
                for kind in wanted:
                    get_file(names[kind], directory / names[kind])
                    _verify(directory / names[kind], version, get_bundles, options)
            # Nothing is opened before all files are verified.
            if WHEELS in wanted:
                _unpack_wheels(directory / names[WHEELS], names[PACKAGE])
            if MCP_SERVER in wanted:
                _unpack_program(directory / names[MCP_SERVER])
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            raise
    return directory


@contextmanager
def _origin(
    version: str, source: str | None, target: Path, *, github_token: str | None = None
) -> Iterator[tuple[Callable, Callable, list[str]]]:
    """Give a function for a release file, one for its bundles, and the options for cosign."""
    if source is None:
        yield (
            lambda name, path: _download(f"{_RELEASES}/v{version}/{name}", path, _FILE_LIMIT, _DOWNLOAD_SECONDS),
            lambda digest, path: _downloaded_bundles(digest, path, github_token=github_token),
            [],
        )
        return
    trusted_root = target / "trusted-root.json"
    directory = updater_storage._open_directory(os.path.abspath(source))
    try:
        for name in _COPIED_ROOTS:
            if updater_storage._lstat(directory, name) is not None:
                print(f"privilege-broker-updater: {name} in the copied directory is not used", file=sys.stderr)
        # After the check, only root can change the file. The copy makes all calls of cosign use the same one.
        _require_only_root("trusted root", _TRUSTED_ROOT, stat.S_ISREG)
        _copy(directory, _TRUSTED_ROOT, trusted_root, _REPLY_LIMIT)  # An absolute path ignores the directory.
        yield (
            lambda name, path: _copy(directory, name, path, _FILE_LIMIT),
            lambda digest, path: _copied_bundles(directory, digest, path),
            ["--trusted-root", str(trusted_root)],
        )
        trusted_root.unlink()
    finally:
        os.close(directory)


def _status(path: Path) -> os.stat_result:
    return os.lstat(path)


def _require_only_root(step: str, path: str, expected: Callable[[int], bool]) -> None:
    """Refuse a path that another account can change, or that has a link.

    From the top, each directory that passes also protects the name of the next one.
    """
    if not os.path.isabs(path) or os.path.normpath(path) != path:
        raise UpdaterError(f"{step}: {path!r} is not a plain absolute path")
    for part in [*reversed(Path(path).parents), Path(path)]:
        try:
            status = _status(part)
        except OSError as exc:
            raise UpdaterError(f"{step}: {part} cannot be read: {exc.strerror}") from None
        if not (expected if part == Path(path) else stat.S_ISDIR)(status.st_mode):
            raise UpdaterError(f"{step}: {part} is a link or has the wrong type")
        if status.st_uid != _ROOT_UID or status.st_mode & 0o022:
            raise UpdaterError(f"{step}: {part} must belong to root, without group or other write access")


def _read_github_token(path: str) -> str:
    """Read one GitHub API token from a root-only file without echoing its content."""
    step = "github token"
    if not path.startswith("/"):  # It can be the token itself, so the message does not repeat it.
        raise UpdaterError(f"{step}: the path of --github-token-file must be absolute")
    if not path.isprintable():  # The messages show it, also in a command to copy.
        raise UpdaterError(f"{step}: the path of --github-token-file has a character that a terminal cannot show")
    _require_only_root(step, path, stat.S_ISREG)
    try:
        descriptor = os.open(path, updater_storage._READ)
    except OSError as exc:
        raise UpdaterError(f"{step}: {path} cannot be opened: {exc.strerror}") from None
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            raise UpdaterError(f"{step}: {path} is not a regular file")
        if status.st_uid != _ROOT_UID or (status.st_mode & 0o077):
            raise UpdaterError(f"{step}: {path} must belong to root without group or other permissions")
        data = bytearray()
        while chunk := os.read(descriptor, _TOKEN_LIMIT + 1 - len(data)):
            data += chunk
            if len(data) > _TOKEN_LIMIT:
                raise UpdaterError(f"{step}: {path} is larger than {_TOKEN_LIMIT} bytes")
    except OSError as exc:
        raise UpdaterError(f"{step}: {path} cannot be read: {exc.strerror}") from None
    finally:
        os.close(descriptor)
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise UpdaterError(f"{step}: {path} must contain ASCII text") from None
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if _TOKEN.fullmatch(text) is None:
        raise UpdaterError(f"{step}: {path} must contain a single non-empty token without whitespace")
    return text


def _write(step: str, path: Path, read: Callable[[int], bytes], limit: int) -> int:
    """Write at most *limit* bytes into a new file and return their number."""
    size = 0
    descriptor = os.open(path, updater_storage._NEW, 0o600)
    try:
        while chunk := read(1 << 20):
            size += len(chunk)
            if size > limit:
                raise UpdaterError(f"{step}: {path.name} is larger than {limit} bytes")
            write_all(descriptor, chunk)
    finally:
        os.close(descriptor)
    return size


@contextmanager
def _time_limit(step: str, seconds: int) -> Iterator[None]:
    """A limit for the whole transfer. The limit of a socket starts again with each byte."""

    def stop(*_: object) -> None:
        raise UpdaterError(f"{step}: it did not end in {seconds} seconds")

    previous = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _download(url: str, path: Path, limit: int, seconds: int, *, github_token: str | None = None) -> None:
    # Without a handler for redirects: that of urllib gives the password of the proxy to
    # the next server and reads the complete body of a redirect.
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    step = f"download of {path.name}"
    try:
        with _time_limit(step, seconds):
            for _ in range(_REDIRECT_LIMIT + 1):
                if not url.startswith("https://"):
                    raise UpdaterError(f"{step}: a redirect does not go to an HTTPS address")
                headers = {}
                if github_token is not None and updater._is_github_api_url(url):
                    headers["Authorization"] = f"Bearer {github_token}"
                request = urllib.request.Request(url, headers=headers)
                with opener.open(request, timeout=_SOCKET_SECONDS) as reply:
                    if reply.status == 200:
                        return _write(step, path, reply.read, limit)
                    if reply.status == 401 and headers:
                        raise UpdaterError(f"{step}: GitHub refused the token; check the file of --github-token-file")
                    spent = reply.status in (403, 429) and reply.headers["x-ratelimit-remaining"] == "0"
                    if spent and updater._is_github_api_url(url):
                        raise UpdaterError(_quota(step, reply.headers["x-ratelimit-reset"], bool(headers)))
                    target = reply.headers["Location"]
                    if reply.status not in (301, 302, 303, 307, 308) or not target:
                        raise UpdaterError(f"{step}: the server answered with status {reply.status} and no file")
                url = urllib.parse.urljoin(url, target)
            raise UpdaterError(f"{step}: there are more than {_REDIRECT_LIMIT} redirects")
    except (OSError, http.client.HTTPException, ValueError) as exc:
        # The complete text of the error can have the URL of a proxy with its password.
        cause = exc.reason if isinstance(getattr(exc, "reason", None), Exception) else exc
        reason = getattr(cause, "strerror", None) or type(cause).__name__
        raise UpdaterError(f"{step}: the transfer over HTTPS failed: {reason}") from None


def _quota(step: str, reset: str | None, with_token: bool) -> str:
    """Return the message for a used up quota. *reset* is a header of the reply, so it is untrusted."""
    message = f"{step}: the quota of the GitHub API is used up"
    if re.fullmatch(r"[0-9]{1,10}", reset or ""):
        message += f" until {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(int(reset)))} UTC"
    return message if with_token else f"{message}; --github-token-file gives a larger quota"


def _copy(directory: int, name: str, path: Path, limit: int) -> None:
    step = f"copy of {name}"
    with updater_storage._step(step):
        descriptor = os.open(name, updater_storage._READ, dir_fd=directory)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise UpdaterError(f"{step}: it is not a regular file")
            _write(step, path, lambda size: os.read(descriptor, size), limit)
        finally:
            os.close(descriptor)


def _downloaded_bundles(digest: str, path: Path, *, github_token: str | None = None) -> list:
    _download(f"{_ATTESTATIONS}/sha256:{digest}", path, _REPLY_LIMIT, _REPLY_SECONDS, github_token=github_token)
    return [entry["bundle"] for entry in json.loads(path.read_bytes())["attestations"]]


def _copied_bundles(directory: int, digest: str, path: Path) -> list:
    _copy(directory, f"sha256:{digest}.jsonl", path, _REPLY_LIMIT)
    return [json.loads(line) for line in path.read_bytes().splitlines() if line.strip()]


def _verify(path: Path, version: str, get_bundles: Callable[[str, Path], list], options: list[str]) -> None:
    """Fail unless cosign accepts one statement of the release workflow for this file and name."""
    home = updater_storage.ensure_state_directory(create=False)
    with path.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    reply, candidate = path.with_name("attestations"), path.with_name("bundle.json")
    try:
        bundles = get_bundles(digest, reply)
    except (ValueError, TypeError, KeyError, RecursionError):
        raise UpdaterError(f"attestation: the reply for {path.name} cannot be read") from None
    if len(bundles) > _STATEMENT_LIMIT:
        raise UpdaterError(f"attestation: {path.name} has more than {_STATEMENT_LIMIT} statements")
    failures = []
    home_ctx = nullcontext(home) if home is not None else tempfile.TemporaryDirectory(prefix="home-", dir=path.parent)
    with home_ctx as cosign_home:
        for bundle in bundles:
            # In its old format, cosign checks other fields and ignores a false dsseEnvelope. With
            # only these keys, only the new format can pass. It refuses unknown fields at each level.
            if not isinstance(bundle, dict) or set(bundle) != _BUNDLE_KEYS:
                failures.append("attestation: the statement does not have the expected format")
                continue
            candidate.write_text(json.dumps(bundle), encoding="utf-8")
            arguments = ["verify-blob-attestation", "--type", "slsaprovenance1", *updater._identity(version)]
            arguments += [*options, "--bundle", str(candidate), str(path)]
            try:
                updater._tool(
                    "attestation", updater._COSIGN, arguments, updater._COSIGN_SECONDS, variables={"HOME": cosign_home}
                )
                _require_name(bundle, path.name, digest)
                break
            except UpdaterError as exc:
                failures.append(str(exc))
        else:
            reasons = "; ".join(failures) or "there is no statement"
            raise UpdaterError(f"attestation: {path.name} has no accepted provenance: {reasons}")
    reply.unlink()
    candidate.unlink()


def _require_name(bundle: dict, name: str, digest: str) -> None:
    """Cosign compares only the hash, so another file of the same release would pass with this name."""
    try:
        subjects = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))["subject"]
        found = any(subject["name"] == name and subject["digest"]["sha256"] == digest for subject in subjects)
    except (ValueError, TypeError, KeyError):
        found = False
    if not found:
        raise UpdaterError(f"attestation: the statement does not name {name}")


@contextmanager
def _readable(archive: Path) -> Iterator[None]:
    try:
        yield
    except UpdaterError:
        raise
    except _UNREADABLE as exc:
        raise UpdaterError(f"archive: {archive.name} cannot be read: {type(exc).__name__}") from None


def _entry(ok: bool, archive: Path, name: str) -> None:
    if not ok:
        raise UpdaterError(f"archive: {archive.name} has an unexpected entry {name[:100]!a}")


def _unpack_wheels(path: Path, package: str) -> None:
    """Write the wheels of the flat archive into ``wheels/``."""
    target = path.with_name("wheels")
    target.mkdir(0o700)
    names = set()
    rest = _CONTENT_LIMIT
    with _readable(path), zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) > _ENTRY_LIMIT:
            raise UpdaterError(f"archive: {path.name} has more than {_ENTRY_LIMIT} entries")
        for entry in entries:
            name = entry.orig_filename  # The other name ends at a NUL character.
            regular = entry.create_system == 3 and stat.S_ISREG(entry.external_attr >> 16)
            # The release stores the wheels. Python has no memory limit for each kind of compression.
            stored = entry.compress_type == zipfile.ZIP_STORED and entry.file_size == entry.compress_size
            plain = _WHEEL.fullmatch(name) is not None and name.lower() not in names
            _entry(regular and stored and plain, path, name)
            names.add(name.lower())
            with archive.open(entry) as file:
                rest -= _write("archive", target / name, file.read, rest)
    if not (target / package).exists():
        raise UpdaterError(f"archive: {path.name} does not have {package}")


def _unpack_program(path: Path) -> None:
    """Write only the program. The archive also has directories and licences below one directory."""
    top = path.name.removesuffix(".tar.gz")
    plain = path.with_name("archive.tar")
    # Unpacked first with a limit, because a header can also have any size.
    with _readable(path), gzip.open(path) as packed:
        _write("archive", plain, packed.read, _CONTENT_LIMIT)
    names = set()
    with _readable(path), tarfile.open(plain, "r:") as archive:
        for entry in archive:
            parts = entry.name.split("/")
            ok = entry.type in (tarfile.REGTYPE, tarfile.DIRTYPE) and parts[0] == top
            ok = ok and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", part) for part in parts)
            _entry(ok and entry.name not in names and len(names) < _ENTRY_LIMIT, path, entry.name)
            names.add(entry.name)
            if entry.name == f"{top}/{_PROGRAM}":
                _entry(entry.isreg(), path, entry.name)
                with archive.extractfile(entry) as file:
                    _write("archive", path.with_name(_PROGRAM), file.read, _CONTENT_LIMIT)
    plain.unlink()
    if f"{top}/{_PROGRAM}" not in names:
        raise UpdaterError(f"archive: {path.name} does not have {_PROGRAM}")

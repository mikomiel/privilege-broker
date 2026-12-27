"""The verified files of a release, for an update of the components or of the updater.

:func:`fetch` gets the files from the public GitHub release. It writes the only copy
that counts into a new directory that only root can read. ``cosign`` must accept each
file as made by the release workflow of exactly this version. It opens no archive.

It imports only the standard library, and no command uses it yet.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import stat
import tempfile
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from pathlib import Path

from . import updater, updater_storage
from .updater_storage import UpdaterError, write_all

_RELEASES = "https://github.com/mikomiel/privilege-broker/releases/download"
_ATTESTATIONS = "https://api.github.com/repos/mikomiel/privilege-broker/attestations"
_ROOT_UID = 0
_ARCHITECTURES = ("amd64", "arm64")
WHEELS, MCP_SERVER, PACKAGE = "wheels", "mcp-server", "package"
_NAMES = {
    WHEELS: "privilege-broker-wheels_{version}_linux_{architecture}.zip",
    MCP_SERVER: "privilege-broker-mcp_{version}_linux_{architecture}.tar.gz",
    PACKAGE: "privilege_broker-{version}-py3-none-any.whl",
}
_FILE_LIMIT = 256 << 20
_REPLY_LIMIT = 4 << 20
_BUNDLE_KEYS = {"mediaType", "verificationMaterial", "dsseEnvelope"}
_STATEMENT_LIMIT = 10  # GitHub returns two for a release file.
_REDIRECT_LIMIT = 5
_DOWNLOAD_SECONDS = 900
_REPLY_SECONDS = 60
_SOCKET_SECONDS = 30


def fetch(version: str, architecture: str, wanted: Collection[str], parent: str) -> Path:
    """Return a new directory in *parent* with the *wanted* verified files of a release.

    *wanted* has ``WHEELS``, ``MCP_SERVER`` or ``PACKAGE``. The release files keep their
    names.

    The caller removes the directory. After a failure, it is removed here if possible. A
    killed process or a failed removal leaves a directory ``files-*`` in *parent*.
    """
    if re.fullmatch(updater._VERSION, version) is None:
        raise UpdaterError("files: the version is not X.Y.Z")
    if architecture not in _ARCHITECTURES:
        raise UpdaterError(f"files: the architecture must be one of {', '.join(_ARCHITECTURES)}")
    if not wanted or not set(wanted) <= set(_NAMES):
        raise UpdaterError("files: there is no valid list of files")
    _require_only_root("files", parent)
    names = {kind: name.format(version=version, architecture=architecture) for kind, name in _NAMES.items()}
    with updater_storage._step("files"):
        directory = Path(tempfile.mkdtemp(prefix="files-", dir=parent))  # It has the mode 0700.
        try:
            for kind in wanted:
                path = directory / names[kind]
                _download(f"{_RELEASES}/v{version}/{names[kind]}", path, _FILE_LIMIT, _DOWNLOAD_SECONDS)
                _verify(path, version)
        except BaseException:
            shutil.rmtree(directory, ignore_errors=True)
            raise
    return directory


def _status(path: Path) -> os.stat_result:
    return os.lstat(path)


def _require_only_root(step: str, path: str) -> None:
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
        if not stat.S_ISDIR(status.st_mode):
            raise UpdaterError(f"{step}: {part} is a link or not a directory")
        if status.st_uid != _ROOT_UID or status.st_mode & 0o022:
            raise UpdaterError(f"{step}: {part} must belong to root, without group or other write access")


def _write(step: str, path: Path, read: Callable[[int], bytes], limit: int) -> None:
    """Write at most *limit* bytes into a new file."""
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


def _download(url: str, path: Path, limit: int, seconds: int) -> None:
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
                with opener.open(url, timeout=_SOCKET_SECONDS) as reply:
                    if reply.status == 200:
                        return _write(step, path, reply.read, limit)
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


def _downloaded_bundles(digest: str, path: Path) -> list:
    _download(f"{_ATTESTATIONS}/sha256:{digest}", path, _REPLY_LIMIT, _REPLY_SECONDS)
    return [entry["bundle"] for entry in json.loads(path.read_bytes())["attestations"]]


def _verify(path: Path, version: str) -> None:
    """Fail unless cosign accepts one statement of the release workflow for this file and name."""
    with path.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    reply, candidate = path.with_name("attestations"), path.with_name("bundle.json")
    try:
        bundles = _downloaded_bundles(digest, reply)
    except (ValueError, TypeError, KeyError, RecursionError):
        raise UpdaterError(f"attestation: the reply for {path.name} cannot be read") from None
    if len(bundles) > _STATEMENT_LIMIT:
        raise UpdaterError(f"attestation: {path.name} has more than {_STATEMENT_LIMIT} statements")
    failures = []
    for bundle in bundles:
        # In its old format, cosign checks other fields and ignores a false dsseEnvelope. With
        # only these keys, only the new format can pass. It refuses unknown fields at each level.
        if not isinstance(bundle, dict) or set(bundle) != _BUNDLE_KEYS:
            failures.append("attestation: the statement does not have the expected format")
            continue
        candidate.write_text(json.dumps(bundle), encoding="utf-8")
        arguments = ["verify-blob-attestation", "--type", "slsaprovenance1", *updater._identity(version)]
        arguments += ["--bundle", str(candidate), str(path)]
        try:
            updater._tool("attestation", updater._COSIGN, arguments, updater._COSIGN_SECONDS)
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

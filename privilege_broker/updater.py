"""Command that installs an approved and attested newer release of the service.

``check`` reads the approved image from a file, reads the running release from
Podman and verifies the attestation of a newer release. It changes nothing. It also
asks GitHub for the newest release, only to print a notice.

``approve`` finds the digest of a version, asks a person, writes that file and
starts the unit that runs ``apply``. ``doctor``, in ``updater_doctor``, checks the
host and changes nothing. ``upgrade`` and ``return``, in ``updater_components``, change the
version of the bridge, the worker and the MCP server on their host. ``self-upgrade``, in
``updater_self``, changes the version of the updater.

``apply`` replaces the image: ``prepare`` completes an earlier run, ``back_up``
closes the service and copies its database, and ``exchange`` tries the new version
while the service is closed. ``give_back`` returns to the earlier version and
database, and ``open_service`` ends each update.

It imports only the standard library, so it runs without the dependencies.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import re
import selectors
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import PurePosixPath

from . import updater_storage
from .core.redirects import RejectRedirects
from .core.version import package_version
from .updater_storage import State, Storage, UpdaterError, open_storage, write_all

# These are not options, because an option could turn the attestation check off.
_IMAGE = "ghcr.io/mikomiel/privilege-broker"
_IDENTITY = "https://github.com/mikomiel/privilege-broker/.github/workflows/release.yml@refs/tags/v"
_NOTES = "https://github.com/mikomiel/privilege-broker/releases/tag/v"
_ISSUER = "https://token.actions.githubusercontent.com"
_GITHUB_API_HOST = "api.github.com"
_LATEST = "https://api.github.com/repos/mikomiel/privilege-broker/releases/latest"
_LATEST_SECONDS = 5
_LATEST_LIMIT = 1024 * 1024
_COSIGN = "/usr/local/bin/cosign"
_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_PROXY_VARIABLES = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy")
_PROXY_ENV_SOURCES = ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy")
# No other variable reaches a tool: cosign has variables that change its trust root.
_PASSED_VARIABLES = ("HOME", *_PROXY_VARIABLES)
_CURRENT = "localhost/privilege-broker:current"
_PREVIOUS = "localhost/privilege-broker:previous"  # For a manual return.
_HELPER = "privilege-broker-updater-helper"
_STATE_COMMAND = "privilege-broker-state"
_DATABASE_SETTING = "PVE_BROKER_DATABASE"
_SETTING = r"(?:PVE|UNIFI)_BROKER_[A-Z0-9_]+"
# Options of "podman run" that can change the settings or the access to their files, and that are not repeated.
_NOT_REPEATED = ["-u", "-w", "--env-host", "--env-merge", "--gidmap", "--group-add", "--mount", "--subgidname"]
_NOT_REPEATED += ["--subuidname", "--uidmap", "--unsetenv", "--unsetenv-all", "--user", "--userns"]
_NOT_REPEATED += ["--volumes-from", "--workdir"]
_FLAGS = ("", "ro", "rw", "z")  # Of a volume that a helper can also mount.
_PODMAN_SECONDS = 60
_COSIGN_SECONDS = 300
_COSIGN_ATTEMPTS = 3  # The registry can fail to give a stored attestation for a short time.
_PULL_SECONDS = 900
_COMMAND_SECONDS = 300  # A command of an image, systemctl and sync.
_BACKUP_SECONDS = 600
_OPEN_SECONDS = 60  # How long an opening waits for the container and for readiness.
_TRIAL_SECONDS = 300  # How long the new version has to become ready and stay ready.
_STABLE_SECONDS = 30
_RETRY_SECONDS = 2
_FACTS_SECONDS = 20
_WORKER_SECONDS = 60  # The longest wait for a call of the worker after an update.
_LAST_POLL_SECONDS = 5  # Kept for the last call in this wait, so that it has the time to end.
_RECENT_SECONDS = 300
_UPDATE_SECONDS = 4 * 3600 + 300  # Longer than TimeoutStartSec of the sample unit.
_MARGIN = 16 * 1024 * 1024
_PIN_OWNER = 0  # Root. Also the only account that can run ``apply``.
_DEFAULTS = {  # Of ``approve`` and ``doctor``.
    "--pin": "/etc/privilege-broker/approved-image",
    "--container": "privilege-broker",
    "--service": "privilege-broker.service",
    "--database": "/var/lib/privilege-broker/broker.sqlite3",
    "--updater": "privilege-broker-updater.service",
}
# Longer than every valid line, so a file that is cut here never matches.
_PIN_LIMIT = 256

_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_VERSION = rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}"
_NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]*"
_UNIT = r"[a-zA-Z0-9][a-zA-Z0-9_.@:-]*"
_DIGEST = r"sha256:[0-9a-f]{64}"
_PIN = re.compile(rf"{re.escape(_IMAGE)}:({_VERSION})@({_DIGEST})\n?")
_PROXY_SCHEME = re.compile(r"(?i)(?:https?|socks[45][ah]?):(?:\\?/){1,2}")
_PROXY_HOST = r"(?:\[[0-9A-Fa-f:]+\](?::\d+)?|(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+(?::\d+)?|[A-Za-z0-9-]+:\d+|localhost)"
_NON_HOST_AT = r"(?!(?i:sha(?:256|384|512):|refs/))"
_CRED_CHAR = r'(?:\\["\']|(?!:\s)[^"\'])'
_HOST_END = r"(?=$|[\s\"'/:,\\;)\]])"
_CRED_WITH_HOST = re.compile(
    rf"^[^\s:/\\'\"><,;]+:{_CRED_CHAR}*@(?={_NON_HOST_AT}{_PROXY_HOST}{_HOST_END})", re.DOTALL
)
_CRED_SINGLE_HOST = re.compile(
    rf"^[^\s:/\\'\"><,;]+:(?!\d+(?:\\?/|\s|$)){_CRED_CHAR}*@(?={_NON_HOST_AT}[A-Za-z0-9-]+{_HOST_END})", re.DOTALL
)
_CRED_TIGHT = re.compile(r"^[^/\\\s]*@")
_CRED_UNCLOSED = re.compile(r'^[^\s:/\\@"\'<>,;\[]+:(?!\d+(?:\\?/|"|\'|\s|$))(?:\\["\']|[^"\'])+(?=["\'])', re.DOTALL)
_DOUBLE_SLASH_CRED = re.compile(r"(?P<slashes>(?:\\?/){2})[^/\\\s]*@")
_SCHEMELESS_CRED = re.compile(
    rf"(^|[\s\"'(\[,=])(?!(?i:https?|socks[45][ah]?|sha(?:256|384|512)):)"
    rf"[^\s:/\\@\"'<>,;=]+:(?!\s){_CRED_CHAR}{{0,512}}@(?={_NON_HOST_AT}{_PROXY_HOST}{_HOST_END})",
    re.DOTALL,
)
_LOOKUP_TARGET = re.compile(r"(?i)\blookup\s+([^\r\n]+?)(?=(?:\s+on\s+[^\s\r\n]+)?: )")
_ADDRESS_TARGET = re.compile(r"(?i)\baddress\s+([^\r\n]+?)(?=: (?:invalid|missing|too many|unknown|unexpected))")
_PLAIN_HOSTNAME = re.compile(r"^[A-Za-z0-9.-]+$")
_PLAIN_HOST_PORT = re.compile(r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+):\d+$")
_STDERR_LIMIT = 65536


class WorkInProgress(UpdaterError):
    """Somebody waits for a decision, a pickup or a grant, so the update waits."""


class _ToolFailed(UpdaterError):
    """A tool ran and ended with a status that is a failure."""


class _TrialOpened(UpdaterError):
    """The new version became ready and open during the trial, so a return would lose decisions."""


@dataclass(frozen=True)
class Release:
    version: str
    digest: str


@dataclass(frozen=True)
class Service:
    """The service that an update replaces."""

    unit: str
    container: str
    database: str  # A path on the host.

    def __post_init__(self) -> None:
        if not re.fullmatch(_UNIT, self.unit) or not re.fullmatch(_NAME, self.container):
            raise UpdaterError("service: the unit name or the container name is not valid")
        if ":" in self.database:  # Podman would read it as a part of the volume option.
            raise UpdaterError("service: the path of the database must not contain ':'")


@dataclass(frozen=True)
class Exchange:
    """What the trial and the return need after the backup."""

    release: Release
    previous: str  # The ID of the image that ran.
    image: str  # The ID of the new image.
    backup_sha256: str
    backup_inode: int
    database_uid: int
    database_gid: int


def approved_release(pin: str) -> Release:
    """Return the release that has consent. The pin file is the only source."""
    parent, name = os.path.split(pin)
    if name in ("", ".", ".."):
        raise UpdaterError("consent: the pin file cannot be read: invalid file name")
    directory = updater_storage.open_consent_directory(parent, owner=_PIN_OWNER)
    try:
        # O_NONBLOCK: the open of a FIFO must not wait for a writer.
        # O_NOFOLLOW: a link in the place of the pin file is refused.
        flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with open(name, "rb", opener=lambda path, mode: os.open(path, mode | flags, dir_fd=directory)) as file:
            status = os.fstat(file.fileno())
            if not stat.S_ISREG(status.st_mode):
                raise UpdaterError("consent: the pin file is not a regular file")
            if status.st_nlink != 1:
                raise UpdaterError("consent: the pin file has more than one hard link")
            if status.st_uid != _PIN_OWNER or status.st_mode & 0o022:
                raise UpdaterError("consent: the pin file must belong to root, without group or other write access")
            content = file.read(_PIN_LIMIT)
    except OSError as exc:
        raise UpdaterError(f"consent: the pin file cannot be read: {exc.strerror}") from exc
    finally:
        os.close(directory)
    match = _PIN.fullmatch(content.decode("ascii", errors="replace"))
    if match is None:
        raise UpdaterError(f"consent: the pin file must be one line {_IMAGE}:X.Y.Z@sha256:DIGEST")
    return Release(*match.groups())


def _command(step: str, program: str, arguments: list[str]) -> tuple[list[str], dict[str, str]]:
    executable = shutil.which(program, path=_PATH)
    if executable is None:
        raise UpdaterError(f"{step}: {os.path.basename(program)} is not installed")
    environment = {key: os.environ[key] for key in _PASSED_VARIABLES if key in os.environ}
    environment["PATH"] = _PATH
    return [executable, *arguments], environment


def _is_github_api_url(url: str) -> bool:
    """Return True only for https://api.github.com on the default port with no userinfo."""
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme.lower() == "https"
        and (parsed.hostname or "").lower() == _GITHUB_API_HOST
        and port in (None, 443)
        and parsed.username is None
        and parsed.password is None
    )


def _proxy_env_secrets() -> tuple[list[str], set[str]]:
    """Return credential strings and parsed host/port segments from configured proxy env vars."""
    tokens: set[str] = set()
    segments: set[str] = set()
    for name in _PROXY_ENV_SOURCES:
        body = _PROXY_SCHEME.sub("", os.environ.get(name, ""), count=1)
        if "@" in body:
            userinfo = body.rpartition("@")[0]
            parts = [userinfo, *(userinfo.split(":", 1)[1:] if ":" in userinfo else ())]
            authority = re.split(r"[/\\\s]", body, maxsplit=1)[0]
            if "@" in authority:
                host_part = authority.rpartition("@")[2]
                segments.add(host_part)
                if ":" in host_part and not host_part.startswith("["):
                    segments.add(host_part.split(":", 1)[0])
            elif ":" in authority:
                segments.update((authority, *authority.split(":", 1)))
            found = {piece for item in parts for piece in (item, *re.split(r"[\r\n]+", item)) if piece}
            tokens |= found
            segments |= found
        elif ":" in body and not body.startswith("["):
            after = body.split(":", 1)[1]
            if after and not re.fullmatch(r"\d+(?:/.*)?", after):
                tokens.add(after)
                segments.add(after)
    expanded = {
        variant
        for token in tokens
        for variant in (
            token,
            token.replace("/", r"\/"),
            token.replace("\\", r"\\").replace('"', r"\"").replace("\n", r"\n").replace("\r", r"\r"),
            token.replace("\t", r"\t"),
        )
        if len(variant) >= 4
    }
    return sorted(expanded, key=len, reverse=True), {item for item in segments if item}


def _redact_scheme_urls(text: str) -> str:
    """Strip credentials after proxy/HTTP URL schemes across slashes, whitespace, and newlines."""
    matches = list(_PROXY_SCHEME.finditer(text))
    if not matches:
        return _DOUBLE_SLASH_CRED.sub(r"\g<slashes>", text)
    chunks = [_DOUBLE_SLASH_CRED.sub(r"\g<slashes>", text[: matches[0].start()])]
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        prefix, rest = match.group(0), text[match.end() : end]
        quoted = match.start() > 0 and text[match.start() - 1] in ('"', "'")
        cleaned, count = _CRED_WITH_HOST.subn("", rest, count=1)
        if not count:
            cleaned, count = _CRED_TIGHT.subn("", rest, count=1)
        if not count:
            cleaned, count = _CRED_SINGLE_HOST.subn("", rest, count=1)
        if not count and quoted:
            cleaned = _CRED_UNCLOSED.sub("<redacted>", rest, count=1)
        chunks.append(prefix + _DOUBLE_SLASH_CRED.sub(r"\g<slashes>", cleaned))
    return "".join(chunks)


def _redact(text: str) -> str:
    """Remove proxy credentials and diagnostic host-segment leaks from tool output."""
    tokens, segments = _proxy_env_secrets()
    text = _redact_scheme_urls(text)
    proxy_context = "proxy" in text.lower()

    def redact_lookup(match: re.Match[str]) -> str:
        target = match.group(1)
        bad = proxy_context or _PLAIN_HOSTNAME.fullmatch(target) is None
        if bad or target in segments or (target.split("/", 1)[1] if "/" in target else target) in segments:
            return "lookup <redacted>"
        return match.group(0)

    def redact_address(match: re.Match[str]) -> str:
        target = match.group(1)
        bad = proxy_context or _PLAIN_HOST_PORT.fullmatch(target) is None or target in segments
        return "address <redacted>" if bad else match.group(0)

    text = _ADDRESS_TARGET.sub(redact_address, _LOOKUP_TARGET.sub(redact_lookup, text))
    if "@" in text:
        text = _SCHEMELESS_CRED.sub(r"\1", text)
    for token in tokens:
        text = text.replace(token, "<redacted>")
    return text


def _failure(step: str, name: str, status: int, stderr: bytes) -> UpdaterError:
    message = f"{step}: {name} failed with status {status}"
    text = _redact(stderr.strip()[-_STDERR_LIMIT:].decode(errors="replace"))
    lines = text.strip().splitlines()
    if lines:
        message += f": {_plain(lines[-1])}"
    return _ToolFailed(message)


def _plain(line: str) -> str:
    """Return a line of another program so that it is safe in a message on the terminal."""
    # A proxy URL can have a password, also with "@", "/", whitespace, or newlines.
    line = _redact(line)
    return "".join(char if char.isprintable() else "?" for char in line[-300:])


def _tool(
    step: str, program: str, arguments: list[str], seconds: float,
    *, statuses=(0,), quiet=False, variables=None, inherited=(),
) -> subprocess.CompletedProcess:
    """Run one tool without a shell. With *quiet*, no text of the tool is in a message.

    *variables* are more variables for its environment. They can be secret. The tool also
    gets the open files *inherited*, so a lock stays while it runs, also after a kill of the updater.
    """
    name = os.path.basename(program)
    command, environment = _command(step, program, arguments)
    environment |= variables or {}
    try:
        result = subprocess.run(
            command, env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds,
            pass_fds=inherited,
        )
    except subprocess.TimeoutExpired:
        raise UpdaterError(f"{step}: {name} did not end in {seconds} seconds") from None
    except OSError as exc:
        raise UpdaterError(f"{step}: {name} cannot be started: {exc.strerror}") from exc
    if result.returncode not in statuses:
        raise _failure(step, name, result.returncode, b"" if quiet else result.stderr)
    return result


def _copy_output(step: str, program: str, arguments: list[str], seconds: float, limit: int, target: int) -> None:
    """Write the standard output of a tool into *target*, at most *limit* bytes and within *seconds*."""
    name = os.path.basename(program)
    command, environment = _command(step, program, arguments)
    deadline = time.monotonic() + seconds
    late = f"{step}: {name} did not end in {seconds} seconds"
    with tempfile.TemporaryFile() as errors:
        with subprocess.Popen(
            command, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors
        ) as process:
            try:
                size = 0
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        rest = deadline - time.monotonic()
                        if rest <= 0 or not selector.select(rest):
                            raise UpdaterError(late)
                        chunk = os.read(process.stdout.fileno(), 1 << 20)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > limit:
                            raise UpdaterError(f"{step}: the output is larger than {limit} bytes")
                        write_all(target, chunk)
                process.wait(max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise UpdaterError(late) from None
            finally:
                process.kill()  # No effect after the end of the process.
        if process.returncode != 0:
            errors.seek(0)
            raise _failure(step, name, process.returncode, errors.read())


def _inspect(kind: str, name: str, step: str = "running release") -> dict:
    step = f"{step}: {kind} inspect"
    output = _tool(step, "podman", [kind, "inspect", "--", name], _PODMAN_SECONDS).stdout
    try:
        entries = json.loads(output)
    except ValueError:
        entries = None
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        raise UpdaterError(f"{step}: podman gave no usable JSON")
    return entries[0]


def _image_id(value: object, step: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise UpdaterError(f"{step}: there is no usable image ID")
    return value


def _version_label(image: dict) -> str | None:
    labels = image.get("Labels")
    version = labels.get("org.opencontainers.image.version") if isinstance(labels, dict) else None
    return version if isinstance(version, str) and re.fullmatch(_VERSION, version) else None


def _running_container(container: str) -> tuple[dict, str]:
    """Return the entry of the container, which must run, and the ID of its image."""
    if not re.fullmatch(_NAME, container):
        raise UpdaterError("running release: the container name is not valid")
    entry = _inspect("container", container)
    state = entry.get("State")
    if not isinstance(state, dict) or state.get("Running") is not True:
        raise UpdaterError("running release: the container does not run")
    return entry, _image_id(entry.get("Image"), "running release")


def running_release(container: str) -> tuple[str, list[str], str]:
    """Return the version, the repository digests and the ID of the image that runs."""
    _, image_id = _running_container(container)
    # The labels of the image count. A person can set any label on a container.
    image = _inspect("image", image_id)
    version = _version_label(image)
    if version is None:
        raise UpdaterError("running release: the image has no usable version label")
    digests = image.get("RepoDigests")
    if not isinstance(digests, list):
        raise UpdaterError("running release: the image has no list of repository digests")
    return version, digests, image_id


def _identity(version: str) -> list[str]:
    """Return the options that make cosign accept only the release workflow of this version."""
    return ["--certificate-identity", f"{_IDENTITY}{version}", "--certificate-oidc-issuer", _ISSUER]


def _attestations(version: str, reference: str) -> subprocess.CompletedProcess:
    """Return the signed statements of this image. Without one of the release workflow of *version*, fail."""
    arguments = ["verify-attestation", "--type", "slsaprovenance1", *_identity(version), reference]
    for attempt in range(1, _COSIGN_ATTEMPTS + 1):
        try:
            return _tool("attestation", _COSIGN, arguments, _COSIGN_SECONDS)
        except _ToolFailed as exc:  # Not after a timeout or a failed start.
            if attempt == _COSIGN_ATTEMPTS:
                hint = "the registry can fail for a short time, and you can run the same command again"
                raise UpdaterError(f"{exc}; {hint}") from None
        time.sleep(_RETRY_SECONDS)


def verify_attestation(release: Release) -> None:
    """Fail unless the release workflow of this version attested this digest."""
    _attestations(release.version, f"{_IMAGE}@{release.digest}")


def _tag_digest(version: str) -> str:
    """Return the one digest in the verified statements of the version tag, never an unsigned reply."""
    found = set()
    try:
        for line in _attestations(version, f"{_IMAGE}:{version}").stdout.splitlines():
            for subject in json.loads(base64.b64decode(json.loads(line)["payload"]))["subject"]:
                if subject["name"] == _IMAGE:
                    found.add("sha256:" + subject["digest"]["sha256"])
    except (ValueError, KeyError, TypeError, RecursionError):
        found.clear()
    if len(found) != 1 or not re.fullmatch(_DIGEST, *found):
        raise UpdaterError(f"digest: the signed statements of the tag {version} do not name exactly one digest")
    return found.pop()


def _order(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _is_update(release: Release, version: str, digests: list[str]) -> bool:
    """Compare the approved release with the running one. Refuse an older version and another digest."""
    if _order(release.version) < _order(version):
        raise UpdaterError(f"version: the approved {release.version} is older than the running {version}")
    if release.version == version and f"{_IMAGE}@{release.digest}" not in digests:
        raise UpdaterError(f"version: the running {version} does not have the approved digest")
    return release.version != version


def find_update(pin: str, container: str) -> tuple[str, str, Release | None]:
    """Return the running version and image ID, and the attested newer release if one has consent."""
    release = approved_release(pin)
    version, digests, image = running_release(container)
    if not _is_update(release, version, digests):
        return version, image, None
    verify_attestation(release)
    return version, image, release


def _open_release(github_token: str | None = None) -> http.client.HTTPResponse:
    # A redirect is refused, so the request cannot leave this host name or HTTPS.
    headers = {"User-Agent": "privilege-broker-updater"}
    if github_token is not None and _is_github_api_url(_LATEST):
        headers["Authorization"] = f"Bearer {github_token}"
    request = urllib.request.Request(_LATEST, headers=headers)
    return urllib.request.build_opener(RejectRedirects).open(request, timeout=_LATEST_SECONDS)


def _program() -> str:
    """Return this command for a shell: the path of the installed program, which PATH need not have."""
    name, path = "privilege-broker-updater", os.path.abspath(sys.argv[0])
    # A link can have another name. For ``python -m`` and for a call of ``main``, argv[0] is another file.
    installed = os.path.basename(os.path.realpath(path)) == name and os.access(path, os.X_OK)
    return shlex.quote(path) if installed else name


def _release_notice(known: str, pin: str, container: str, *, github_token: str | None = None) -> None:
    """Print one line if GitHub names a release after *known*. The reply is untrusted and changes nothing."""
    # The timeout of urllib is for each read, so a slow reply also needs a deadline.
    deadline = time.monotonic() + _LATEST_SECONDS
    try:
        body = bytearray()
        with _open_release(github_token=github_token) as reply:
            while chunk := reply.read1(65536):
                body += chunk
                if len(body) > _LATEST_LIMIT or time.monotonic() > deadline:
                    raise ValueError("the reply is too large or too slow")
        latest = re.fullmatch(f"v({_VERSION})", json.loads(body)["tag_name"])[1]
    except Exception as exc:  # The text of an error can have the URL of a proxy with its password.
        print("The lookup of a newer release failed.")
        if github_token is not None and isinstance(exc, urllib.error.HTTPError) and exc.code == 401:
            print("GitHub refused the token. Check the file of --github-token-file.")
        return
    if _order(latest) > _order(known):
        given = (("--pin", os.path.abspath(pin)), ("--container", container))
        options = [part for option, value in given if value != _DEFAULTS[option] for part in (option, value)]
        approve = f"{_program()} {shlex.join(['approve', latest, *options])}"
        # A host with such a value can also have values that ``check`` does not know.
        hint = " Add the other options of this host." if options else ""
        print(f"Newer release: {latest}. Notes: {_NOTES}{latest}{hint} Approve it with: {approve}")


@contextmanager
def _pinned_home(directory: str) -> Iterator[None]:
    """Pin HOME for child tools without leaking the change to in-process callers."""
    previous = os.environ.get("HOME")
    os.environ["HOME"] = directory
    try:
        yield
    finally:
        os.environ.pop("HOME", None) if previous is None else os.environ.__setitem__("HOME", previous)


def check(pin: str, container: str, notice: bool, *, github_token_file: str | None = None) -> int:
    """Return 0 when the approved version runs and 3 when an attested update waits."""
    if github_token_file is not None and not notice:
        raise UpdaterError("check: --github-token-file cannot be used with --no-release-notice")
    token = None
    if github_token_file is not None:
        from . import updater_files  # It imports this module.

        token = updater_files._read_github_token(github_token_file)
    with _pinned_home(updater_storage.ensure_state_directory()):
        version, _, release = find_update(pin, container)
    if release is None:
        print(f"The approved version {version} runs.")
    else:
        print(f"Approved update: {version} -> {release.version} {release.digest}")
    if notice:
        known = release.version if release else version
        _release_notice(known, pin, container, github_token=token)  # The newest with consent.
    return 0 if release is None else 3


def _helper(image: str, command: list[str], database: str | None = None, options: Iterable[str] = ()) -> list[str]:
    """Return the arguments for a command of *image* in a container of its own."""
    run = ["run", "--rm", "--name", _HELPER, "--pull=never", "--network=none", "--cap-drop=all", "--read-only"]
    # Without --log-driver=none, the copy of the database would also go into the journal.
    run += ["--log-driver=none", "--http-proxy=false"]
    if database is not None:
        run += ["--volume", f"{os.path.dirname(database)}:/state"]
        command = [*command, "--database", f"/state/{os.path.basename(database)}"]
    return [*run, *options, "--entrypoint", _STATE_COMMAND, image, *command]


def _remove_helper() -> None:
    arguments = ["rm", "--force", "--ignore", "--time=0", _HELPER]
    _tool("helper container", "podman", arguments, _PODMAN_SECONDS)


@contextmanager
def _removes_helper_on_failure() -> Iterator[None]:
    """A container can stay after the time limit, because the limit only ends the podman command."""
    try:
        yield
    except Exception:
        with suppress(UpdaterError):
            _remove_helper()
        raise


def _ready(container: str, *, closed: bool = False) -> None:
    command = ["ready", "--closed"] if closed else ["ready"]
    arguments = ["exec", container, _STATE_COMMAND, *command]
    _tool(" ".join(command), "podman", arguments, _COMMAND_SECONDS, quiet=True)


def _systemctl(verb: str, service: Service) -> None:
    _tool(verb, "systemctl", [verb, "--", service.unit], _COMMAND_SECONDS)


def _container_exists(container: str) -> bool:
    arguments = ["container", "exists", container]
    return _tool("container exists", "podman", arguments, _PODMAN_SECONDS, statuses=(0, 1)).returncode == 0


def _require_stopped(service: Service, step: str) -> None:
    if _container_exists(service.container):
        raise UpdaterError(f"{step}: a container of the service still exists")


def _require_running(container: str, image: str) -> tuple:
    """Return what identifies this start of the container."""
    entry = _inspect("container", container, "open")
    state = entry.get("State")
    if not isinstance(state, dict) or state.get("Running") is not True or entry.get("Image") != image:
        raise UpdaterError("open: no container with the image of the state runs")
    return entry.get("Id"), state.get("StartedAt")


def _wait(attempt: Callable[[], None]) -> None:
    """Repeat *attempt* until it succeeds, for at most ``_OPEN_SECONDS``."""
    deadline = time.monotonic() + _OPEN_SECONDS
    while True:
        try:
            return attempt()
        except UpdaterError:
            if time.monotonic() >= deadline:
                raise
        time.sleep(_RETRY_SECONDS)


def _require_ready(service: Service, version: str, image: str) -> None:
    """Refuse a success if *version* is not ready, or if its *image* does not run after the wait."""
    journal, failure = f"read journalctl -u {service.unit}", None
    try:
        _wait(lambda: _ready(service.container))
    except UpdaterError as exc:
        failure = exc
    try:
        running = running_release(service.container)[2]  # The check of readiness names only the container.
    except UpdaterError as exc:
        raise UpdaterError(f"result: it is not known which version runs: {exc}; {journal}") from exc
    if running != image:
        raise UpdaterError(f"result: another version runs now, not {version}; {journal}")
    if failure is not None:
        raise UpdaterError(f"result: {version} runs, but it is not ready: {failure}; {journal}")


def _set_tag(image: str, name: str) -> None:
    """Move a local tag, and sync the image storage. Podman does not promise this for a tag."""
    _tool("tag", "podman", ["tag", image, name], _PODMAN_SECONDS)
    info = ["info", "--format", "{{.Store.GraphRoot}}"]
    images = _tool("sync", "podman", info, _PODMAN_SECONDS).stdout.decode(errors="replace").strip()
    if not os.path.isabs(images):
        raise UpdaterError("sync: podman named no image storage")
    _tool("sync", "sync", ["-f", "--", images], _COMMAND_SECONDS)


def _start(service: Service) -> None:
    with suppress(UpdaterError):  # It clears the start limit. The start decides.
        _systemctl("reset-failed", service)
    _systemctl("start", service)


def _preserved_backup(state: State) -> dict[str, object]:
    """Return backup metadata kept in the state when the live database stays instead of restoring."""
    return {
        "previous": state.previous,
        "backup_sha256": state.backup_sha256,
        "backup_inode": state.backup_inode,
        "database_uid": state.database_uid,
        "database_gid": state.database_gid,
    }


def open_service(storage: Storage, service: Service) -> State:
    """Open: give access to the version that the state names, and write "idle".

    It needs the phase "open" on the disk. A failure before the container runs
    leaves the service closed in this phase, so the next run repeats the steps.
    """
    state = storage.load_state()
    if state.phase != "open":
        raise UpdaterError("open: it only starts in the phase open")
    _set_tag(state.image, _CURRENT)
    container = service.container
    if _container_exists(container) and _inspect("container", container, "open").get("Image") != state.image:
        _systemctl("stop", service)
    _start(service)
    _wait(lambda: _require_running(container, state.image))
    storage.remove_closed_file()
    idle = State(failed=state.failed, **_preserved_backup(state))
    storage.save_state(idle)
    _wait(lambda: _ready(container))
    return idle


@contextmanager
def opens_on_failure(storage: Storage, service: Service, opened: State) -> Iterator[None]:
    """For steps 6 to 8: after a failure, open the version of *opened* again."""
    try:
        yield
    except Exception as failure:
        try:
            # A failed write can have left another phase. If this write fails too, Open checks the disk.
            with suppress(UpdaterError):
                storage.save_state(opened)
            open_service(storage, service)
        except UpdaterError as second:
            raise UpdaterError(f"{failure}; then {second}") from failure
        raise


def prepare(storage: Storage, service: Service) -> State:
    """Step 1: remove what an earlier run left and complete its opening.

    Return the state "idle", or "trial" when the caller must first do the return.
    """
    state = storage.load_state()  # A state that cannot be read ends the run before each change.
    _remove_helper()
    storage.remove_temporary_files()
    if state.phase == "open":
        state = open_service(storage, service)
    if state.phase == "idle" and (found := storage.closed_files()):
        raise UpdaterError(f"closed: {' and '.join(found)} next to the database; no update starts")
    return state


def _download(release: Release) -> str:
    """Pull the image by its digest and return its ID."""
    reference = f"{_IMAGE}@{release.digest}"
    _tool("pull", "podman", ["pull", "--quiet", reference], _PULL_SECONDS)
    pulled = _inspect("image", reference, "pulled image")
    image = _image_id(pulled.get("Id"), "pulled image")
    # Without this, each later run would see the same release as an update.
    if _version_label(pulled) != release.version:
        raise UpdaterError(f"pulled image: its version label is not {release.version}")
    return image


def _require_current(running: str) -> None:
    """Fail unless the tag of the service names the image that runs."""
    if _image_id(_inspect("image", _CURRENT, "current tag").get("Id"), "current tag") != running:
        raise UpdaterError(f"current tag: the running container does not have the image of {_CURRENT}")


def _pull(service: Service, release: Release, running: str) -> str:
    """Step 3: pull the approved image and check both images. Return the ID of the new one."""
    _require_current(running)
    image = _download(release)
    for each in (running, image):
        with _removes_helper_on_failure():
            _tool("state command", "podman", _helper(each, ["ready", "--help"]), _COMMAND_SECONDS, quiet=True)
    _ready(service.container)
    return image


def _service_options(create: list[str]) -> tuple[list[str], dict[str, str]]:
    """Return the options and variables that give a helper the settings of the service.

    *create* is the command that made its container. It has the paths of the environment
    files, so the helper reads their present content, as the next container of the service.
    Raise ``ValueError`` for an option that a helper cannot repeat. The values can be secret.
    """
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False, exit_on_error=False)
    for names in (["-e", "--env"], ["--env-file"], ["-v", "--volume"], ["--secret"], ["--security-opt"]):
        parser.add_argument(*names, action="append", default=[])
    parser.add_argument(*_NOT_REPEATED, dest="other", action="append", nargs="?")
    for flag in "ditPq":  # They can stand in one group with another option.
        parser.add_argument(f"-{flag}", action="store_true")
    try:
        found, _ = parser.parse_known_args(create[: create.index(_CURRENT)])
    except argparse.ArgumentError:
        raise ValueError from None
    if found.other or any(option.startswith("label") for option in found.security_opt):
        raise ValueError
    options = [f"--secret={secret}" for secret in found.secret]
    for file in found.env_file:
        if not os.path.isabs(file):
            raise ValueError
        options.append(f"--env-file={file}")
    for volume in found.volume:
        source, target, *flags = volume.split(":")
        # "Z" and "U" would take the files from the service.
        if not re.fullmatch(rf"/.*|{_NAME}", source) or len(flags) > 1 or {*",".join(flags).split(",")} - {*_FLAGS}:
            raise ValueError
        options.append(f"--volume={source}:{target}:ro")
    variables = {}
    for item in found.env:
        name, equals, value = item.partition("=")
        if not equals:  # Podman takes the value from the environment of the unit.
            raise ValueError
        if re.fullmatch(_SETTING, name):
            variables[name] = value
    # Only the names are arguments: other accounts can read the command line of a process.
    return [*options, *(f"--env={name}" for name in variables)], variables


def _check_settings(service: Service, image: str) -> None:
    """Refuse an update whose version would not start with the present settings. The service still runs."""
    create = _inspect("container", service.container, "settings").get("Config", {}).get("CreateCommand") or []
    try:
        options, variables = _service_options(create)
    except ValueError:
        print("settings: not checked, because the options of the service container cannot be repeated")
        return
    with _removes_helper_on_failure():
        probe = _helper(image, ["check-config", "--help"])
        # Status 2: argparse does not know the command.
        if _tool("settings", "podman", probe, _COMMAND_SECONDS, statuses=(0, 2), quiet=True).returncode == 2:
            print("settings: not checked, because the new version has no check-config")
            return
        run = _helper(image, ["check-config"], options=options)
        result = _tool(
            "settings", "podman", run, _COMMAND_SECONDS, statuses=(0, 1, 125), quiet=True, variables=variables
        )
        if result.returncode == 125:
            raise UpdaterError("settings: podman cannot use an environment file, a secret or a volume of the service")
        if result.returncode == 1:
            # Only names: the text of another version, or of Podman, can have a value.
            names = ", ".join(sorted(set(re.findall(_SETTING, result.stderr.decode(errors="replace")))))
            raise UpdaterError(f"settings: the new version refuses {names or 'them'}; the service still runs")


def _require_space(storage: Storage) -> int:
    """Fail without space for the backup, a staged restore and the state. Return the backup size limit."""
    size = storage.database_bytes()
    limit, needed = size + _MARGIN, 2 * size + _MARGIN
    beside, state = storage.free_bytes()
    if beside < needed or state < _MARGIN:
        raise UpdaterError(f"free space: {needed} bytes next to the database and {_MARGIN} for the state are needed")
    return limit


def _check_work(storage: Storage, service: Service, running: str) -> int:
    """Step 4: check the space and the work in progress. Return the size limit of the backup."""
    needed = _require_space(storage)
    arguments = _helper(running, ["in-progress"], service.database)
    with _removes_helper_on_failure():
        result = _tool("in-progress", "podman", arguments, _COMMAND_SECONDS, statuses=(0, 3), quiet=True)
    if result.returncode == 3:
        raise WorkInProgress("in-progress: a deadline is not over; the update waits")
    return needed


def _require_attempt(release: Release, state: State) -> None:
    """Refuse the digest whose last attempt failed."""
    if release.digest == state.failed:
        raise UpdaterError(f"attempt: {release.digest} had its attempt; approve another digest or use --retry")


def back_up(storage: Storage, service: Service, pin: str, *, retry: bool = False) -> Exchange | None:
    """Steps 2 to 7: from the consent to the backup of the closed and stopped service.

    Call ``prepare`` first. Return None when the approved version runs and is ready.
    After a success, the service is stopped and closed in the phase "open". After a
    failure from step 6 on, the earlier version is opened again.
    """
    state = storage.load_state()
    if state.phase != "idle":
        raise UpdaterError("state: an earlier update is not complete")
    version, running, release = find_update(pin, service.container)
    if release is None:
        _require_ready(service, version, running)  # An earlier run can have failed there, after the opening.
        return None
    if not retry:
        _require_attempt(release, state)
    image = _pull(service, release, running)
    _check_settings(service, image)
    limit = _check_work(storage, service, running)
    opened = State("open", image=running, failed=release.digest)
    storage.save_state(opened)  # Step 5.

    def copy(target: int) -> None:
        arguments = _helper(running, ["backup"], service.database)
        with _removes_helper_on_failure():
            _copy_output("backup", "podman", arguments, _BACKUP_SECONDS, limit, target)

    with opens_on_failure(storage, service, opened):
        storage.create_closed_file()  # Step 6.
        _ready(service.container, closed=True)
        _systemctl("stop", service)
        _require_stopped(service, "backup")  # Step 7.
        database = storage.database_status()
        sha256, inode = storage.write_backup(copy)
    return Exchange(release, running, image, sha256, inode, database.st_uid, database.st_gid)


def _is_open(container: str) -> bool:
    """After a failed ``ready --closed``: return whether the service is ready but does not refuse calls.

    The service can have become ready after that call, so only a second failure counts.
    """
    ready = ["exec", container, _STATE_COMMAND, "ready"]
    try:
        _tool("ready", "podman", ready, _COMMAND_SECONDS, quiet=True)
    except UpdaterError:
        return False
    try:
        _ready(container, closed=True)
    except UpdaterError:
        return True
    return False


def _try(service: Service, image: str) -> None:
    """Step 10: one container with the new image is ready and closed for ``_STABLE_SECONDS`` without a break.

    A version that is ready but open ends the trial at once: a return loses what it accepts.
    """
    deadline = time.monotonic() + _TRIAL_SECONDS
    seen, since = None, 0.0
    while True:
        failure = UpdaterError(f"trial: the new version was not ready for {_STABLE_SECONDS} seconds without a break")
        try:
            # In this order, a restart between two checks always changes *found*.
            _ready(service.container, closed=True)
            found = _require_running(service.container, image)
        except UpdaterError as exc:
            found, failure = None, exc
            if _is_open(service.container):
                raise _TrialOpened("trial: the new version is ready but not closed") from exc
        now = time.monotonic()
        if found != seen:
            seen, since = found, now
        if found is not None and now - since >= _STABLE_SECONDS:
            return
        if now >= deadline:
            raise failure
        time.sleep(_RETRY_SECONDS)


def _container_image(container: str) -> str | None:
    """Return the running container's image ID if inspectable, else None."""
    with suppress(UpdaterError):
        found = _inspect("container", container, "return").get("Image")
        if isinstance(found, str):
            return found
    return None


def _keep_open_service(storage: Storage, service: Service, state: State) -> str:
    """Keep the running open version and live database without restoring the backup."""
    running = _container_image(service.container)
    with suppress(UpdaterError):
        if running and _inspect("image", _CURRENT, "return").get("Id") != running:
            _set_tag(running, _CURRENT)
    storage.save_state(State(failed=state.failed, **_preserved_backup(state)))
    if not storage.has_closed_file():
        return "closed-by-updater was missing, so the database and the version stay; a person must decide about them"
    return "the database and the version stay, and closed-by-updater stays; a person must decide about them"


def give_back(storage: Storage, service: Service, *, check_open: bool = True) -> str:
    """Return: go back from the phase "trial" to the earlier version and database. Say what runs now.

    A failure before the phase "open" leaves the service closed in the phase
    "trial", so the next run repeats the steps.
    """
    state = storage.load_state()
    if state.phase != "trial":
        raise UpdaterError("return: it only starts in the phase trial")
    if check_open and _is_open(service.container):
        return _keep_open_service(storage, service, state)
    running = None if storage.has_closed_file() else _container_image(service.container)
    _systemctl("stop", service)
    if storage.has_closed_file():
        storage.restore_backup(lambda: _require_stopped(service, "return"))
        # Move the tag only after the database matches the earlier version.
        _set_tag(state.previous, _CURRENT)
        try:
            _require_stopped(service, "return")
        except UpdaterError:
            started = _container_image(service.container)
            if started and started != state.previous:
                with suppress(UpdaterError):
                    _set_tag(started, _CURRENT)
            raise
        storage.save_state(State("open", image=state.previous, failed=state.failed))
        open_service(storage, service)
        return "the earlier version runs again with its database"
    _require_stopped(service, "return")
    # Somebody opened the service, so its database can have new decisions.
    image = running or _image_id(_inspect("image", _CURRENT, "return").get("Id"), "return")
    storage.save_state(State("open", image=image, failed=state.failed, **_preserved_backup(state)))
    open_service(storage, service)
    return "closed-by-updater was missing, so the database and the version stay; a person must decide about them"


def exchange(storage: Storage, service: Service, update: Exchange) -> None:
    """Steps 8 to 12: from the backup to the open new version, or the return."""
    failed = update.release.digest
    try:
        before = _inspect("image", _PREVIOUS).get("Id")
    except UpdaterError:  # The first update has no such tag.
        before = None
    with opens_on_failure(storage, service, State("open", image=update.previous, failed=failed)):
        _set_tag(update.previous, _PREVIOUS)  # Step 8.
        # A new file would hide that the service was open after the backup.
        if not storage.has_closed_file():
            raise UpdaterError("trial: somebody removed closed-by-updater")
        backup = {
            "backup_sha256": update.backup_sha256,
            "backup_inode": update.backup_inode,
            "database_uid": update.database_uid,
            "database_gid": update.database_gid,
        }
        storage.save_state(State("trial", previous=update.previous, failed=failed, **backup))
    try:
        _set_tag(update.image, _CURRENT)  # Step 9.
        _start(service)
        _try(service, update.image)
    except _TrialOpened as failure:
        try:
            result = _keep_open_service(storage, service, storage.load_state())
        except UpdaterError as second:
            raise UpdaterError(f"{failure}; then {second}") from failure
        raise UpdaterError(f"{failure}; {result}") from failure
    except Exception as failure:
        try:
            result = give_back(storage, service, check_open=False)
        except UpdaterError as second:
            raise UpdaterError(f"{failure}; then {second}") from failure
        raise UpdaterError(f"{failure}; {result}") from failure
    # Step 11. After a failure, only the next run knows which phase is on the disk.
    storage.save_state(State("open", image=update.image))
    open_service(storage, service)
    if before not in (None, update.previous, update.image):
        with suppress(UpdaterError):  # Without force: an image with another use stays.
            _tool("old image", "podman", ["image", "rm", before], _PODMAN_SECONDS)


def _check_database(service: Service) -> str:
    """Refuse a database that the running service does not use. Its ``closed`` file would be missed.

    Return the path of the database in the container.
    """
    entry = _inspect("container", service.container, "database")
    try:
        settings = dict(item.split("=", 1) for item in entry["Config"]["Env"])
        inside = PurePosixPath(settings[_DATABASE_SETTING])
        mounts = {mount["Destination"]: mount["Source"] for mount in entry["Mounts"]}
        point = next(parent for parent in inside.parents if str(parent) in mounts)
        same = os.path.samefile(os.path.join(mounts[str(point)], inside.relative_to(point)), service.database)
    except (KeyError, TypeError, ValueError, StopIteration, OSError):
        same = False
    if not same:
        raise UpdaterError(f"database: --database is not the file that {_DATABASE_SETTING} names in the container")
    return str(inside)


def apply(pin: str, service: Service, *, retry: bool = False) -> int:
    """Complete an earlier update, then install the approved release. Return 0 when it runs."""
    if os.geteuid() != _PIN_OWNER:
        raise UpdaterError("apply: it must run as root")
    with open_storage(service.database) as storage:
        # For the cache of cosign. A systemd unit of the system has no HOME.
        os.environ["HOME"] = updater_storage._STATE_DIRECTORY
        if prepare(storage, service).phase == "trial":
            raise UpdaterError(f"trial: an earlier run did not complete it; {give_back(storage, service)}")
        _check_database(service)
        update = back_up(storage, service, pin, retry=retry)
        if update is None:
            print("The approved version runs.")
        else:
            exchange(storage, service, update)
            print(f"Updated to {update.release.version} {update.release.digest}")
    return 0


def _schema_change(service: Service, image: str) -> str:
    """Say what the new image does to the schema. Its container can only read the database."""
    # SQLite can read a WAL database without write access while the service has it open.
    directory, name = os.path.split(service.database)
    run = _helper(image, ["schema", "--database", f"/state/{name}"], options=[f"--volume={directory}:/state:ro"])
    try:
        with _removes_helper_on_failure():
            steps = json.loads(_tool("schema", "podman", run, _COMMAND_SECONDS, quiet=True).stdout)
        before, after = steps["database"], steps["release"]
        if type(before) is not int or type(after) is not int:
            raise ValueError
    except (UpdaterError, ValueError, KeyError, TypeError, RecursionError):
        return "the change is not known. Assume that a return to the running version needs the backup"
    if before >= after:
        newer = f"but the new version knows only {after} and does not start with this database"
        return f"step {before}, {'no change' if before == after else newer}"
    return f"step {before} -> {after}. After the update, a return to the running version NEEDS THE BACKUP"


def _unit_property(unit: str, name: str) -> str:
    result = _tool("unit", "systemctl", ["show", f"--property={name}", "--value", "--", unit], _COMMAND_SECONDS)
    return result.stdout.decode(errors="replace").strip()


def _timer(updater: str) -> str:
    return f"{updater.removesuffix('.service')}.timer"


def _is_active(unit: str) -> bool:
    return _unit_property(unit, "ActiveState") == "active"


def _reads(pin: str, updater: str, running: str) -> bool:
    """Return if the unit reads *pin*, or False if that is not known. Fail if it reads another file.

    No run of the unit installs a consent that it does not read.
    """
    found = []
    with suppress(UpdaterError):  # systemd shows the arguments with a space between them, and without quotes.
        found = re.findall(r"(?<= )--pin[= ](.+?)(?= --| ;)", _unit_property(updater, "ExecStart"))
    if len(found) != 1 or re.fullmatch(r"/[^\s$%;&|\"'\\]*", found[0]) is None:
        print(f"--pin could not be compared with ExecStart of {updater}. If they differ, no run uses this consent.")
        return False
    if os.path.realpath(pin) != os.path.realpath(found[0]):
        reason = f"{updater} does not read {pin}, so it does not install this consent, and {running} runs"
        raise UpdaterError(f"consent: {reason}; compare --pin with ExecStart in systemctl cat {updater}")
    return True


def _leave_to_timer(updater: str, *, reads: bool) -> None:
    timer = _timer(updater)
    if _is_active(timer):
        print(f"The consent stays, and the timer starts {'the update' if reads else updater}.")
    else:
        again = f"systemctl enable --now {timer}, or later: systemctl start {updater}"
        print(f"The consent stays, but the timer is not active, so no timer starts the update. Run: {again}")


def _facts(service: Service, version: str, seconds: float = _FACTS_SECONDS) -> tuple[str, int]:
    """Return the fingerprint of the lease key, and the time of the last call of a worker to this process or 0."""
    command = ["exec", service.container, _STATE_COMMAND, "facts"]
    try:
        result = _tool("facts", "podman", command, seconds, statuses=(0, 2), quiet=True)
        if result.returncode == 2:  # The status for an unknown command.
            raise UpdaterError(f"{version} does not have this check")
        facts = json.loads(result.stdout)
        key, seen = facts["lease_key"], facts["last_calls"]["worker"]
        if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", key) or type(seen) is not int or seen < 0:
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise UpdaterError(f"{version} gave no usable data") from None
    return key, seen


def _facts_before(service: Service) -> tuple[str, bool] | UpdaterError:
    """Return the fingerprint, and whether a worker called in the last minutes; or why this is not known."""
    try:
        key, seen = _facts(service, "the earlier version")
    except UpdaterError as exc:
        return exc
    return key, time.time() - seen <= _RECENT_SECONDS


def _check_after(service: Service, version: str, before: tuple[str, bool] | UpdaterError) -> None:
    """Compare with the facts *before* the update, only for information: the update is already a success."""
    deadline = time.monotonic() + _WORKER_SECONDS
    try:
        if isinstance(before, UpdaterError):
            raise before
        key, seen = _facts(service, version)
        if key == before[0]:
            _report("The lease key is unchanged.")
        else:
            _report(
                f"WARNING: THE LEASE KEY CHANGED from {before[0]} to {key}. Each dispatcher and each UniFi executor "
                "trusts the earlier key and refuses the operations. Give the service the earlier key file again and "
                "restart it. If you planned the change, install the new public key for each of them."
            )
        if not before[1]:
            _report("The worker was not checked: it made no call in the last minutes before the update.")
            return
        if not seen:
            _report(f"Wait for a call of the worker, at most {_WORKER_SECONDS} seconds. Ctrl-C ends only this wait.")
        failure = None  # Of the last call. Without its data, it is not known whether a worker called.
        while not seen and (rest := deadline - time.monotonic() - _LAST_POLL_SECONDS) > 0:
            time.sleep(min(_RETRY_SECONDS, rest))
            left = int(deadline - time.monotonic())
            if left < 1:  # The sleep can take longer, for example on a suspended host.
                break
            try:
                seen, failure = _facts(service, version, min(_FACTS_SECONDS, left))[1], None
            except UpdaterError as exc:
                failure = exc
        if seen:
            _report(f"A worker called {version}.")
        elif failure is not None:
            _report(f"It is not known whether a worker called {version}: {failure}.")
        else:
            _report(
                f"No worker called {version} yet. This is normal only for a worker of 0.14.0 or earlier without a "
                "request or report. Else read journalctl -u privilege-broker-worker.service on its host."
            )
    except UpdaterError as exc:
        _report(f"The lease key and the worker were not checked: {exc}.")
    except KeyboardInterrupt:
        _report("The check was stopped. The update is complete.")


def _start_update(pin: str, service: Service, updater: str, release: Release) -> int:
    """Start the unit of the updater, wait, and report from the running release."""
    journal = f"read journalctl -u {updater}"
    # A run that is active now can have read the earlier consent. The first start only waits for it.
    starts = 1 if _unit_property(updater, "ActiveState") in ("inactive", "failed") else 2
    before = _facts_before(service)
    print("The update runs. Wait for its result; it can take some minutes.")
    for _ in range(starts):
        try:
            _tool("start", "systemctl", ["start", "--", updater], _UPDATE_SECONDS)
            failure = None
        except UpdaterError as exc:
            failure = exc
        except KeyboardInterrupt:
            raise UpdaterError(f"result: not known, because the update continues; {journal}") from None
    try:
        with open_storage(service.database) as storage:
            state = storage.load_state()
            version, digests, image = running_release(service.container)
    except UpdaterError as exc:
        raise UpdaterError(f"result: not known: {exc}; {journal}") from exc
    if state.phase != "idle":
        raise UpdaterError(f"result: the update is not complete, and the next run continues it; {journal}")
    if version == release.version and f"{_IMAGE}@{release.digest}" in digests:
        if failure is not None:
            raise UpdaterError(f"result: {version} runs, but without a proven success: {failure}; {journal}")
        _require_ready(service, version, image)
        print(f"Updated: {version} runs.")
        _check_after(service, version, before)
        return 0
    reads = _reads(pin, updater, version)
    # A start without a failure ended with status 0 or 3, and 0 means that the consent of the run is installed.
    # Do not ask systemd for the status: it unloads a unit that nothing needs, and the status then reads 0.
    if failure is None and approved_release(pin) != release:
        raise UpdaterError(f"result: the consent changed during the run, and {version} runs; {journal}")
    if failure is not None:
        following = "the consent stays, and the next run, for example of the timer, tries again"
        if not reads:
            following = f"the consent stays, and a run tries again only if {updater} reads {pin}"
        if state.failed == release.digest:
            following = "no run tries this digest again without --retry; or approve another version"
        raise UpdaterError(f"result: the update failed, and {version} runs; {following}; {journal}")
    print(f"Work is in progress, so {version} still runs." if reads else f"{version} still runs.")
    _leave_to_timer(updater, reads=reads)
    return 3


def _situation(storage: Storage, pin: str, service: Service, updater: str) -> tuple:
    """Return what the decision of a person depends on: the state, the consent and the running release."""
    state = storage.load_state()
    if state.phase != "idle":
        message = f"first run systemctl start {updater}, then approve again"
        raise UpdaterError(f"state: an earlier update is not complete; {message}")
    consent = None
    with suppress(UpdaterError):  # The new consent replaces a file that is missing or not valid.
        consent = approved_release(pin)
    running = running_release(service.container)
    _check_database(service)
    return state, consent, running


def _require_unchanged(storage: Storage, seen: tuple, pin: str, service: Service, updater: str) -> None:
    """Refuse when the timer or a person changed the situation *seen* while the lock was not held."""
    if _situation(storage, pin, service, updater) != seen:
        what = "the running version, the consent or the last attempt"
        raise UpdaterError(f"approve: {what} changed while the command ran, so nothing was written; approve again")


def _require_person(command: str) -> None:
    if os.geteuid() != _PIN_OWNER:
        raise UpdaterError(f"{command}: it must run as root")
    if not (os.isatty(0) and os.isatty(1)):  # Against an accident. Root can make a terminal.
        raise UpdaterError(f"{command}: a person must run it in a terminal")


def _confirm(question: str) -> bool:
    answer = ""
    with suppress(EOFError, KeyboardInterrupt, UnicodeDecodeError):
        answer = input(f"{question} [y/N] ")
    return answer.strip().lower() in ("y", "yes")


def _report(text: str, *, error: bool = False) -> None:
    """Print a line. A closed terminal does not change the status, also not when Python ends and writes the rest."""
    stream = sys.stderr if error else sys.stdout
    try:
        print(text, file=stream, flush=True)
    except OSError:
        with open(os.devnull, "wb") as nothing:
            os.dup2(nothing.fileno(), stream.fileno())


def approve(pin: str, service: Service, updater: str, version: str, digest: str | None, later: bool) -> int:
    """Ask a person for the consent to *version*, write it and start the update. Return 0, or 3 when it waits."""
    _require_person("approve")
    if not re.fullmatch(_VERSION, version) or not (digest is None or re.fullmatch(_DIGEST, digest)):
        raise UpdaterError("approve: it needs a version X.Y.Z, and --digest needs sha256: with 64 hexadecimal digits")
    if not re.fullmatch(_UNIT, updater):
        raise UpdaterError("approve: the name of the updater unit is not valid")
    # The lock is not held during the download and the question, because a run of the timer would fail.
    with open_storage(service.database) as storage:
        os.environ["HOME"] = updater_storage._STATE_DIRECTORY  # As in apply.
        seen = _situation(storage, pin, service, updater)
    state, _, (running, digests, running_image) = seen
    if _order(version) < _order(running):
        raise UpdaterError(f"version: {version} is older than the running {running}")
    try:
        found = _tag_digest(version)
    except UpdaterError as exc:
        if digest is None:
            raise UpdaterError(f"{exc}; if this version exists, give its digest with --digest") from exc
        print(f"The tag was not compared with --digest: {exc}")
        found = digest
    if digest not in (None, found):
        raise UpdaterError(f"digest: the tag {version} has {found}, not the digest of --digest")
    release = Release(version, found)
    line = f"{_IMAGE}:{version}@{found}"
    if version == running:
        if f"{_IMAGE}@{found}" not in digests:
            raise UpdaterError(f"version: the running {running} does not have the digest {found}")
        _require_ready(service, version, running_image)
        with open_storage(service.database) as storage:
            _require_unchanged(storage, seen, pin, service, updater)
        print(f"{version} runs already with this digest. The consent file was not changed.")
        return 0
    if found == state.failed:
        command = ["apply", "--pin", pin, "--container", service.container, "--service", service.unit]
        retry = shlex.join([sys.argv[0], *command, "--database", service.database, "--retry"])
        raise UpdaterError(f"attempt: {found} had its attempt. For another one, {pin} must have {line}; run {retry}")
    verify_attestation(release)
    print(f"Download of {version}")
    image = _download(release)
    with open_storage(service.database):  # The helper has one name, so no run may be active.
        schema = _schema_change(service, image)
    print(f"\nRunning version: {running}\nNew version:     {version}\nRelease notes:   {_NOTES}{version}")
    print(f"Digest:          {found}\nDatabase schema: {schema}.\n")
    if not _confirm(f"Approve {version}? It gets the keys of the broker."):
        raise UpdaterError("approve: no consent, so nothing was changed")
    # No run can start between this comparison and the write. The unit needs the lock after it.
    with open_storage(service.database) as storage:
        _require_unchanged(storage, seen, pin, service, updater)
        updater_storage.write_consent(pin, f"{line}\n")
        if approved_release(pin) != release:
            raise UpdaterError(f"consent: {pin} does not have the approved release")
    print(f"The consent for {version} is in {pin}.")
    if later:
        _leave_to_timer(updater, reads=_reads(pin, updater, running))
        return 0
    return _start_update(pin, service, updater, release)


def main(argv: list[str] | None = None) -> int:
    """Return the status of the command; 1 for a failed step."""
    parser = argparse.ArgumentParser(prog="privilege-broker-updater", description="Update the broker service.")
    parser.add_argument("--version", action="version", version=package_version())
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("check", "report an approved newer release and change nothing"),
        ("apply", "install an approved newer release, or complete an earlier run"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("--pin", required=True, metavar="FILE", help="file with the approved image")
        command.add_argument("--container", required=True, metavar="NAME", help="container of the service")
        if name == "check":
            option = "do not ask GitHub for a newer release"
            command.add_argument("--no-release-notice", dest="notice", action="store_false", help=option)
            command.add_argument("--github-token-file", metavar="FILE", help="read-only GitHub API token file")
    command.add_argument("--service", required=True, metavar="UNIT", help="systemd unit of the service")
    command.add_argument("--database", required=True, metavar="FILE", help="database of the service on this host")
    command.add_argument("--retry", action="store_true", help="try a digest again that had its attempt")
    command = commands.add_parser("approve", help="ask a person in a terminal for the consent, and start the update")
    command.add_argument("version", metavar="X.Y.Z", help="the version to install")
    command.add_argument("--digest", metavar="sha256:...", help="digest of the release from a second source")
    command.add_argument("--later", action="store_true", help="only write the consent; the timer starts the update")
    doctor = commands.add_parser("doctor", help="check the host for an update, and change nothing")
    for option, value in _DEFAULTS.items():
        for each in (command, doctor):
            each.add_argument(option, default=value, help="default: %(default)s")
    command = commands.add_parser("upgrade", help="install a version of the components on this host, after a question")
    command.add_argument("version", metavar="X.Y.Z", help="the version to install")
    command.add_argument("--with-mcp-server", action="store_true", help="also install the MCP server")
    command.add_argument("--from", dest="source", metavar="DIRECTORY", help="use the copied files of a release")
    command.add_argument("--github-token-file", metavar="FILE", help="read-only GitHub API token file")
    back = commands.add_parser("return", help="go to the other installed version of the components, after a question")
    for each in (command, back):
        each.add_argument("--worker-unit", metavar="UNIT", help="default: privilege-broker-worker.service")
    command = commands.add_parser("self-upgrade", help="install a version of this updater, after a question")
    target = command.add_mutually_exclusive_group(required=True)
    target.add_argument("version", nargs="?", metavar="X.Y.Z", help="the version to install")
    target.add_argument("--return", dest="back", action="store_true", help="go to the other installed version")
    command.add_argument("--from", dest="source", metavar="DIRECTORY", help="use the copied files of a release")
    command.add_argument("--github-token-file", metavar="FILE", help="read-only GitHub API token file")
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "upgrade":
            from .updater_components import upgrade  # It imports this module.

            return upgrade(
                arguments.version,
                arguments.source,
                arguments.worker_unit,
                arguments.with_mcp_server,
                github_token_file=arguments.github_token_file,
            )
        if arguments.command == "return":
            from .updater_components import return_to_other

            return return_to_other(arguments.worker_unit)
        if arguments.command == "self-upgrade":
            from .updater_self import self_upgrade

            return self_upgrade(
                None if arguments.back else arguments.version,
                arguments.source,
                github_token_file=arguments.github_token_file,
            )
        if arguments.command == "check":
            return check(
                arguments.pin,
                arguments.container,
                arguments.notice,
                github_token_file=arguments.github_token_file,
            )
        service = Service(arguments.service, arguments.container, arguments.database)
        if arguments.command == "approve":
            consent = arguments.version, arguments.digest, arguments.later
            return approve(arguments.pin, service, arguments.updater, *consent)
        if arguments.command == "doctor":
            from .updater_doctor import diagnose  # It imports this module.

            return diagnose(arguments.pin, service, arguments.updater)
        return apply(arguments.pin, service, retry=arguments.retry)
    except UpdaterError as exc:
        _report(f"privilege-broker-updater: {exc}", error=True)
        return 3 if isinstance(exc, WorkInProgress) else 1


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

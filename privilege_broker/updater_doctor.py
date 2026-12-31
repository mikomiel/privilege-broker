"""The command ``doctor``: check a host for an update, and change nothing.

It uses the checks of ``updater``. A line has no text of another program, because
that text can have the value of a setting or the password of a proxy. The only
exception is a version or a number that has a strict form.
It imports only the standard library.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import PurePosixPath

from . import updater, updater_storage
from .core.version import package_version
from .updater_storage import UpdaterError

_PODMAN_MINIMUM = (4, 8)  # With an earlier Podman, the sample Quadlet file has no writable /tmp.
_QUADLETS = "/etc/containers/systemd"
_UNITS = "/etc/systemd/system"


class _Failed(Exception):
    def __init__(self, reason: str, correction: str) -> None:
        super().__init__(reason, correction)


class _Skipped(Exception):
    """The check has the same cause as an earlier failure."""


class _Unchecked(Exception):
    """The updater cannot make this check on this host. This is no failure."""


@contextmanager
def _corrects(correction: str, reason: str | None = None) -> Iterator[None]:
    """Turn a failed step into a failed check. Without *reason*, show the message of the updater.

    Give *reason* for each step that runs a program.
    """
    try:
        yield
    except UpdaterError as exc:
        raise _Failed(reason or str(exc), correction) from None


def _require(condition: bool, reason: str, correction: str) -> None:
    if not condition:
        raise _Failed(reason, correction)


def _schema_step(service: updater.Service) -> str | None:
    """Return the schema step of the database as a text, or None if the running version does not give it."""
    with suppress(UpdaterError, ValueError, KeyError, TypeError, RecursionError):
        inside = updater._check_database(service)  # The step must be the one of the --database file.
        command = [updater._STATE_COMMAND, "schema", "--database", inside]
        arguments = ["exec", service.container, *command]
        output = updater._tool("schema", "podman", arguments, updater._PODMAN_SECONDS, quiet=True).stdout
        step = json.loads(output)["database"]
        if type(step) is int and 0 <= step < 10**9:
            return f"schema step {step}"
    return None


def diagnose(pin: str, service: updater.Service, unit: str) -> int:
    """Print one line for each check. Return 0 only if no check failed, or needs a failed one."""
    if not re.fullmatch(updater._UNIT, unit):
        raise UpdaterError("doctor: the name of the updater unit is not valid")
    passed: set[str] = set()
    results: list[bool] = []
    running = ""  # The ID of the image of the container.
    create: list[str] = []  # The command that made the container.
    version, digests = "", []  # Of the image of the container.
    approved: updater.Release | None = None
    pending = False  # The approved release is an update.
    timer = updater._timer(unit)
    current, image = updater._CURRENT, updater._IMAGE
    state_directory = updater_storage._STATE_DIRECTORY

    def check(name: str, test: Callable[[], str | None], *needs: str) -> None:
        """Run one check. *test* can return a text for the line, only for information."""
        missing = [need for need in needs if need not in passed]
        try:
            if missing:
                raise _Skipped(missing[0])
            detail = test()
        except _Skipped as cause:
            print(f"not checked: {name} (needs: {cause})")
        except _Unchecked as cause:
            passed.add(name)  # The exit status stays.
            print(f"not checked: {name} ({cause})")
        except _Failed as failure:
            reason, correction = failure.args
            print(f"FAIL: {name}: {reason}. Correction: {correction}")
        else:
            passed.add(name)
            print(f"ok: {name} ({detail})" if detail else f"ok: {name}")
        results.append(name in passed)

    def root() -> None:
        command = f"sudo {sys.argv[0]} doctor, with the same options"
        _require(os.geteuid() == updater._PIN_OWNER, "it does not run as root", command)

    def podman() -> str | None:
        wanted = ".".join(map(str, _PODMAN_MINIMUM))
        correction = f"install Podman {wanted} or later with the package manager of this host"
        arguments = ["version", "--format", "{{.Client.Version}}"]
        with _corrects(correction, "podman is missing or does not run"):
            output = updater._tool("podman", "podman", arguments, updater._PODMAN_SECONDS, quiet=True).stdout
        text = output.decode(errors="replace")
        found = re.match(r"(\d+)\.(\d+)", text)
        _require(bool(found) and tuple(map(int, found.groups())) >= _PODMAN_MINIMUM, "it is too old", correction)
        return text.strip() if re.fullmatch(updater._VERSION, text.strip()) else None

    def cosign() -> str | None:
        correction = f"install -o root -g root -m 0755 cosign {updater._COSIGN}, "
        correction += 'after the download of "Install cosign" in docs/updater.md'
        with _corrects(correction, f"{updater._COSIGN} is missing or does not run"):
            result = updater._tool("cosign", updater._COSIGN, ["version"], updater._PODMAN_SECONDS, quiet=True)
        text = (result.stdout + b"\n" + result.stderr).decode(errors="replace")  # A release can use either one.
        found = re.search(rf"^GitVersion:[ \t]+v?({updater._VERSION})[ \t]*$", text, re.MULTILINE)
        return found[1] if found else None

    def loaded(name: str, correction: str) -> None:
        with _corrects(f"make systemctl show {name} work on this host", "systemctl does not answer"):
            state = updater._unit_property(name, "LoadState")
        passed.add("systemd")
        _require(state == "loaded", f"{name} is not loaded", correction)

    def service_unit() -> None:
        quadlet = f"{_QUADLETS}/{service.unit.removesuffix('.service')}.container"
        loaded(service.unit, f"install {quadlet} from examples/updater/privilege-broker.container")
        with _corrects(f"systemctl status {service.unit}", "systemctl does not answer"):
            active = updater._is_active(service.unit)
        _require(active, f"{service.unit} is not active", f"systemctl start {service.unit}")

    def container() -> None:
        nonlocal running, create
        try:
            entry, running = updater._running_container(service.container)
        except UpdaterError:
            if "service unit" not in passed:
                raise _Skipped("service unit") from None
            correction = f"set ContainerName={service.container} in the .container file of {service.unit}"
            raise _Failed(f"no container {service.container} runs", correction) from None
        create = (entry.get("Config") or {}).get("CreateCommand") or []

    def running_image() -> str:
        nonlocal version, digests
        correction = f"podman tag {image}@sha256:DIGEST {current} && systemctl restart {service.unit}"
        with _corrects(correction, "the image has no usable version label"):
            version, digests, _ = updater.running_release(service.container)
        released = any(str(digest).startswith(f"{image}@") for digest in digests)
        _require(released, "the image has no registry digest of a release", f"podman pull {image}@sha256:DIGEST")
        return version

    def current_tag() -> None:
        with _corrects(f"podman tag {running} {current}", f"{current} does not name the running image"):
            updater._require_current(running)

    def container_tag() -> None:
        correction = f"set Image={current} in the .container file of {service.unit}"
        _require(current in create, f"the container was not made from {current}", correction)

    def settings_check() -> None:
        try:
            updater._service_options(create)  # The decision of the update itself.
        except ValueError:
            reason = "the options of the service container cannot be repeated"
            raise _Unchecked(f"{reason}, so only the closed trial protects an update") from None

    def database() -> str | None:
        correction = "give --database the path of the database on this host"
        with _corrects(correction), updater_storage.read_storage(service.database) as storage:
            storage.database_status()
        return _schema_step(service)

    def load_state() -> updater_storage.State:
        with _corrects(f"install -d -o root -g root -m 0700 {state_directory}"):
            if not updater_storage.check_state_directory():
                return updater_storage.State()
        correction = f'follow "Manual recovery" in docs/updater.md for {state_directory}/state.json'
        with _corrects(correction), updater_storage.read_storage(service.database) as storage:
            return storage.load_state()

    def closed_file() -> None:
        with _corrects("give --database the path of the database on this host"):
            with updater_storage.read_storage(service.database) as storage:
                found = storage.closed_files()
        if not found:
            return
        file = os.path.join(os.path.dirname(service.database), found[0])
        correction = f'a person must decide whether to remove {file}, see "Closed state" in docs/configuration.md'
        by_person = found[0] == updater_storage._PERSON_CLOSED
        _require(not by_person, "a person closed the service, and each apply fails", correction)
        if load_state().phase != "idle":
            raise _Failed("the service is closed for an update that is not complete", f"systemctl start {unit}")
        correction = f"keep {file} until a person knows that the running version and the database belong together, "
        correction += 'see "Manual recovery" in docs/updater.md'
        raise _Failed(f"{found[0]} exists without an open update, and each apply fails", correction)

    def database_in_use() -> None:
        inside = PurePosixPath("/state") / os.path.basename(service.database)
        correction = f"give --database the host file of {updater._DATABASE_SETTING}, which the sample has as {inside}"
        with _corrects(correction, "the container does not use this file"):
            updater._check_database(service)

    def readiness() -> None:
        command = f"podman exec {service.container} {updater._STATE_COMMAND} ready"
        with _corrects(f"{command}, which names the cause", "the readiness command fails"):
            updater._ready(service.container)

    def free_space() -> None:
        correction = f"free space on the file systems of {service.database} and {state_directory}"
        with _corrects(correction), updater_storage.read_storage(service.database) as storage:
            updater._require_space(storage)

    def consent_file() -> None:
        nonlocal approved
        if "root" in passed:
            try:
                os.close(updater_storage.open_consent_directory(os.path.dirname(pin), owner=updater._PIN_OWNER))
            except UpdaterError:
                raise _Skipped("consent directory") from None
        with _corrects(f"write {pin} as root with mode 0644 and the one line {image}:X.Y.Z@sha256:DIGEST"):
            approved = updater.approved_release(pin)

    def approved_release() -> str:
        nonlocal pending
        correction = f"{sys.argv[0]} approve X.Y.Z with a newer release, or write the running one into {pin}"
        with _corrects(correction):
            pending = updater._is_update(approved, version, digests)
        return f"{approved.version}, {'the update waits' if pending else 'it runs'}"

    def consent_directory() -> None:
        parent = os.path.dirname(pin)
        try:
            os.close(updater_storage.open_consent_directory(parent, owner=updater._PIN_OWNER))
        except UpdaterError as exc:
            target = found[1] if (found := re.search(r" \((/.+)\)$", str(exc))) else parent
            raise _Failed(str(exc), f"install -d -o root -g root -m 0755 {target}") from None

    def updater_unit() -> None:
        loaded(unit, f"install -o root -g root -m 0644 examples/updater/{unit} {_UNITS}/{unit}")

    def updater_timer() -> None:
        loaded(timer, f"install -o root -g root -m 0644 examples/updater/{timer} {_UNITS}/{timer}")
        with _corrects(f"systemctl status {timer}", "systemctl does not answer"):
            enabled, active = updater._unit_property(timer, "UnitFileState"), updater._is_active(timer)
        _require(enabled == "enabled", f"{timer} is not enabled", f"systemctl enable --now {timer}")
        _require(active, f"{timer} is enabled but not active", f"systemctl start {timer}")

    def update_state() -> None:
        state = load_state()
        _require(state.phase == "idle", "an update is not complete", f"systemctl start {unit}")
        if state.failed and "approved release" not in passed:
            raise _Skipped("approved release")
        if pending:
            with _corrects(f"{sys.argv[0]} approve X.Y.Z with a newer release"):
                updater._require_attempt(approved, state)

    print(f"Updater {package_version()}")
    check("root", root)
    check("Podman", podman, "root")
    check("cosign", cosign)
    check("service unit", service_unit)
    check("container", container, "Podman")
    check("running image", running_image, "container")
    check("current tag", current_tag, "container")
    check("image of the container", container_tag, "container")
    check("settings check before an update", settings_check, "image of the container")
    check("database", database, "root")
    check("closed file", closed_file, "database")
    check("database of the container", database_in_use, "database", "container")
    check("readiness", readiness, "container")
    check("free space", free_space, "database")
    check("consent file", consent_file)
    check("approved release", approved_release, "consent file", "running image")
    check("consent directory", consent_directory, "root")
    check("updater unit", updater_unit, "systemd")
    check("updater timer", updater_timer, "systemd")
    check("update state", update_state, "database")
    return 0 if all(results) else 1

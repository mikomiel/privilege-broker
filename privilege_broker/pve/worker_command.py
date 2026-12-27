"""Command that runs the execution worker from environment configuration.

It adds five things to the library: the environment mapping, logging to
stderr, one lock per state directory, a stop on SIGTERM and ``--check``, which
tests the start without doing it.
``docs/configuration.md`` lists the variables.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import logging
import os
import signal
import ssl
import stat
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from ..core.pickup import PVE_PICKUP_WINDOW_SECONDS
from .client import BrokerClient, BrokerClientConfig
from .environment import (
    ConfigurationError,
    Environment,
    absolute_path,
    client_config,
    port_number,
    positive_seconds,
)
from .worker import STATE_DIRECTORIES, WorkerConfig, run, split_target

_LOCK_NAME = "worker.lock"


class StartupError(RuntimeError):
    """A configured file or directory cannot be used now; a later start can work."""


@contextmanager
def _usable(name: str) -> Iterator[None]:
    """Name the variable whose path failed. An ``SSLError`` is an ``OSError`` too."""
    try:
        yield
    except OSError as exc:
        raise StartupError(f"{name} cannot be used: {exc.strerror or type(exc).__name__}") from exc


def _open_client(config: BrokerClientConfig) -> BrokerClient:
    with _usable("PVE_BROKER_TLS_CA_PATH"):
        ssl.create_default_context(cafile=config.ca_path)
    # The ssl module does not say which file of the pair is missing.
    for name, path in (("CERT", config.cert_path), ("KEY", config.key_path)):
        with _usable(f"PVE_BROKER_MTLS_{name}_PATH"):
            open(path, "rb").close()
    with _usable("PVE_BROKER_MTLS_CERT_PATH or PVE_BROKER_MTLS_KEY_PATH"):
        return BrokerClient(config)


def _open_files(client: BrokerClientConfig, worker: WorkerConfig) -> BrokerClient:
    """Open each configured file, for the start and for ``--check``; nothing connects here."""
    # ssh reads this file only after the one-time certificate is used.
    with _usable("PVE_WORKER_KNOWN_HOSTS"):
        open(worker.known_hosts_path, "rb").close()
    return _open_client(client)


def _existing_directory(path: Path) -> bool:
    """Return false for a free name; raise for anything else that is not a directory."""
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        if not os.path.islink(path):
            return False
        mode = 0  # a link that leads nowhere is in the way of mkdir
    if not stat.S_ISDIR(mode):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST))
    return True


def _require_access(path: str | Path, mode: int) -> None:
    if not os.access(path, mode, effective_ids=True):
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))


def _check_state(state_dir: Path) -> None:
    """Refuse what ``exclusive_state`` would refuse, but create, open and lock nothing.

    A missing directory or lock file passes when the account can create it.
    """
    with _usable("PVE_BROKER_STATE_DIR"):
        if not _existing_directory(state_dir):
            parent = state_dir.parent
            while not _existing_directory(parent):
                parent = parent.parent
            _require_access(parent, os.W_OK | os.X_OK)
            return
        lock = state_dir / _LOCK_NAME
        try:
            mode = os.stat(lock).st_mode
        except FileNotFoundError:
            # The start creates the file, behind a link where the name is one.
            _require_access(Path(os.path.realpath(lock)).parent, os.W_OK | os.X_OK)
        else:
            if stat.S_ISDIR(mode):
                raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR))
            _require_access(lock, os.R_OK | os.W_OK)
    for name in STATE_DIRECTORIES:
        with _usable(f"{name} in PVE_BROKER_STATE_DIR"):
            if not _existing_directory(state_dir / name):
                _require_access(state_dir, os.W_OK | os.X_OK)


def _targets(value: str) -> tuple[str, ...]:
    targets = tuple(part.strip() for part in value.split(","))
    # ssh reads a leading dash as an option, never as a destination.
    if any(not target or target.startswith("-") or len(target.split()) != 1 for target in targets):
        raise ValueError
    for target in targets:
        split_target(target, 1)  # only the check; WorkerConfig has the default port
    return targets


def _expiry_grace(value: str) -> float:
    seconds = positive_seconds(value)
    # A shorter grace can drop a request that was approved close to its deadline.
    if seconds < PVE_PICKUP_WINDOW_SECONDS:
        raise ValueError
    return seconds


def load_configuration(environ: Mapping[str, str]) -> tuple[BrokerClientConfig, WorkerConfig]:
    """Read both configurations, or raise one error that names every problem."""
    env = Environment(environ)
    build_client = client_config(env, "worker")
    worker = {
        "state_dir": env.read("PVE_BROKER_STATE_DIR", absolute_path, "an absolute path"),
        "targets": env.read(
            "PVE_WORKER_SSH_TARGETS", _targets, "a comma-separated list of user@host or user@host:port targets"
        ),
        "ssh_port": env.read("PVE_WORKER_SSH_PORT", port_number, "an integer in 1-65535"),
        "known_hosts_path": env.read("PVE_WORKER_KNOWN_HOSTS", absolute_path, "an absolute path"),
    }
    seconds = (positive_seconds, "a positive number of seconds")
    grace = (_expiry_grace, f"a number of seconds, at least {PVE_PICKUP_WINDOW_SECONDS}")
    for field, rule in (("poll_interval", seconds), ("ssh_timeout", seconds), ("expiry_grace", grace)):
        default = getattr(WorkerConfig, field)
        worker[field] = env.read(f"PVE_WORKER_{field.upper()}", *rule, default=default)
    env.check()
    return build_client(), WorkerConfig(**worker)


@contextmanager
def exclusive_state(state_dir: Path) -> Iterator[None]:
    """Hold the state directory; a second worker command must not poll it."""
    with _usable("PVE_BROKER_STATE_DIR"):
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(state_dir / _LOCK_NAME, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ConfigurationError("another worker already holds PVE_BROKER_STATE_DIR") from None
        for name in STATE_DIRECTORIES:
            with _usable(f"{name} in PVE_BROKER_STATE_DIR"):
                (state_dir / name).mkdir(mode=0o700, exist_ok=True)
        yield
    finally:
        os.close(descriptor)


@contextmanager
def _stop_on_sigterm() -> Iterator[Callable[[], bool]]:
    """Record SIGTERM instead of ending the process; the worker asks for the record."""
    # A plain list: a handler must not take a lock that the interrupted code can hold.
    received: list[int] = []
    previous = signal.signal(signal.SIGTERM, lambda number, frame: received.append(number))
    try:
        yield lambda: bool(received)
    finally:
        signal.signal(signal.SIGTERM, previous)


def main(argv: list[str] | None = None) -> int:
    """Run until the process is stopped; return 2 for a wrong configuration, 1 for an unusable path."""
    parser = argparse.ArgumentParser(
        prog="privilege-broker-worker",
        description="Dispatch approved requests. Configuration comes from the environment only.",
    )
    parser.add_argument("--check", action="store_true", help="test the configuration and files, then exit")
    arguments = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        client, worker = load_configuration(os.environ)
        if arguments.check:
            _check_state(worker.state_dir)
            _open_files(client, worker)
            print("privilege-broker-worker: check passed")
            return 0
        with exclusive_state(worker.state_dir):
            with _stop_on_sigterm() as stopping:
                run(_open_files(client, worker), worker, stopping=stopping)
    except (ConfigurationError, StartupError) as exc:
        print(f"privilege-broker-worker: {exc}", file=sys.stderr)
        return 2 if isinstance(exc, ConfigurationError) else 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

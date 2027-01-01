"""Command that validates configuration of the API-only PVE pull executor.

Only ``--version`` and side-effect-free ``--check`` are implemented in this release.
Configuration comes from the environment only; nothing listens or connects over the network.
"""

from __future__ import annotations

import argparse
import os
import re
import sqlite3
import ssl
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from ..core.version import package_version
from ._paths import existing_directory, require_access, require_creatable
from .common import load_policy
from .dispatcher import _require_regular_owner, load_lease_public_key
from .environment import ConfigurationError, Environment, absolute_path, positive_seconds
from .executor import ExecutionStore, _require_private
from .executor_client import ExecutorClient, broker_address
from .read_client import PveReadClient, pinned_context

_PROGRAM = "privilege-broker-pve-executor"
_EXECUTOR_ID = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
# Base-package-safe closed set matching pull.py for the six ct.* actions.
_SUPPORTED_CAPABILITIES = frozenset({"ct.lifecycle", "ct.snapshot"})
_STATE_COLUMNS = (
    "request_id, arguments_digest, executor, issued_at, expires_at, state, upid, result_code, updated_at"
)


class StartupError(RuntimeError):
    """A configured file or state database cannot be used."""


@dataclass(frozen=True)
class ExecutorConfig:
    """Explicit configuration of the API-only PVE pull executor."""

    broker_address: tuple[str, int]
    executor_id: str
    capabilities: tuple[str, ...]
    broker_ca_file: str
    broker_cert_file: str
    broker_key_file: str
    lease_public_key_file: str
    policy_file: str
    state_db: str
    pve_address: tuple[str, int]
    pve_ca_file: str
    pve_token_file: str
    poll_interval: float
    broker_timeout: float
    pve_timeout: float


@contextmanager
def _usable(name: str) -> Iterator[None]:
    """Name the variable whose file failed without leaking paths or file contents."""
    try:
        yield
    except (OSError, ValueError, sqlite3.Error, RecursionError) as error:
        cause = error.__cause__ or error
        reason = getattr(cause, "strerror", None)
        if not reason:
            is_own = cause is error and not isinstance(error, (UnicodeError, RecursionError, ssl.SSLError))
            reason = str(error) if is_own else "the content is not valid"
        raise StartupError(f"{name} cannot be used: {reason}") from None


def _executor_id(value: str) -> str:
    if not _EXECUTOR_ID.fullmatch(value):
        raise ValueError
    return value


def _capabilities(value: str) -> tuple[str, ...]:
    items = tuple(part.strip() for part in value.split(","))
    if not items or any(item not in _SUPPORTED_CAPABILITIES for item in items):
        raise ValueError
    return items


def _pve_loopback_url(value: str) -> tuple[str, int]:
    """Accept only an explicit loopback HTTPS ``/api2/json`` URL with a numeric port."""
    parts = urlsplit(value)
    port = parts.port
    plain = not (parts.query or parts.fragment or "@" in parts.netloc)
    bad_host = parts.hostname not in ("127.0.0.1", "::1")
    if parts.scheme != "https" or not plain or bad_host or parts.path != "/api2/json" or not port:
        raise ValueError
    return parts.hostname, port


def load_configuration(environ: Mapping[str, str]) -> ExecutorConfig:
    """Read all executor settings without reading files, or report every problem at once."""
    env = Environment(environ)
    path = (absolute_path, "an absolute path")
    seconds = (positive_seconds, "a positive finite number of seconds")
    settings = {
        "broker_address": env.read("PVE_EXECUTOR_BROKER_URL", broker_address, "an https:// URL without a path"),
        "executor_id": env.read("PVE_EXECUTOR_ID", _executor_id, "1-128 [A-Za-z0-9._-] characters"),
        "capabilities": env.read(
            "PVE_EXECUTOR_CAPABILITIES", _capabilities, "comma-separated capability names", default=("ct.lifecycle",)
        ),
        "broker_ca_file": env.read("PVE_EXECUTOR_BROKER_CA_FILE", *path),
        "broker_cert_file": env.read("PVE_EXECUTOR_BROKER_CERT_FILE", *path),
        "broker_key_file": env.read("PVE_EXECUTOR_BROKER_KEY_FILE", *path),
        "lease_public_key_file": env.read("PVE_EXECUTOR_LEASE_PUBLIC_KEY_FILE", *path),
        "policy_file": env.read("PVE_EXECUTOR_POLICY_FILE", *path),
        "state_db": env.read("PVE_EXECUTOR_STATE_DB", *path),
        "pve_address": env.read(
            "PVE_EXECUTOR_PVE_URL", _pve_loopback_url, "https://127.0.0.1:<port>/api2/json or [::1]"
        ),
        "pve_ca_file": env.read("PVE_EXECUTOR_PVE_CA_FILE", *path),
        "pve_token_file": env.read("PVE_EXECUTOR_PVE_TOKEN_FILE", *path),
        "poll_interval": env.read("PVE_EXECUTOR_POLL_INTERVAL", *seconds),
        "broker_timeout": env.read("PVE_EXECUTOR_BROKER_TIMEOUT", *seconds),
        "pve_timeout": env.read("PVE_EXECUTOR_PVE_TIMEOUT", *seconds),
    }
    env.check()
    return ExecutorConfig(**settings)


def _check_state_db(path: Path) -> None:
    """Validate ``ExecutionStore`` paths and schema read-only, creating or modifying nothing."""
    if not existing_directory(path.parent):
        require_creatable(path.parent)
        return
    _require_private(os.stat(path.parent))
    require_access(path.parent, os.W_OK | os.X_OK)
    for candidate in (path, *(path.with_name(path.name + suffix) for suffix in ("-wal", "-shm"))):
        is_sidecar = candidate != path
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            continue
        _require_regular_owner(info)
        _require_private(info)
        try:
            require_access(candidate, os.R_OK | os.W_OK)
        except PermissionError:
            if not is_sidecar:
                raise
            try:
                _require_regular_owner(os.lstat(candidate))
            except FileNotFoundError:
                continue
            raise
    try:
        os.lstat(path)
    except FileNotFoundError:
        return
    with ExecutionStore.copy_in_memory(path) as store:
        store._connection.execute(f"SELECT {_STATE_COLUMNS} FROM executions LIMIT 0")


def check_configuration(config: ExecutorConfig) -> None:
    """Validate policy, trust material, token permissions and read-only state DB with zero I/O."""
    with _usable("PVE_EXECUTOR_POLICY_FILE"):
        load_policy(Path(config.policy_file))
    with _usable("PVE_EXECUTOR_BROKER_CA_FILE or PVE_EXECUTOR_BROKER_CERT_FILE or PVE_EXECUTOR_BROKER_KEY_FILE"):
        ExecutorClient(
            config.broker_address, ca_path=config.broker_ca_file, cert_path=config.broker_cert_file,
            key_path=config.broker_key_file, capabilities=config.capabilities, timeout=config.broker_timeout,
        )
    with _usable("PVE_EXECUTOR_LEASE_PUBLIC_KEY_FILE"):
        load_lease_public_key(Path(config.lease_public_key_file))
    with _usable("PVE_EXECUTOR_PVE_CA_FILE"):
        pinned_context(config.pve_ca_file)
    with _usable("PVE_EXECUTOR_PVE_TOKEN_FILE"):
        PveReadClient(*config.pve_address, config.pve_ca_file, config.pve_token_file).token()
    with _usable("PVE_EXECUTOR_STATE_DB"):
        _check_state_db(Path(config.state_db))


def main(argv: list[str] | None = None) -> int:
    """Handle ``--version`` and ``--check``; return 2 for bad arguments/config, 1 for unusable files."""
    parser = argparse.ArgumentParser(
        prog=_PROGRAM,
        description="Validate configuration of the API-only PVE pull executor. Configuration comes from env only.",
    )
    parser.add_argument("--version", action="version", version=package_version())
    parser.add_argument(
        "--check", action="store_true", help="validate config, files, policy, token and read-only DB, then exit"
    )
    if not parser.parse_args(argv).check:
        parser.error("only --check and --version are supported in this release")
    try:
        check_configuration(load_configuration(os.environ))
    except (ConfigurationError, StartupError) as error:
        print(f"{_PROGRAM}: {error}", file=sys.stderr)
        return 2 if isinstance(error, ConfigurationError) else 1
    print(f"{_PROGRAM}: check passed")
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

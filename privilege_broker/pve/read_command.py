"""Command that runs the read lane from environment configuration.

``docs/configuration.md`` lists the variables, the route and the codes.
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import os
import signal
import sys
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any, NoReturn

from ..core.identity import extractor_from_json
from ..core.monitoring import load_token
from .common import load_policy
from .environment import ConfigurationError, Environment, absolute_path, port_number
from .read_audit import ReadAudit
from .read_client import PveReadClient, ReadPath
from .read_envelope import _limit
from .read_policy import _NODE_NAME, ReadError
from .read_service import ReadServer, ReadService

_PROGRAM = "privilege-broker-pve-read"
_LOG = logging.getLogger(__name__)


class StartupError(RuntimeError):
    """A configured file, address or PVE API cannot be used now; a later start can work."""


@contextmanager
def _usable(name: str) -> Iterator[None]:
    try:
        yield
    except (OSError, ValueError, RecursionError) as error:
        cause = error.__cause__ or error
        reason = getattr(cause, "strerror", None)
        if not reason:
            # Only our own messages are shown. The others can contain a path or a part of the file.
            is_own = cause is error and not isinstance(error, (UnicodeError, RecursionError))
            reason = str(error) if is_own else "the content is not valid"
        raise StartupError(f"{name} cannot be used: {reason}") from None


def _refuse_other_settings(environ: Mapping[str, str]) -> None:
    """Refuse each PVE or UniFi setting of another component, also an empty one and one of a later release."""
    names = [name for name in environ if name.startswith(("PVE_", "UNIFI_")) and not name.startswith("PVE_READ_")]
    if names:
        raise ConfigurationError(
            f"the read lane must not have the settings of the broker or of a component that can change something: "
            f"{', '.join(sorted(names))}"
        )


def _loopback(value: str) -> str:
    # The identity headers count only from these two peers, so another address has no use.
    if value not in ("127.0.0.1", "::1"):
        raise ValueError
    return value


def _host(value: str) -> str:
    if ":" in value:
        ipaddress.IPv6Address(value)
    elif not _NODE_NAME.fullmatch(value):
        raise ValueError
    return value


def load_configuration(environ: Mapping[str, str]) -> dict[str, Any]:
    """Read all settings but no file, or raise one error that names every problem."""
    _refuse_other_settings(environ)
    env = Environment(environ)
    path = (absolute_path, "an absolute path")
    port = (port_number, "an integer in 1-65535")
    settings = {
        "extractor": env.read(
            "PVE_READ_CLIENTS_JSON", extractor_from_json, "a JSON object that maps each identity to IP addresses"
        ),
        "policy": env.read("PVE_READ_POLICY_FILE", *path),
        "host": env.read("PVE_READ_PVE_HOST", _host, "a host name or an IP address"),
        "port": env.read("PVE_READ_PVE_PORT", *port, default=8006),
        "ca": env.read("PVE_READ_PVE_CA_FILE", *path),
        "token": env.read("PVE_READ_PVE_TOKEN_FILE", *path),
        "audit": env.read("PVE_READ_AUDIT_FILE", *path),
        "address": env.read("PVE_READ_LISTEN_ADDRESS", _loopback, "127.0.0.1 or ::1", default="127.0.0.1"),
        "listen_port": env.read("PVE_READ_LISTEN_PORT", *port, default=8942),
        "monitoring": env.read("PVE_READ_MONITORING_TOKEN_FILE", *path, default=None),
    }
    env.check()
    return settings


def _check_pve(client: PveReadClient, seconds: int) -> None:
    # It needs no name of a node, and shows that the address, the certificate and the token are correct.
    try:
        client.get(ReadPath.CLUSTER_GUESTS, deadline=time.monotonic() + seconds)
    except ReadError:
        raise StartupError("the PVE API gave no usable reply: check its address, its CA file and the token") from None


def _stop(number: int, frame: object) -> NoReturn:
    raise SystemExit(0)


def _run(settings: Mapping[str, Any], *, check: bool) -> None:
    """Test each file before the service listens."""
    with _usable("PVE_READ_POLICY_FILE"):
        policy = load_policy(Path(settings["policy"]))
    client = PveReadClient(settings["host"], settings["port"], settings["ca"], settings["token"])
    with _usable("PVE_READ_PVE_CA_FILE"):
        client.tls_context()
    with _usable("PVE_READ_PVE_TOKEN_FILE"):
        client.token()
    audit = ReadAudit(Path(settings["audit"]))
    with _usable("PVE_READ_AUDIT_FILE"):
        audit.check()
    monitoring_token = ""
    if settings["monitoring"]:
        with _usable("PVE_READ_MONITORING_TOKEN_FILE"):
            monitoring_token = load_token(Path(settings["monitoring"]))
    if check:
        _check_pve(client, _limit(policy, "read_timeout_seconds"))
        print(f"{_PROGRAM}: check passed")
        return
    address = (settings["address"], settings["listen_port"])
    with _usable("PVE_READ_LISTEN_ADDRESS with PVE_READ_LISTEN_PORT"):
        server = ReadServer(address, ReadService(policy, client, audit), settings["extractor"], monitoring_token)
    with server:
        signal.signal(signal.SIGTERM, _stop)
        _LOG.info("the read lane listens on %s port %d", *address)
        server.serve_forever()


def main(argv: list[str] | None = None) -> int:
    """Run until the process is stopped; return 2 for a wrong configuration, 1 for something unusable."""
    parser = argparse.ArgumentParser(
        prog=_PROGRAM, description="Serve typed PVE reads. Configuration comes from the environment only."
    )
    parser.add_argument(
        "--check", action="store_true", help="test the configuration, the files and one call to the PVE API, then exit"
    )
    arguments = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        _run(load_configuration(os.environ), check=arguments.check)
    except (ConfigurationError, StartupError) as error:
        print(f"{_PROGRAM}: {error}", file=sys.stderr)
        return 2 if isinstance(error, ConfigurationError) else 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

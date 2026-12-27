"""Environment reader for the installed commands.

Only commands use this module; the libraries take explicit configuration and
read no environment. A setting without a safe general default has none here
either. One error names every missing or invalid variable and never repeats a
value.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .client import BrokerClientConfig


class ConfigurationError(ValueError):
    """The environment does not describe a complete configuration."""


class Environment:
    """Collects every problem, so that one failed start reports all of them."""

    def __init__(self, environ: Mapping[str, str]) -> None:
        self._environ = environ
        self._problems: list[str] = []

    def read(self, name: str, convert: Callable[[str], Any], expected: str, **default: Any) -> Any:
        """Convert one variable; without ``default=`` it is required.

        ``convert`` raises ``ValueError`` for a value that is not ``expected``.
        """
        value = self._environ.get(name, "").strip()
        if not value:
            if "default" not in default:
                self._problems.append(f"{name} is not set")
            return default.get("default")
        try:
            return convert(value)
        except ValueError:
            self._problems.append(f"{name} must be {expected}")
            return None

    def check(self) -> None:
        """Raise one ``ConfigurationError`` when any variable was unusable."""
        if self._problems:
            raise ConfigurationError("; ".join(self._problems))


def absolute_path(value: str) -> str:
    if not Path(value).is_absolute():
        raise ValueError
    return value


def https_url(value: str) -> str:
    if not value.startswith("https://"):
        raise ValueError
    return value


def https_origin(value: str) -> str:
    """Accept a WebAuthn origin as a browser sends it; http:// only for localhost.

    No path, slash at the end, uppercase letter, default port or IP address.
    """
    match = re.fullmatch(r"(https?)://([a-z0-9._-]+)(?::([1-9][0-9]{0,4}))?", value)
    if not match:
        raise ValueError
    scheme, host, port = match.groups()
    if scheme == "http" and host != "localhost" and not host.endswith(".localhost"):
        raise ValueError
    if port and (int(port) > 65535 or int(port) == (443 if scheme == "https" else 80)):
        raise ValueError
    # A browser reads a host that ends in a number as an IPv4 address.
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", host.removesuffix(".").rsplit(".", 1)[-1]):
        raise ValueError
    return value


def port_number(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError
    return port


def positive_seconds(value: str) -> float:
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError
    return seconds


def client_config(env: Environment, component: str) -> Callable[[], BrokerClientConfig]:
    """Read the broker endpoint and mTLS trust; build it after ``env.check()``."""
    values = {
        "broker_url": env.read("PVE_BROKER_URL", https_url, "an https:// URL"),
        "cert_path": env.read("PVE_BROKER_MTLS_CERT_PATH", absolute_path, "an absolute path"),
        "key_path": env.read("PVE_BROKER_MTLS_KEY_PATH", absolute_path, "an absolute path"),
        "ca_path": env.read("PVE_BROKER_TLS_CA_PATH", absolute_path, "an absolute path", default=None),
    }
    return lambda: BrokerClientConfig(**values, component=component)

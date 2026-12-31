"""The settings of the broker client, for the bridge and the worker command.

They are not in ``environment``: the read lane uses that module and must not reach the broker client.
"""

from __future__ import annotations

from collections.abc import Callable

from .client import BrokerClientConfig
from .environment import Environment, absolute_path, https_url


def client_config(env: Environment, component: str) -> Callable[[], BrokerClientConfig]:
    """Read the broker endpoint and mTLS trust; build it after ``env.check()``."""
    values = {
        "broker_url": env.read("PVE_BROKER_URL", https_url, "an https:// URL"),
        "cert_path": env.read("PVE_BROKER_MTLS_CERT_PATH", absolute_path, "an absolute path"),
        "key_path": env.read("PVE_BROKER_MTLS_KEY_PATH", absolute_path, "an absolute path"),
        "ca_path": env.read("PVE_BROKER_TLS_CA_PATH", absolute_path, "an absolute path", default=None),
    }
    return lambda: BrokerClientConfig(**values, component=component)

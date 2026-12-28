"""The command ``privilege-broker-state``: the commands of the core, the check of the settings and the lease key.

The core does not import a provider, so this module gives it ``read_settings`` and the fingerprint.
"""

from __future__ import annotations

import base64
import hashlib
import os
import sys

from ..core import state_command
from ..core.state_command import StateCommandError


def check_config() -> None:
    """Check all settings as the service does at its start. No message has the value of a setting."""
    try:
        # Only here: the other commands do not need the service.
        from .service import read_settings

        read_settings()
    except (RuntimeError, ModuleNotFoundError) as exc:
        raise StateCommandError(str(exc)) from None
    except Exception as exc:
        # The text of an unexpected error can have a value.
        raise StateCommandError(f"the settings cannot be checked: {type(exc).__name__}") from None


def lease_key() -> str:
    """Return the fingerprint of the public lease key, as ``ssh-keygen -l`` shows it for ``lease.pub``."""
    from .authorization import LeaseSigner

    try:
        public = LeaseSigner.from_pem_file(os.environ.get("PVE_BROKER_LEASE_KEY_PATH", "")).public_key_openssh()
    except RuntimeError:
        raise StateCommandError("PVE_BROKER_LEASE_KEY_PATH names no usable lease key") from None
    digest = hashlib.sha256(base64.b64decode(public.split()[1])).digest()
    return f"SHA256:{base64.b64encode(digest).decode().rstrip('=')}"


def main(argv: list[str] | None = None) -> int:
    """Return the status of the command."""
    return state_command.main(argv, check_config=check_config, lease_key=lease_key)


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

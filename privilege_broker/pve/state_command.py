"""The command ``privilege-broker-state``: the commands of the core, and the check of the settings.

The core does not import a provider, so this module gives it ``read_settings``.
"""

from __future__ import annotations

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


def main(argv: list[str] | None = None) -> int:
    """Return the status of the command."""
    return state_command.main(argv, check_config=check_config)


if __name__ == "__main__":  # pragma: no cover - exercised through main()
    sys.exit(main())

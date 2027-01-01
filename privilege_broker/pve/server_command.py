"""Run the approval service with uvicorn without self-signalling on SIGTERM.

After graceful shutdown triggered by SIGTERM, uvicorn calls
``signal.raise_signal(SIGTERM)``. Under AppArmor profiles such as
``containers-default//&crun`` with ``no-new-privileges``, that self-signal
fails with ``PermissionError: [Errno 13] Permission denied`` and turns a
normal container stop into exit status 1.
"""

from __future__ import annotations

import importlib
import signal
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from types import FrameType

try:
    from uvicorn.server import HANDLED_SIGNALS, Server
except ModuleNotFoundError as exc:
    raise ModuleNotFoundError(
        f"the approval service needs the server extra ({exc.name} is missing); "
        "see 'Approval service' in docs/configuration.md for the install command",
        name=exc.name,
    ) from exc


class _BrokerServer(Server):
    """uvicorn Server that exits cleanly after SIGTERM instead of re-raising it."""

    @contextmanager
    def capture_signals(self) -> Iterator[None]:
        if threading.current_thread() is not threading.main_thread():
            yield
            return
        captured: list[int] = []

        def record_and_exit(sig: int, frame: FrameType | None) -> None:
            captured.append(sig)
            self.handle_exit(sig, frame)

        original_handlers = {sig: signal.signal(sig, record_and_exit) for sig in HANDLED_SIGNALS}
        try:
            yield
        finally:
            for sig, handler in original_handlers.items():
                signal.signal(sig, handler)
        # Re-raising SIGTERM sends kill(getpid(), SIGTERM), which AppArmor denies
        # under containers-default//&crun with no-new-privileges.
        for sig in reversed(captured):
            if sig != signal.SIGTERM:
                signal.raise_signal(sig)


def main(argv: list[str] | None = None) -> None:
    """Invoke uvicorn's CLI with ``_BrokerServer`` so SIGTERM exits cleanly."""
    uvicorn_main = importlib.import_module("uvicorn.main")
    previous = uvicorn_main.Server
    uvicorn_main.Server = _BrokerServer
    try:
        uvicorn_main.main(args=argv, standalone_mode=True)
    finally:
        uvicorn_main.Server = previous


if __name__ == "__main__":
    main()

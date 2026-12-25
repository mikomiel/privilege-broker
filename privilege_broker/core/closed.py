"""The closed state: while a file is next to the database, the service takes no call.

The files are the only state, so the service stays closed after a restart. They
are not in the database, because a restored backup must not open the service.
"""

from __future__ import annotations

import os
from pathlib import Path

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .codes import Code

#: The first name is for a person. The second is for the updater, which must never
#: open a service that a person closed.
CLOSED_FILES = ("closed", "closed-by-updater")


def is_closed(directory: Path) -> bool:
    """Every result except "no such file" means closed, also an error or a broken link."""
    for name in CLOSED_FILES:
        try:
            os.lstat(directory / name)
        except FileNotFoundError:
            continue
        except OSError:
            pass
        return True
    return False


class ClosedLayer:
    """Refuse each call before the limits and the routes. Look for the files each time."""

    def __init__(self, app: ASGIApp, *, directory: Path) -> None:
        self._app = app
        self._directory = directory

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not is_closed(self._directory):
            await self._app(scope, receive, send)
            return
        body = {"detail": "the service is closed", "code": Code.SERVICE_CLOSED}
        reply = JSONResponse(body, 503, headers={"Cache-Control": "no-store"})
        await reply(scope, receive, send)

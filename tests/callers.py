"""Which calls of a test client come from the browser of an operator."""

from __future__ import annotations

import re

_BROWSER_ROUTE = re.compile(r"/requests/[^/]+/(approval|approval/options|denial|status)")


def without_certificate_in_the_browser(request: object) -> None:
    """Let one test client be the agent and, on the browser routes, the operator."""
    if request is not None and _BROWSER_ROUTE.search(request.url.path):
        raise PermissionError("a browser has no client certificate")

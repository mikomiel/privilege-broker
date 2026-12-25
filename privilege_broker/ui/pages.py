"""One place that renders HTML pages with their browser security headers."""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from importlib.resources import files

from fastapi.responses import HTMLResponse

from .view_models import render_template

_NONCE_TOKEN = "__CSP_NONCE__"
_STYLE_TOKEN = "__CONSOLE_STYLE__"
#: The style of each page that takes the token. The page puts it into its own style element with the nonce.
_CONSOLE_STYLE = files(__package__).joinpath("templates/console.css").read_text(encoding="utf-8")


def html_page(template: str, replacements: Mapping[str, str]) -> HTMLResponse:
    """Render *template* with a policy that permits only its own inline code."""
    nonce = secrets.token_urlsafe(16)
    policy = (
        "default-src 'none'",
        f"script-src 'nonce-{nonce}'",
        f"style-src 'nonce-{nonce}'",
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    )
    return HTMLResponse(
        render_template(template, {**replacements, _STYLE_TOKEN: _CONSOLE_STYLE, _NONCE_TOKEN: nonce}),
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": "; ".join(policy),
            "Cross-Origin-Opener-Policy": "same-origin",
            "Permissions-Policy": "publickey-credentials-create=(self), publickey-credentials-get=(self)",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        },
    )

"""Server-owned Discord approval notifications, independent of authorization.

The destination comes from deployer configuration, never a request. Webhook
credentials must not appear in raised errors, logs or audit summaries.
"""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .core.redirects import RejectRedirects
from .core.text import visible_text

USER_AGENT = "privilege-broker-notify/1"
TIMEOUT_SECONDS = 5
REASON_LIMIT = 300
#: A new name has at most 100 characters. A migrated one can have more.
NAME_LIMIT = 160
_MARKDOWN = re.compile(r"([\\*_~`|>#\[\]()-])")
Transport = Callable[[str, dict[str, Any]], None]


class NotificationError(RuntimeError):
    """A transport failure with no destination, token or provider response."""

    def __init__(self, status: int | None = None) -> None:
        self.status = status
        super().__init__("notification delivery failed")


def _post(url: str, payload: dict[str, Any]) -> None:
    try:
        request = urllib.request.Request(
            url,
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
            data=json.dumps(payload).encode("utf-8"),
        )
        handlers: list[urllib.request.BaseHandler] = [RejectRedirects()]
        # https uses the deployer's normal proxy configuration. http is only for a loopback
        # address, and its credential URL must not go to a proxy.
        if request.type == "http":
            handlers.append(urllib.request.ProxyHandler({}))
        with urllib.request.build_opener(*handlers).open(request, timeout=TIMEOUT_SECONDS):
            pass
    except urllib.error.HTTPError as exc:
        raise NotificationError(exc.code) from None
    except Exception:
        # urllib exceptions can contain the complete credential-bearing URL.
        raise NotificationError() from None


def _is_usable_url(url: str) -> bool:
    """Accept https with a host, and http only to a loopback address."""
    # Check the text first: urlsplit removes tab and newline.
    if any(char.isspace() or not char.isprintable() for char in url):
        return False
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    # urllib decodes percent escapes in this part, so they could hide user info or a port.
    if "@" in parts.netloc or "%" in parts.netloc or port == 0 or not parts.hostname:
        return False
    if parts.scheme == "https":
        return True
    if parts.scheme != "http":
        return False
    if parts.hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(parts.hostname).is_loopback
    except ValueError:
        return False


def describe_error(exc: BaseException) -> str:
    """Return only an error class and, when present, an HTTP status."""
    if isinstance(exc, NotificationError) and exc.status is not None:
        return f"NotificationError {exc.status}"
    return type(exc).__name__


def neutralise(text: str, limit: int = REASON_LIMIT) -> str:
    """One line, no agent-controlled markup, mentions or clickable links."""
    flat = " ".join(text.split())
    if len(flat) > limit:
        flat = flat[: limit - 1] + "…"
    escaped = _MARKDOWN.sub(r"\\\1", flat)
    return escaped.replace("@", "@\u200b").replace("://", ":\u200b//")


def _visible(text: str, limit: int = REASON_LIMIT) -> str:
    # Line breaks and other white space become one space, so only the remaining characters need a code point.
    shown = visible_text(" ".join(text.split()))
    if len(shown) > limit:
        # Do not cut a code point in the middle.
        shown = re.sub("⟦[^⟧]*$", "", shown[: limit - 1]) + "…"
    return neutralise(shown, limit)


def approval_message(
    *,
    action: str,
    ct_id: int,
    reason: str,
    expires_at: int,
    approval_url: str,
    ct_label: str | None = None,
) -> str:
    expiry = datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    target = f"CT {int(ct_id)} ({neutralise(ct_label, 64)})" if ct_label else f"CT {int(ct_id)}"
    return (
        f"🔐 Approval requested: {neutralise(action, 64)} on {target}\n"
        f"Reason: {_visible(reason)}\n"
        f"Expires: {expiry}\n"
        f"{approval_url}"
    )


def unifi_approval_message(
    *,
    operation: str,
    target_summary: str,
    change_summary: str,
    reason: str,
    expires_at: int,
    approval_url: str,
) -> str:
    expiry = datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (
        f"🔐 UniFi approval requested: {neutralise(operation, 64)}\n"
        f"Target: {neutralise(target_summary, 160)}\n"
        f"Change: {neutralise(change_summary, 200)}\n"
        f"Reason: {_visible(reason)}\n"
        f"Expires: {expiry}\n"
        f"{approval_url}"
    )


def identity_message(
    *, kind: str, actor: str, target: str, owner: str | None, created_at: int, origin: str
) -> str:
    """Describe a change of the admins that is already applied. Each name has its own line, and no link acts."""
    created = datetime.fromtimestamp(created_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (
        f"🔑 Identity change: {neutralise(kind, 64)}\n"
        f"Actor: {_visible(actor, NAME_LIMIT)}\n"
        f"Target: {_visible(target, NAME_LIMIT)}\n"
        + (f"Owner of the target: admin {_visible(owner, NAME_LIMIT)}\n" if owner is not None else "")
        + f"Time: {created}\n"
        f"Broker: {origin}"
    )


class DiscordNotifier:
    """Send to one server-configured destination; failures grant no authority."""

    def __init__(self, webhook_url: str, transport: Transport | None = None) -> None:
        self._url = webhook_url
        self._transport = transport or _post

    @classmethod
    def from_file(cls, path: str, transport: Transport | None = None) -> DiscordNotifier | None:
        """Return None without a path. A file that cannot be used is an error.

        The error names neither the path nor the content.
        """
        if not path:
            return None
        try:
            url = Path(path).read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            raise ValueError("the webhook file does not exist") from None
        except (OSError, UnicodeDecodeError):
            raise ValueError("the webhook file cannot be read as UTF-8 text") from None
        if not url:
            raise ValueError("the webhook file is empty")
        if not _is_usable_url(url):
            raise ValueError("the webhook file needs an https:// URL, or an http:// URL to a loopback address")
        return cls(url, transport)

    def send(self, content: str) -> None:
        self._transport(
            self._url,
            {"content": content[:2000], "allowed_mentions": {"parse": []}, "flags": 4},
        )

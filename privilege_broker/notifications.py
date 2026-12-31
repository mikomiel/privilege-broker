"""Server-owned approval notifications to Discord, ntfy or Apprise API, independent of authorization.

The destination comes from deployer configuration, never a request. Webhook
credentials and tokens must not appear in raised errors, logs or audit summaries.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, Self

from .core.redirects import RejectRedirects
from .core.text import visible_text

USER_AGENT = "privilege-broker-notify/1"
TIMEOUT_SECONDS = 5
REASON_LIMIT = 300
#: A new name has at most 100 characters. A migrated one can have more.
NAME_LIMIT = 160
#: The longest change of a traffic list: its counts, the new, the earlier and the current name.
CHANGE_LIMIT = 260
#: A mention of a channel or of a group in some services, for example ``<#1>`` or ``<!here>``.
_MENTION = re.compile("<([!#])")
_MARKDOWN = re.compile(r"([\\*_~`|>#\[\]()-])")
#: A dot inside a word makes a bare domain or an address, which some clients turn into a link.
_LINK_DOT = re.compile(r"(?<=[^\s.。．｡])[.。．｡](?=[^\s.。．｡])")
#: The start of a code point ``⟦U+...⟧`` that a cut left at the end of a text.
_CUT_CODE_POINT = re.compile("⟦[^⟧]*$")
#: The same, or the start of ``[.]``, ``[@]``, ``<[!]``, ``<[#]`` or ``[:]//`` of the plain form.
_CUT_REPLACEMENT = re.compile(r"(?:⟦[^⟧]*|\[[.@!#]?|\[:(?:\]/?)?)$")
Transport = Callable[[str, dict[str, Any]], None]


class NotificationError(RuntimeError):
    """A transport failure with no destination, token or provider response."""

    def __init__(self, status: int | None = None) -> None:
        self.status = status
        super().__init__("notification delivery failed")


class Notifier(Protocol):
    """What the broker needs of a notification backend."""

    #: The name in the audit log. It also selects the form of a message, see ``uses_plain_text``.
    backend: str

    def send(self, content: str) -> None: ...


def uses_plain_text(notifier: Notifier | None) -> bool:
    """Only Discord reads Markdown. Each other backend gets the plain form of a message."""
    return notifier is not None and notifier.backend != "discord"


def _post(url: str, payload: dict[str, Any]) -> None:
    _request(url, lambda: json.dumps(payload).encode("utf-8"), {"Content-Type": "application/json"})


def _request(url: str, body: Callable[[], bytes], headers: dict[str, str]) -> None:
    try:
        request = urllib.request.Request(
            url,
            method="POST",
            headers=headers | {"User-Agent": USER_AGENT},
            data=body(),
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


def _shown(text: str, limit: int) -> str:
    """One line of at most *limit* characters, with a code point for each character without a glyph."""
    # Line breaks and other white space become one space, so only the remaining characters need a code point.
    return _cut(visible_text(" ".join(text.split())), limit, _CUT_CODE_POINT)


def _cut(text: str, limit: int, cut_off: re.Pattern[str]) -> str:
    """At most *limit* characters. *cut_off* matches what the cut left of a sequence that must stay whole."""
    if len(text) > limit:
        text = cut_off.sub("", text[: limit - 1]) + "…"
    return text


def _visible(text: str, limit: int = REASON_LIMIT) -> str:
    return neutralise(_shown(text, limit), limit)


def _plain(text: str, limit: int = REASON_LIMIT) -> str:
    """Plain text of at most *limit* characters in which no link, address or bare domain acts.

    The replacements make a text longer, so the limit applies after them. The limits of the fields thus keep
    a message with a usual approval address within 1024 characters, and each message below 4096 bytes.
    """
    return _plain_visible(visible_text(" ".join(text.split())), limit)


def _plain_visible(text: str, limit: int) -> str:
    """Do the same for text that already has code points. A second conversion makes them unreadable and longer."""
    return _cut(inert(text), limit, _CUT_REPLACEMENT)


def inert(text: str) -> str:
    """*text* as a plain message shows it: no link, address or mention acts."""
    text = _LINK_DOT.sub("[.]", text).replace("://", "[:]//")
    return _MENTION.sub(r"<[\1]", text).replace("@", "[@]")


def _renderers(plain: bool) -> tuple[Callable[[str, int], str], ...]:
    """Return the form of a typed broker value, of a label and of free text."""
    if plain:
        return _shown, _plain, _plain
    return neutralise, neutralise, _visible


def approval_message(
    *,
    action: str,
    ct_id: int,
    reason: str,
    expires_at: int,
    approval_url: str,
    ct_label: str | None = None,
    plain: bool = False,
) -> str:
    typed, label, free = _renderers(plain)
    expiry = datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    target = f"CT {int(ct_id)} ({label(ct_label, 64)})" if ct_label else f"CT {int(ct_id)}"
    return (
        f"🔐 Approval requested: {typed(action, 64)} on {target}\n"
        f"Reason: {free(reason, REASON_LIMIT)}\n"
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
    plain: bool = False,
) -> str:
    """*change_summary* already has a code point for each character without a glyph."""
    typed, label, free = _renderers(plain)
    change = (_plain_visible if plain else neutralise)(change_summary, CHANGE_LIMIT)
    expiry = datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (
        f"🔐 UniFi approval requested: {typed(operation, 32)}\n"
        f"Target: {label(target_summary, 160)}\n"
        f"Change: {change}\n"
        f"Reason: {free(reason, REASON_LIMIT)}\n"
        f"Expires: {expiry}\n"
        f"{approval_url}"
    )


def identity_message(
    *, kind: str, actor: str, target: str, owner: str | None, created_at: int, origin: str, plain: bool = False
) -> str:
    """Describe a change of the admins that is already applied. Each name has its own line, and no link acts."""
    typed, _, free = _renderers(plain)
    created = datetime.fromtimestamp(created_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (
        f"🔑 Identity change: {typed(kind, 64)}\n"
        f"Actor: {free(actor, NAME_LIMIT)}\n"
        f"Target: {free(target, NAME_LIMIT)}\n"
        + (f"Owner of the target: admin {free(owner, NAME_LIMIT)}\n" if owner is not None else "")
        + f"Time: {created}\n"
        f"Broker: {origin}"
    )


def _read_setting_file(path: str, name: str) -> str:
    """Return the stripped text of a file. An error names neither the path nor the content."""
    try:
        text = Path(path).read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        raise ValueError(f"the {name} file does not exist") from None
    except (OSError, UnicodeDecodeError):
        raise ValueError(f"the {name} file cannot be read as UTF-8 text") from None
    if not text:
        raise ValueError(f"the {name} file is empty")
    return text


def read_token_file(path: str) -> str | None:
    """Return None without a path. The token goes into a header, so only visible ASCII is accepted."""
    if not path:
        return None
    token = _read_setting_file(path, "token")
    if not re.fullmatch("[!-~]+", token):
        raise ValueError("the token file needs printable ASCII without spaces or control characters")
    return token


def read_login_file(path: str) -> str | None:
    """Return the ``user:password`` of a token file, or None without a path.

    The user part of a Basic login has no colon, the password can have more.
    """
    login = read_token_file(path)
    if login is not None:
        user, _, password = login.partition(":")
        if not user or not password:
            raise ValueError("the token file needs a login as user:password")
    return login


class _WebhookNotifier:
    """Send to one server-configured destination; failures grant no authority."""

    def __init__(self, webhook_url: str) -> None:
        self._url = webhook_url

    @classmethod
    def from_file(cls, path: str, *options: Any) -> Self | None:
        """Return None without a path. A file that cannot be used is an error.

        The error names neither the path nor the content.
        """
        if not path:
            return None
        url = _read_setting_file(path, "webhook")
        if not _is_usable_url(url):
            raise ValueError("the webhook file needs an https:// URL, or an http:// URL to a loopback address")
        return cls(url, *options)


class DiscordNotifier(_WebhookNotifier):
    backend = "discord"

    def __init__(self, webhook_url: str, transport: Transport | None = None) -> None:
        super().__init__(webhook_url)
        self._transport = transport or _post

    def send(self, content: str) -> None:
        self._transport(
            self._url,
            {"content": content[:2000], "allowed_mentions": {"parse": []}, "flags": 4},
        )


class NtfyNotifier(_WebhookNotifier):
    """Publish plain text to an ntfy topic URL. No header holds text of a request."""

    backend = "ntfy"

    def __init__(self, webhook_url: str, token: str | None = None) -> None:
        super().__init__(webhook_url)
        self._token = token

    def send(self, content: str) -> None:
        headers = {"Content-Type": "text/plain; charset=utf-8", "Title": "privilege-broker"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        _request(self._url, lambda: content.encode("utf-8"), headers)


class AppriseNotifier(_WebhookNotifier):
    """Post plain text to a saved configuration of an Apprise API server.

    The broker sends no destination and no tag: the configuration and the URL of the operator select them.
    """

    backend = "apprise"

    def __init__(self, webhook_url: str, login: str | None = None) -> None:
        super().__init__(webhook_url)
        self._login = login

    def send(self, content: str) -> None:
        payload = {"title": "privilege-broker", "body": content, "type": "info", "format": "text"}
        headers = {"Content-Type": "application/json"}
        if self._login:
            headers["Authorization"] = "Basic " + base64.b64encode(self._login.encode("utf-8")).decode("ascii")
        _request(self._url, lambda: json.dumps(payload).encode("utf-8"), headers)

"""mTLS HTTP client for the approval broker, with explicit configuration only.

The client never reads deployment state from the environment: the broker URL,
the trust root and the client certificate pair are constructor arguments, so a
missing value fails closed instead of silently dialling a built-in address.
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from ..core.canonical import unique_names
from ..core.redirects import RejectRedirects
from ..core.version import COMPONENTS, version_headers

#: Statuses that say "later", not "no": rate limiting and an unavailable
#: upstream behind the broker's TLS front end.
_RETRYABLE_STATUSES: frozenset[int] = frozenset({429, 502, 503, 504})

#: Upper bound on a response body the client reads; anything larger is refused.
_MAX_BODY_BYTES = 1024 * 1024

#: Error detail kept in exceptions; the broker's own message, truncated.
_DETAIL_LIMIT = 1024

#: Bytes read from an error body. A refusal that names 20 fields is longer than
#: the detail, and its code must still be readable.
_MAX_ERROR_BYTES = 16 * 1024

_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")


class BrokerUnavailable(RuntimeError):
    """The broker was not reached, or asked the caller to come back later.

    A network or timeout failure, or HTTP 429, 502, 503 or 504. The same call
    may be repeated later. ``status`` is ``None`` without a complete HTTP
    answer, which includes a truncated body after HTTP 200. ``code`` is the
    same as in ``BrokerHTTPError``.
    """

    def __init__(self, message: str, status: int | None = None, code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class BrokerHTTPError(RuntimeError):
    """The broker refused the call with any other HTTP status.

    ``code`` is the reason from the broker, or ``None`` when the answer has no
    usable code. It can be a code that this release does not know; decide from
    ``status`` then.
    """

    def __init__(self, status: int | None, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class BrokerClientConfig:
    """Explicit broker endpoint and mTLS trust material.

    No field carries a deployment default: the caller (bridge, worker or a
    deployment adapter) supplies every value.
    """

    #: ``https://`` URL of the broker's TLS front end.
    broker_url: str
    #: Path to the PEM client certificate presented to the broker.
    cert_path: str
    #: Path to the PEM private key matching ``cert_path``.
    key_path: str
    #: Optional path to the PEM CA bundle that signed the broker's certificate.
    ca_path: str | None = None
    #: Per-request timeout in seconds.
    timeout: float = 15.0
    #: ``worker`` or ``bridge``: the client then reports the version of this package.
    component: str | None = None
    #: Version of the MCP server that the bridge acts for; sent only with ``component``.
    mcp_server_version: str | None = None

    def __post_init__(self) -> None:
        if not self.broker_url.startswith("https://"):
            raise ValueError("broker_url must be an https:// URL")
        if not self.cert_path or not self.key_path:
            raise ValueError("mTLS client certificate and key paths are required")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")
        if self.component is not None and self.component not in COMPONENTS:
            raise ValueError(f"component must be one of {sorted(COMPONENTS)}")


def _truncate(text: str, limit: int = _DETAIL_LIMIT) -> str:
    return text if len(text) <= limit else text[:limit] + "..."


def _refusal_code(raw: bytes) -> str | None:
    try:
        body = json.loads(raw, object_pairs_hook=unique_names)
    except (ValueError, RecursionError):
        return None
    code = body.get("code") if isinstance(body, dict) else None
    return code if isinstance(code, str) and _CODE.fullmatch(code) else None


class BrokerClient:
    """mTLS HTTP client for the PVE approval broker.

    Failures are classified so callers can distinguish a transient
    ``BrokerUnavailable`` (retry later) from a final ``BrokerHTTPError``.
    """

    def __init__(
        self,
        config: BrokerClientConfig,
        *,
        ssl_context: ssl.SSLContext | None = None,
        opener: Any = None,
    ) -> None:
        self._config = config
        if ssl_context is None:
            ssl_context = ssl.create_default_context(cafile=config.ca_path or None)
            ssl_context.load_cert_chain(config.cert_path, config.key_path)
            ssl_context.check_hostname = True
        self._context = ssl_context
        if opener is None:
            # ProxyHandler({}) disables environment proxies: the mTLS channel
            # must reach the broker directly.
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                RejectRedirects(),
                urllib.request.HTTPSHandler(context=ssl_context),
            )
        self._opener = opener
        self._broker_url = config.broker_url.rstrip("/")
        self._version_headers = (
            version_headers(config.component, config.mcp_server_version) if config.component else {}
        )

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        idempotency_key: str | None = None,
        timeout: float | None = None,
        report_expected: bool = False,
    ) -> dict[str, Any]:
        """Send one JSON request and return the decoded object.

        ``idempotency_key`` is one UUID for a create call and its repetition.
        ``timeout`` can only make the configured timeout shorter.
        ``report_expected`` says with a certificate request that the caller
        will report the result.

        Raises ``BrokerUnavailable`` for transient failures, ``BrokerHTTPError``
        for final HTTP refusals and ``RuntimeError`` for unusable bodies.
        """
        if not path.startswith("/"):
            raise ValueError("path must start with '/'")
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = dict(self._version_headers)
        if body:
            headers["Content-Type"] = "application/json"
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        if report_expected:
            headers["Execution-Report"] = "expected"
        request = urllib.request.Request(f"{self._broker_url}{path}", method=method, data=body, headers=headers)
        limit = self._config.timeout if timeout is None else min(self._config.timeout, timeout)
        try:
            with self._opener.open(request, timeout=limit) as response:
                expected_length = None
                declared_length = response.headers.get("Content-Length")
                # Match the transport's chunked framing decision. A bounded
                # read alone does not detect EOF in a fixed-length response.
                chunked = response.headers.get("Transfer-Encoding", "").lower() == "chunked"
                if declared_length is not None and not chunked:
                    try:
                        expected_length = int(declared_length)
                    except ValueError as exc:
                        raise RuntimeError("broker response length is invalid") from exc
                    if expected_length < 0:
                        raise RuntimeError("broker response length is invalid")
                    if expected_length > _MAX_BODY_BYTES:
                        raise RuntimeError("broker response too large")
                raw = response.read(_MAX_BODY_BYTES + 1)
                if expected_length is not None and len(raw) < expected_length:
                    raise BrokerUnavailable("broker unavailable: incomplete response body")
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read(_MAX_ERROR_BYTES)
            except (OSError, http.client.HTTPException):
                # The status is authoritative even when its detail stream is
                # truncated or malformed; do not reclassify a final refusal.
                raw = b""
            finally:
                exc.close()
            detail = raw[: _DETAIL_LIMIT + 1].decode("utf-8", errors="replace")
            code = _refusal_code(raw)
            message = f"broker HTTP {exc.status}: {_truncate(detail)}"
            if exc.status in _RETRYABLE_STATUSES:
                raise BrokerUnavailable(message, exc.status, code) from exc
            raise BrokerHTTPError(exc.status, message, code) from exc
        except (urllib.error.URLError, TimeoutError, OSError, http.client.IncompleteRead) as exc:
            raise BrokerUnavailable(f"broker unavailable: {type(exc).__name__}") from exc
        except http.client.HTTPException as exc:
            raise RuntimeError("broker HTTP response is unusable") from exc
        if len(raw) > _MAX_BODY_BYTES:
            raise RuntimeError("broker response too large")
        try:
            result = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            # Includes UTF-8/JSON syntax failures and decoder limits such as
            # Python's integer-conversion guard, not just JSONDecodeError.
            raise RuntimeError("broker returned unusable JSON") from exc
        # A body that is not a JSON object carries no usable answer.
        return result if isinstance(result, dict) else {}

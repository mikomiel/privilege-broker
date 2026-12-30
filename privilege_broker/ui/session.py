"""Shared parts of the operator routes: the session, its cookie, the origin check and passkey options."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Sequence
from typing import Any

from fastapi import Request, Response
from webauthn import generate_authentication_options
from webauthn.helpers import options_to_json
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from ..core.canonical import b64decode
from ..core.codes import Code
from ..core.passkeys import ACTIVE_SESSIONS, BrokerPasskey, PasskeyStore
from ..core.refusals import Refusal

NO_STORE_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class OperatorSessions:
    """Reads the session of a request.

    A session gives no authority: each decision that gives authority needs a passkey. A session
    alone can withdraw an approval, because this only takes authority away.
    """

    def __init__(self, store: PasskeyStore, origin: str) -> None:
        self._store = store
        self._origin = origin
        self._secure = origin.startswith("https://")
        self.cookie_name = "__Host-broker_session" if self._secure else "broker_session"

    def require_origin(self, request: Request) -> None:
        """Refuse a browser decision that another site could have sent."""
        if request.headers.getlist("origin") != [self._origin]:
            raise Refusal(403, Code.ACCESS_DENIED, "valid origin header is required")

    def current(self, request: Request) -> dict[str, Any] | None:
        """Return the session if its deadline, its passkey and its admin permit it."""
        raw_token = request.cookies.get(self.cookie_name)
        if not raw_token:
            return None
        with self._store.lock:
            row = self._store.connection.execute(
                f"{ACTIVE_SESSIONS} WHERE s.token_hash = ? AND s.expires_at > ?",
                (hash_token(raw_token), int(time.time())),
            ).fetchone()
        return dict(row) if row is not None else None

    def require(self, request: Request) -> dict[str, Any]:
        session = self.current(request)
        if session is None:
            raise Refusal(401, Code.AUTHENTICATION_REQUIRED, "operator authentication required")
        return session

    def set_cookie(self, response: Response, token: str, max_age: int) -> None:
        response.set_cookie(
            key=self.cookie_name,
            value=token,
            max_age=max_age,
            path="/",
            secure=self._secure,
            httponly=True,
            samesite="strict",
        )

    def delete_cookie(self, response: Response) -> None:
        response.delete_cookie(
            key=self.cookie_name, path="/", secure=self._secure, httponly=True, samesite="strict"
        )


def passkey_options(
    rp_id: str, challenge: bytes, passkeys: Sequence[BrokerPasskey], *, lifetime_seconds: int
) -> dict[str, Any]:
    """Return the WebAuthn options that permit only *passkeys* and require user verification.

    *lifetime_seconds* is the lifetime of the challenge. The browser gets it as the timeout.
    """
    options = generate_authentication_options(
        rp_id=rp_id,
        challenge=challenge,
        allow_credentials=[PublicKeyCredentialDescriptor(id=b64decode(key.credential_id)) for key in passkeys],
        user_verification=UserVerificationRequirement.REQUIRED,
        timeout=lifetime_seconds * 1000,
    )
    return json.loads(options_to_json(options))

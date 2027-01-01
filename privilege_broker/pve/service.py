#!/usr/bin/env python3
"""Broker-facing FastAPI service for PVE SSH certificate gate.

Separates browser/WebAuthn approval endpoints from mTLS-only client
request/certificate-fetch endpoints.  Uses the injectable
``MtlsIdentityExtractor`` protocol and rejects every
request by default unless a verified mTLS context is supplied.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import sqlite3
import time
import uuid
from collections.abc import Sequence
from contextlib import asynccontextmanager, contextmanager, nullcontext, suppress
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    SSHCertificate,
    load_ssh_public_identity,
)

try:
    from fastapi import BackgroundTasks, Depends, FastAPI, Header, Query, Request
    from fastapi.responses import HTMLResponse, Response
    from pydantic import BaseModel, ConfigDict, Field
    from slowapi import Limiter
    from slowapi.middleware import SlowAPIASGIMiddleware
    from webauthn import (
        generate_authentication_options,
        generate_registration_options,
        verify_authentication_response,
        verify_registration_response,
    )
    from webauthn.helpers import options_to_json, parse_attestation_object
    from webauthn.helpers.exceptions import WebAuthnException
    from webauthn.helpers.structs import (
        AuthenticatorSelectionCriteria,
        PublicKeyCredentialDescriptor,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )
except ModuleNotFoundError as exc:
    raise ModuleNotFoundError(
        f"the approval service needs the server extra ({exc.name} is missing); "
        "see 'Approval service' in docs/configuration.md for the install command",
        name=exc.name,
    ) from exc

from ..core import monitoring
from ..core.admins import revision
from ..core.algorithms import ADDED_PASSKEY_ALGORITHMS, LEGACY_ALGORITHMS, PASSKEY_ALGORITHMS, check_new_key
from ..core.audit import MINIMUM_RETENTION_SECONDS, append_event, list_events
from ..core.audit import retention_job as audit_retention_job
from ..core.authenticator_data import check_assertion, check_registration
from ..core.canonical import b64decode, b64encode, sha256
from ..core.ceremony import AssertionVerifier, CeremonyError, Purpose, begin, decision
from ..core.closed import ClosedLayer
from ..core.codes import Code, RefusedError
from ..core.idempotency import IDEMPOTENCY_CONFLICT, idempotency_key
from ..core.identity import (
    MtlsIdentityExtractor,
    RejectingExtractor,
    TrustedProxyMtlsExtractor,
    VerifiedClient,
    extractor_from_json,
)
from ..core.limits import (
    MAX_PENDING_REQUESTS_PER_IDENTITY,
    PendingLimitError,
    agent_limit,
    bind_identity,
    client_address_key,
    has_identity,
    identity_key,
    refusal,
)
from ..core.maintenance import Job, Maintenance
from ..core.metrics import metrics_reply
from ..core.migrations import migrate
from ..core.outcomes import open_cases_job
from ..core.passkeys import (
    CHALLENGE_TTL_SECONDS,
    BrokerPasskey,
    PasskeyStore,
    RegistrationResult,
    RegistrationVerifier,
)
from ..core.pickup import (
    DEFAULT_APPROVAL_HOLD_SECONDS,
    HELD_TEXT,
    MAX_APPROVAL_HOLD_SECONDS,
    PVE_EFFECTIVE_STATUS_SQL,
    PVE_NOT_PICKED_UP_SQL,
    PVE_PULL_PICKUP_WINDOW_SECONDS,
    agent_pickup_view,
    approval_held,
    hold_end,
    hold_summary,
    pickup_view,
    poll_after_seconds,
    pve_execution_state,
    pve_is_pull,
    pve_picked_up,
    pve_pickup_deadline,
    pve_row_expired,
)
from ..core.private_file import read_private_file
from ..core.refusals import Refusal, install_refusal_format
from ..core.registrations import (
    BOOTSTRAP_CLOSED,
    RegistrationKey,
    RegistrationPurpose,
    accept_registration,
    begin_registration,
    complete_bootstrap,
    expiry_job,
    open_bootstrap,
)
from ..core.replies import HttpReplies, ReplyCounterLayer
from ..core.request_body import JsonObject, _check_json, install_request_body_rules
from ..core.version import COMPONENTS, ComponentVersions
from ..identity_notices import IdentityNotices
from ..notifications import (
    AppriseNotifier,
    DiscordNotifier,
    Notifier,
    NtfyNotifier,
    approval_message,
    describe_error,
    read_login_file,
    read_token_file,
    uses_plain_text,
)
from ..ui.admin import install_admin_ui
from ..ui.labels import PveDisplayLabels, load_pve_labels
from ..ui.operator import (
    APPROVAL_HTML_TEMPLATE,
    DEFAULT_OPERATOR_SESSION_TTL_SECONDS,
    MAX_OPERATOR_SESSION_TTL_SECONDS,
    MIN_OPERATOR_SESSION_TTL_SECONDS,
    install_operator_ui,
    validate_session_ttl,
)
from ..ui.pages import html_page
from ..ui.view_models import build_pve_approval_view, html_json_attribute, pve_severity
from ..unifi import (
    GRANT_TTL as UNIFI_GRANT_TTL,
)
from ..unifi import (
    OPERATOR_TOKEN_MIN_LENGTH,
    UniFiPolicy,
    install_unifi_routes,
    load_unifi_policy,
    request_expiry_job,
    retention_job,
    unknown_outcome_job,
)
from ..unifi import (
    REQUEST_TTL as UNIFI_REQUEST_TTL,
)
from .authorization import (
    CanonicalRequest,
    CapabilityProfile,
    CertificateCommandBuilder,
    CertificatePolicy,
    LeaseFactory,
    LeaseSigner,
    Policy,
    PolicyError,
    load_policy,
    normalize_public_key,
)
from .authorization import create_request as broker_create_request
from .common import is_excluded_action
from .environment import https_origin
from .executor import PROPOSAL_SCHEMA
from .pull import claim_counter, install_pull_routes, result_counter
from .results import CONFLICT_TEXT, ExecutionReport, record_result

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BROKER_GRANT_TTL_SECONDS = 300  # 5 minutes

_EXPIRY_BATCH_SIZE = 100
#: The rows for which ``pve_row_expired`` is true. Each part has its partial index. The first comparison is for
#: the index, and the second one has the last second of each mode.
_EXPIRED_SQL = f"""
    SELECT request_id, status, expires_at FROM broker_requests
    WHERE status = 'pending' AND expires_at <= :now AND expires_at < :now + (execution_mode IS 'pull')
    UNION ALL
    SELECT request_id, status, expires_at FROM broker_requests
    WHERE status = 'approved' AND {PVE_NOT_PICKED_UP_SQL}
      AND expires_at <= :now AND expires_at < :now + (execution_mode IS 'pull')
    LIMIT :batch
"""

#: The worker sends its report until 86400 seconds after the first deadline of the request, which is never after
#: ``expires_at``. The other hour is for a clock difference, and for the lease and the certificate, which can end
#: some minutes after ``expires_at``.
_REPORT_WAIT_SECONDS = 90_000
#: The announced reports that are missing. The partial index has only these and those that can still arrive.
_MISSING_REPORT_SQL = """
    SELECT request_id, 'no report ' || :wait || ' seconds after the deadline at ' || expires_at AS summary
    FROM broker_requests
    WHERE report_expected = 1 AND result_state IS NULL AND outcome_unknown_at IS NULL AND expires_at <= :now - :wait
    LIMIT :batch
"""

#: The claims of an executor whose grant ended without a result. The partial index has only these, the active
#: grants and the uncertain results.
_MISSING_RESULT_SQL = """
    SELECT request_id, 'no result when the grant ended at ' || grant_expires_at AS summary
    FROM broker_requests
    WHERE execution_mode = 'pull' AND claimed_at IS NOT NULL AND outcome_unknown_at IS NULL
      AND result_state IS NULL AND grant_expires_at <= :now
    LIMIT :batch
"""

#: No setting permits the deletion of a younger request. A worker sends its report until 86400 seconds after the
#: deadline, and a client must not repeat an idempotency key more than one hour after the first call.
MINIMUM_REQUEST_RETENTION_SECONDS = 2 * 24 * 60 * 60
#: The part of the setting name that differs, and the smallest value.
_RETENTION_MINIMUMS = {"request": MINIMUM_REQUEST_RETENTION_SECONDS, "audit": MINIMUM_RETENTION_SECONDS}
_RETENTION_BATCH_SIZE = 100
#: The old requests that nothing needs. No request ends before it was created, so the index of the creation time
#: finds them. An announced report or the result of a claim that is missing keeps its request: it can still arrive,
#: or it becomes a case.
_PRUNE_SQL = f"""
    SELECT request_id FROM broker_requests
    WHERE (created_at IS NULL OR created_at <= :cutoff) AND expires_at <= :cutoff
      AND (status IN ('denied', 'cancelled', 'expired') OR (status = 'approved' AND NOT {PVE_NOT_PICKED_UP_SQL}))
      AND (
        outcome_checked_at IS NOT NULL
        OR (
          outcome_unknown_at IS NULL
          AND ((report_expected IS NOT 1 AND claimed_at IS NULL) OR result_state IS NOT NULL)
        )
      )
    LIMIT :batch
"""

#: One page of the requests of one client, newest first, after the cursor. The first page uses the greatest integer.
#: The index has each term, so a page reads no older row. With a status, it reads older rows of the same client until
#: the page is full. A row without a creation time is never in a page.
_LIST_TEMPLATE = """
    SELECT created_at, request_id FROM broker_requests
    WHERE mtls_identity = :identity AND observed_source_ip = :source
      AND (created_at, request_id) < (:created_at, :request_id){status}
    ORDER BY created_at DESC, request_id DESC LIMIT :rows
"""
_LIST_SQL = _LIST_TEMPLATE.format(status="")
_LIST_EFFECTIVE_SQL = PVE_EFFECTIVE_STATUS_SQL.replace("?", ":now")
#: By the status that the requester reads: expiry applied, and ``pending`` during a hold.
_LIST_BY_STATUS_SQL = _LIST_TEMPLATE.format(
    status=f"""
      AND CASE WHEN {_LIST_EFFECTIVE_SQL} = 'approved' AND {PVE_NOT_PICKED_UP_SQL} AND :now < hold_until
          THEN 'pending' ELSE {_LIST_EFFECTIVE_SQL} END = :status"""
)
_LIST_START = (2**63 - 1, "")

#: Approval lifecycle states stored in ``broker_requests.status``. The
#: agent-facing status view passes these through unchanged so existing
#: pollers keep their wire values; any other stored value fails closed.
APPROVAL_STATES: frozenset[str] = frozenset({"pending", "approved", "denied", "expired", "cancelled"})

#: Execution-outcome vocabulary of the agent-facing status contract. Approval,
#: lease fetch and certificate issuance are never an outcome. After the
#: certificate, the state is ``awaiting_report`` or what the worker reported,
#: which is a claim and not proof. A request that an executor claimed is
#: ``claimed`` until its grant ends. PVE does not use ``executing``, because the
#: broker does not see the start.
EXECUTION_STATES: frozenset[str] = frozenset(
    {"not_executed", "claimed", "awaiting_report", "executing", "succeeded", "failed", "refused", "uncertain"}
)

#: A worker sends ``expected`` with its certificate request when it will report the result.
EXECUTION_REPORT_HEADER = "Execution-Report"

# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------


class CreateBrokerRequest(BaseModel):
    """Canonical broker request body — mTLS-provided fields override body."""

    action: str
    ct_id: int = Field(strict=True)
    reason: str = Field(max_length=500)
    requester: str = Field(min_length=1, max_length=100)
    ssh_public_key: str | None = None
    self_reported_hostname: str = Field(default="", max_length=255)


class ListQuery(BaseModel):
    """The query of the request list. The cursor is the creation time and the ID of the last request of a page."""

    model_config = ConfigDict(extra="forbid")
    limit: int = Field(default=20, ge=1, le=100)
    status: Literal["pending", "approved", "denied", "expired"] | None = None
    cursor: str | None = Field(
        default=None, pattern=r"^[0-9]{1,15}\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )


class CertificateRequest(BaseModel):
    """Other fields, such as a "serial", are ignored: the broker assigns the serial."""

    ssh_public_key: str = ""


class CompleteAssertion(BaseModel):
    credential: JsonObject


class BeginEnrollment(BaseModel):
    operator: str = Field(min_length=1, max_length=100)


class CompleteRegistration(BaseModel):
    credential: JsonObject


class LinkToken(BaseModel):
    """The token of a registration link. Every text is accepted here, so that each wrong one gets the same refusal."""

    token: str = Field(repr=False)


class CompleteLinkRegistration(LinkToken):
    credential: JsonObject


# ---------------------------------------------------------------------------
# WebAuthn verifier protocols
# ---------------------------------------------------------------------------


def _own_page(credential: dict[str, Any]) -> bool:
    """Return whether no other origin embedded the page.

    The ``webauthn`` package checks the origin, but not these two fields.
    """
    client_data = json.loads(b64decode(credential["response"]["clientDataJSON"]))
    return client_data.get("crossOrigin", False) is False and "topOrigin" not in client_data


class WebAuthnAssertionVerifier:
    """Real WebAuthn assertion verifier using the webauthn package."""

    def __init__(self, rp_id: str, origin: str) -> None:
        self._rp_id = rp_id
        self._origin = origin

    def verify(self, credential: dict[str, Any], challenge: bytes, passkey: BrokerPasskey) -> tuple[str, int]:
        try:
            check_assertion(credential)
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                credential_public_key=passkey.public_key,
                credential_current_sign_count=passkey.sign_count,
                require_user_verification=True,
            )
        except (ValueError, WebAuthnException):
            raise ValueError("passkey assertion verification failed") from None
        if not _own_page(credential):
            raise ValueError("passkey assertion verification failed")
        return passkey.operator, verified.new_sign_count


#: The person cannot change the algorithm, so the text names only what helps. The log has the reason.
UNSUPPORTED_AUTHENTICATOR = "this authenticator cannot be used; use another authenticator"


def _new_public_key(credential: dict[str, Any]) -> bytes:
    """Return the public key that the browser sent, before anything is verified."""
    try:
        # First, because the package decodes the data without a limit.
        check_registration(credential)
        attestation = parse_attestation_object(b64decode(credential["response"]["attestationObject"]))
        return attestation.auth_data.attested_credential_data.credential_public_key
    except Exception:
        # The package raises many types for data that is not valid.
        raise ValueError("passkey registration verification failed") from None


class WebAuthnRegistrationVerifier:
    """Real WebAuthn registration verifier using the webauthn package."""

    def __init__(self, rp_id: str, origin: str) -> None:
        self._rp_id = rp_id
        self._origin = origin

    def verify(
        self, credential: dict[str, Any], challenge: bytes, algorithms: Sequence[int] = PASSKEY_ALGORITHMS
    ) -> RegistrationResult:
        public_key = _new_public_key(credential)
        try:
            check_new_key(public_key, algorithms)
        except ValueError as exc:
            _LOG.warning("passkey registration refused: %s", exc)
            raise RefusedError(UNSUPPORTED_AUTHENTICATOR, Code.PASSKEY_REFUSED) from None
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                require_user_verification=True,
                supported_pub_key_algs=list(algorithms),
            )
        except (ValueError, WebAuthnException):
            raise ValueError("passkey registration verification failed") from None
        if not _own_page(credential):
            raise ValueError("passkey registration verification failed")
        return RegistrationResult(
            b64encode(verified.credential_id),
            verified.credential_public_key,
            verified.sign_count,
        )


# ---------------------------------------------------------------------------
# SSH certificate signer — runs ssh-keygen (shell=False)
# ---------------------------------------------------------------------------


class CaCertificateSigner:
    """Signs SSH certificates via ``ssh-keygen -s`` (no shell).

    The CA private key is never read by Python — only the *path* is passed
    to the ``ssh-keygen`` child process.  Temp files are cleaned up after
    each signing operation.
    """

    def __init__(self, ca_key_path: str, builder: CertificateCommandBuilder) -> None:
        self._ca_key_path = ca_key_path
        self._builder = builder

    def check_key(self) -> str:
        """Return a readiness code for the CA key. ``ssh-keygen -y`` loads the key and signs nothing."""
        import os
        import subprocess

        if not os.path.isfile(self._ca_key_path):
            return "missing"
        try:
            result = subprocess.run(
                ["ssh-keygen", "-y", "-P", "", "-f", self._ca_key_path],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
        except (OSError, subprocess.TimeoutExpired):
            return "unusable"
        return monitoring.OK if result.returncode == 0 else "unusable"

    def sign(self, public_key_pem: str, serial: str) -> str:
        """Sign *public_key_pem* with the CA key and return the SSH certificate.

        The certificate is returned only when it holds exactly that key.

        Raises ``ValueError`` for invalid inputs and ``RuntimeError`` for
        CA-key or ``ssh-keygen`` failures.
        """
        import os
        import subprocess
        import tempfile

        if not os.path.isfile(self._ca_key_path):
            raise RuntimeError(f"CA key not found: {self._ca_key_path}")

        public_key = normalize_public_key(public_key_pem)

        with tempfile.NamedTemporaryFile(mode="w", delete=False) as tmp:
            tmp.write(public_key)
            tmp.write("\n")
            pubkey_path = tmp.name

        try:
            os.chmod(pubkey_path, 0o600)
            argv = self._builder.build_argv(self._ca_key_path, pubkey_path, serial)

            result = subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                text=True,
                timeout=30,
            )

            if result.returncode != 0:
                stderr = result.stderr.strip() or "unknown error"
                raise RuntimeError(f"ssh-keygen signing failed: {stderr}")

            cert_path = pubkey_path + "-cert.pub"
            if not os.path.isfile(cert_path):
                raise RuntimeError("ssh-keygen did not produce a certificate file")

            with open(cert_path, encoding="ascii") as f:
                certificate = f.read().strip()
        finally:
            _safe_unlink(pubkey_path)
            _safe_unlink(pubkey_path + "-cert.pub")

        if _certified_public_key(certificate) != public_key:
            raise RuntimeError("issued certificate does not hold the approved public key")
        return certificate


def _certified_public_key(certificate: str) -> str:
    """Return the normalized public key inside an OpenSSH certificate."""
    try:
        identity = load_ssh_public_identity(certificate.encode("ascii"))
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise RuntimeError("issued certificate cannot be parsed") from exc
    if not isinstance(identity, SSHCertificate):
        raise RuntimeError("ssh-keygen output is not a certificate")  # noqa: TRY004
    return identity.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")


def _safe_unlink(path: str) -> None:
    import os

    try:
        os.unlink(path)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Broker Store — SQLite persistence with atomic transitions
# ---------------------------------------------------------------------------


def _request_key(public_key: str) -> str:
    """Return the normalized SSH key of a caller, or refuse it."""
    try:
        return normalize_public_key(public_key)
    except ValueError as exc:
        raise RefusedError(str(exc), Code.INVALID_REQUEST) from exc


def _strict_proposal_json(value: dict[str, Any], detail: str) -> str:
    """Serialize *value* strictly so NaN, Infinity and lone surrogates fail closed."""
    try:
        _check_json(value)
        return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True, allow_nan=False)
    except (ValueError, TypeError, RecursionError) as exc:
        raise RefusedError(detail, Code.INVALID_REQUEST) from exc


def _canonical_document(
    canonical: CanonicalRequest, *, execution_mode: str = "ssh", arguments_digest: str | None = None
) -> tuple[str, str]:
    """Return canonical JSON and SHA-256 digest; pull mode binds ``arguments_digest`` without altering SSH."""
    if execution_mode == "pull":
        payload = canonical.to_payload() | {"execution_mode": "pull", "arguments_digest": arguments_digest}
        text = _strict_proposal_json(payload, "request cannot be represented as strict JSON")
        return text, sha256(text.encode("ascii"))
    return canonical.canonical(), canonical.digest()


#: The input of a create call that must be the same when a client repeats it.
_CREATE_INPUT = (
    "action",
    "ct_id",
    "reason",
    "requester",
    "self_reported_hostname",
    "ssh_public_key",
    "observed_source_ip",
)


def _policy_refusal(action: str, ct_id: int, policy: Policy) -> RefusedError | None:
    if is_excluded_action(action):
        return RefusedError(f"action '{action}' is excluded", Code.POLICY_REFUSED)
    if not policy.allows(action, ct_id):
        return RefusedError(
            f"action '{action}' on CT {ct_id} is not permitted by the operate policy", Code.POLICY_REFUSED
        )
    return None


class BrokerStore(PasskeyStore):
    """Persists the broker request lifecycle next to passkeys and audit.

    All state transitions go through the store, which holds an internal
    thread-safe SQLite connection.  Callers should use one store instance
    per process.
    """

    @contextmanager
    def _decision(self, request_id: str, now: int | None):
        """Run one request decision in a write transaction."""
        with self._stored_expiry(request_id, now), self.transaction():
            yield

    @contextmanager
    def _stored_expiry(self, request_id: str, now: int | None):
        """Store the expiry of a request also when its decision is refused.

        A refusal rolls back everything, also an expiry that the decision
        found. The expiry is then stored on its own, so that a clock that moves
        back cannot make the request usable again.
        """
        with self._lock:
            try:
                yield
            except ValueError:
                with suppress(ValueError):
                    self.get_broker_request(request_id, now)
                raise

    # -- Broker request lifecycle ------------------------------------------

    def create_broker_request(
        self,
        action: str,
        ct_id: int,
        reason: str,
        requester: str,
        self_reported_hostname: str,
        client: VerifiedClient,
        ssh_public_key: str,
        *,
        policy: Policy,
        now: int | None = None,
    ) -> tuple[CanonicalRequest, str, int]:
        """Create a broker request with validated fields.

        Restricts to the (action, container) pairs *policy* grants.

        Returns:
            (canonical_request, request_id, expires_at).
        """
        row, _ = self.submit_broker_request(
            action, ct_id, reason, requester, self_reported_hostname, client, ssh_public_key, policy=policy, now=now
        )
        return self._reconstruct_canonical(row), row["request_id"], row["expires_at"]

    def submit_broker_request(
        self,
        action: str,
        ct_id: int,
        reason: str,
        requester: str,
        self_reported_hostname: str,
        client: VerifiedClient,
        ssh_public_key: str | None = None,
        *,
        policy: Policy,
        execution_mode: str = "ssh",
        key: str | None = None,
        now: int | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Create a request, or find the one that *client* created with the same *key*.

        Returns the row as :meth:`get_broker_request` does, and whether it is new.
        A request that was found keeps its deadline. It is also found when the
        policy or the number of pending requests does not permit a new one.
        """
        if execution_mode not in ("ssh", "pull"):
            raise RefusedError("execution_mode must be 'ssh' or 'pull'", Code.INVALID_REQUEST)
        refusal = _policy_refusal(action, ct_id, policy)
        if refusal is not None and key is None:
            raise refusal

        normalized_reason = reason.strip()
        if not 1 <= len(normalized_reason) <= 500:
            raise RefusedError("reason must contain 1 to 500 characters", Code.INVALID_REQUEST)
        normalized_requester = requester.strip()
        if not 1 <= len(normalized_requester) <= 100:
            raise RefusedError("requester must contain 1 to 100 characters", Code.INVALID_REQUEST)

        now = now or int(time.time())
        proposal_json: str | None = None
        arguments_digest: str | None = None
        if execution_mode == "pull":
            if ssh_public_key is not None:
                raise RefusedError("ssh_public_key is not accepted in pull mode", Code.INVALID_REQUEST)
            proposal = {
                "schema": PROPOSAL_SCHEMA,
                "action": action,
                "target_kind": "ct",
                "target_id": ct_id,
                "params": {},
            }
            proposal_json = _strict_proposal_json(proposal, "proposal cannot be represented as strict JSON")
            arguments_digest = sha256(proposal_json.encode("ascii"))
            canonical = CanonicalRequest(
                action=action,
                ct_id=ct_id,
                reason=normalized_reason,
                requester=normalized_requester,
                observed_source_ip=client.source_ip,
                mtls_identity=client.identity,
                request_nonce=str(uuid.uuid4()),
                ssh_public_key="",
                ssh_fingerprint="",
                self_reported_hostname=self_reported_hostname.strip(),
            )
            canonical_str, request_digest = _canonical_document(
                canonical, execution_mode="pull", arguments_digest=arguments_digest
            )
        else:
            if ssh_public_key is None:
                raise RefusedError("ssh_public_key is required", Code.INVALID_REQUEST)
            ssh_public_key = _request_key(ssh_public_key)
            canonical = broker_create_request(
                action=action,
                ct_id=ct_id,
                reason=normalized_reason,
                requester=normalized_requester,
                observed_source_ip=client.source_ip,
                mtls_identity=client.identity,
                ssh_public_key=ssh_public_key,
                self_reported_hostname=self_reported_hostname.strip(),
            )
            canonical_str, request_digest = _canonical_document(canonical)
        request_id = str(uuid.uuid4())
        expires_at = now + BROKER_GRANT_TTL_SECONDS

        with self.transaction():
            if key is not None:
                first = self._connection.execute(
                    "SELECT * FROM broker_requests WHERE mtls_identity = ? AND idempotency_key = ?",
                    (client.identity, key),
                ).fetchone()
                if first is not None:
                    mode_diff = (first["execution_mode"] or "ssh") != execution_mode
                    if (
                        mode_diff
                        or first["arguments_digest"] != arguments_digest
                        or any(first[name] != getattr(canonical, name) for name in _CREATE_INPUT)
                    ):
                        raise RefusedError(IDEMPOTENCY_CONFLICT, Code.IDEMPOTENCY_CONFLICT)
                    return self.get_broker_request(first["request_id"], now), False
                if refusal is not None:
                    raise refusal
            pending = self._connection.execute(
                """SELECT COUNT(*) FROM broker_requests
                WHERE status = 'pending' AND expires_at >= ? + (execution_mode IS 'pull') AND mtls_identity = ?""",
                (now, client.identity),
            ).fetchone()[0]
            if pending >= MAX_PENDING_REQUESTS_PER_IDENTITY:
                raise PendingLimitError
            self._connection.execute(
                """INSERT INTO broker_requests (
                    request_id, action, ct_id, reason, requester,
                    self_reported_hostname, mtls_identity, observed_source_ip,
                    ssh_public_key, ssh_fingerprint, request_nonce,
                    canonical, digest, status, expires_at,
                    approved_by, lease_id, lease_json, certificate_fetched, created_at,
                    idempotency_key, execution_mode, target_kind, target_id,
                    proposal_json, arguments_digest
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, NULL, NULL, NULL, 0, ?, ?,
                    ?, ?, ?, ?, ?)""",
                (
                    request_id,
                    canonical.action,
                    canonical.ct_id,
                    canonical.reason,
                    canonical.requester,
                    canonical.self_reported_hostname,
                    canonical.mtls_identity,
                    canonical.observed_source_ip,
                    canonical.ssh_public_key,
                    canonical.ssh_fingerprint,
                    canonical.request_nonce,
                    canonical_str,
                    request_digest,
                    expires_at,
                    now,
                    key,
                    execution_mode,
                    "ct" if execution_mode == "pull" else None,
                    ct_id if execution_mode == "pull" else None,
                    proposal_json,
                    arguments_digest,
                ),
            )
            binding = (
                f"arguments digest {arguments_digest}"
                if execution_mode == "pull"
                else f"fingerprint {canonical.ssh_fingerprint}"
            )
            append_event(
                self,
                request_id,
                "request_created",
                f"{action} on CT{ct_id} by {client.identity} {binding}",
                now,
            )
            return self.get_broker_request(request_id, now), True

    def get_broker_request(self, request_id: str, now: int | None = None) -> dict[str, Any]:
        """Return the full broker request row as a dict, with its ``pickup_state``.

        A pending request, or an approved one that nobody picked up,
        becomes ``expired`` once read past its deadline. Without this
        nothing ever reached a terminal state, and the worker polled dead
        requests until it exhausted its status rate limit.

        Raises ``ValueError`` if not found.
        """
        with self._lock:
            now = now if now is not None else int(time.time())
            row = self._connection.execute(
                "SELECT * FROM broker_requests WHERE request_id = ?",
                (request_id,),
            ).fetchone()
            if row is None:
                raise RefusedError("request not found", Code.REQUEST_NOT_FOUND)
            request = dict(row)
            if pve_row_expired(request, now):
                with nullcontext() if self._connection.in_transaction else self.transaction():
                    expired = self._expire(request_id, request["status"], request["expires_at"], now)
                if not expired:
                    # Another process changed the request after the read.
                    return self.get_broker_request(request_id, now)
                request["status"] = "expired"
        picked_up = pve_picked_up(request)
        held = approval_held(request["status"], request["hold_until"], now, picked_up=picked_up)
        return request | pickup_view(request["status"], request["pickup_deadline"], picked_up=picked_up, held=held)

    def list_broker_requests(
        self, client: VerifiedClient, limit: int, cursor: str | None = None, status: str | None = None
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Return one page of the requests that *client* can read, and the cursor of the next page.

        Each row comes from :meth:`get_broker_request`, so it has the same status
        as in a read of that request, and an expiry that this finds is stored.
        A row that another process deletes after the query is left out.
        *status* selects by the status that the requester reads, before the limit.
        """
        created_at, request_id = _LIST_START
        if cursor is not None:
            time_part, request_id = cursor.split(".")
            created_at = int(time_part)
        with self._lock:
            now = int(time.time())
            found = self._connection.execute(
                _LIST_SQL if status is None else _LIST_BY_STATUS_SQL,
                {
                    "identity": client.identity,
                    "source": client.source_ip,
                    "created_at": created_at,
                    "request_id": request_id,
                    "rows": limit + 1,
                    "now": now,
                    "status": status,
                },
            ).fetchall()
            rows = []
            for row in found[:limit]:
                try:
                    rows.append(self.get_broker_request(row["request_id"], now))
                except RefusedError as exc:
                    if exc.code != Code.REQUEST_NOT_FOUND:
                        raise
        if len(found) <= limit:
            return rows, None
        last = found[limit - 1]
        return rows, f"{last['created_at']}.{last['request_id']}"

    def _expire(self, request_id: str, status: str, expires_at: int, now: int) -> bool:
        """Store the expiry and its event, unless the request changed. The caller has a transaction."""
        expired = self._connection.execute(
            "UPDATE broker_requests SET status = 'expired' "
            f"WHERE request_id = ? AND status = ? AND expires_at = ? AND {PVE_NOT_PICKED_UP_SQL}",
            (request_id, status, expires_at),
        )
        if expired.rowcount != 1:
            return False
        summary = f"{status} request expired at {expires_at}"
        if status == "approved":
            append_event(self, request_id, "approval_not_picked_up", summary, now)
        else:
            append_event(self, request_id, "request_expired", summary, now)
        return True

    def expire_requests(self, now: int) -> bool:
        """Store the expiry of one batch of requests. Return True when more can be left.

        This is a job of the maintenance task, so that a request that nobody
        reads also gets its event.
        """
        with self.transaction():
            rows = self._connection.execute(_EXPIRED_SQL, {"now": now, "batch": _EXPIRY_BATCH_SIZE}).fetchall()
            for row in rows:
                self._expire(row["request_id"], row["status"], row["expires_at"], now)
        return len(rows) == _EXPIRY_BATCH_SIZE

    @staticmethod
    def _require_original_client(request: dict[str, Any], client: VerifiedClient) -> None:
        if request["mtls_identity"] != client.identity or request["observed_source_ip"] != client.source_ip:
            raise RefusedError(
                "only the original requester identity and source can access this request", Code.ACCESS_DENIED
            )

    @staticmethod
    def _require_no_hold(request: dict[str, Any]) -> None:
        if request["pickup_state"] == "held":
            raise RefusedError(HELD_TEXT, Code.REQUEST_STATE_CONFLICT)

    @staticmethod
    def _require_ssh(request: dict[str, Any]) -> None:
        """Refuse the lease, certificate and report routes of the worker for a request of another mode."""
        if request["execution_mode"] not in (None, "ssh"):
            raise RefusedError("this request is not for execution through SSH", Code.EXECUTION_MODE_MISMATCH)

    def begin_authentication(self, request_id: str, now: int | None = None) -> tuple[bytes, list[BrokerPasskey]]:
        """Create a WebAuthn authentication challenge for a pending request.

        Returns (challenge, list_of_registered_passkeys).
        """
        with self._decision(request_id, now):
            now = now if now is not None else int(time.time())
            request = self.get_broker_request(request_id, now)
            if request["status"] != "pending":
                raise RefusedError("request is not awaiting approval", Code.REQUEST_STATE_CONFLICT)
            passkeys = self.list_passkeys()
            if not passkeys:
                raise RefusedError("no registered passkeys", Code.NO_PASSKEY)
            _, request_digest = _canonical_document(
                self._reconstruct_canonical(request),
                execution_mode="pull" if pve_is_pull(request) else "ssh",
                arguments_digest=request.get("arguments_digest"),
            )
            _, challenge = begin(
                self,
                Purpose.PVE_APPROVAL,
                request_id,
                request_digest,
                now=now,
                expires_at=now + CHALLENGE_TTL_SECONDS,
            )
            append_event(
                self,
                request_id,
                "approval_challenge_created",
                "WebAuthn assertion requested",
                now,
            )
        return challenge, passkeys

    def ssh_requests_status(self, now: int | None = None) -> str:
        """Probe for live pending or unpicked approved SSH requests within the readiness lock limit."""
        if not self._lock.acquire(timeout=monitoring.LOCK_WAIT_SECONDS):
            return "busy"
        try:
            checked_at = now if now is not None else int(time.time())
            row = self._connection.execute(
                "SELECT 1 FROM broker_requests "
                "WHERE (execution_mode IS NULL OR execution_mode = 'ssh') "
                "AND status IN ('pending', 'approved') "
                "AND COALESCE(certificate_fetched, 0) = 0 "
                "AND expires_at >= ? LIMIT 1",
                (checked_at,),
            ).fetchone()
            return "active" if row is not None else "none"
        except sqlite3.Error:
            return "error"
        finally:
            self._lock.release()

    def approve(
        self,
        request_id: str,
        credential: dict[str, Any],
        verifier: AssertionVerifier,
        lease_factory: LeaseFactory,
        now: int | None = None,
        *,
        hold_seconds: int = 0,
        ssh_signing_available: bool = True,
    ) -> None:
        """Approve a request via WebAuthn, creating a signed capability lease.

        The browser caller receives only a status — the lease is stored and
        must be fetched separately through the mTLS lease endpoint. The pickup
        deadline is set here and never outlasts the lease. So is the end of the
        hold, if the severity of the stored operation needs one.
        """
        with (
            self._stored_expiry(request_id, now),
            decision(self, Purpose.PVE_APPROVAL, request_id, credential, now) as ceremony,
        ):
            checked_at = now if now is not None else int(time.time())
            request = self.get_broker_request(request_id, checked_at)
            if request["status"] != "pending":
                raise CeremonyError("request is not awaiting approval", Code.REQUEST_STATE_CONFLICT)
            canonical = self._reconstruct_canonical(request)
            is_pull = pve_is_pull(request)
            if not is_pull and not ssh_signing_available:
                raise RefusedError(
                    "SSH certificate signing is not configured; deny this request to drain SSH work",
                    Code.EXECUTION_MODE_MISMATCH,
                )
            _, request_digest = _canonical_document(
                canonical,
                execution_mode="pull" if is_pull else "ssh",
                arguments_digest=request.get("arguments_digest"),
            )
            passkey = ceremony.verify(self, credential, request_digest, verifier)
            lease = None
            lease_id: str | None = None
            lease_json: str | None = None
            if not is_pull:
                try:
                    lease = lease_factory.create_lease(
                        request=canonical,
                        profile=CapabilityProfile.OPERATE,
                        action_classes=[request["action"]],
                        target_cts=[request["ct_id"]],
                        approval_id=request_id,
                        now=checked_at,
                    )
                except ValueError as exc:
                    raise RefusedError(str(exc), Code.POLICY_REFUSED) from exc
                lease_id = lease.lease_id
                lease_json = json.dumps(
                    {
                        "lease_id": lease.lease_id,
                        "profile": lease.profile.value,
                        "action_classes": list(lease.action_classes),
                        "target_cts": list(lease.target_cts),
                        "approval_id": lease.approval_id,
                        "approval_binding": lease.approval_binding,
                        "execution_binding": lease.execution_binding,
                        "audience": lease.audience,
                        "policy_version": lease.policy_version,
                        "issued_at": lease.issued_at,
                        "expires_at": lease.expires_at,
                        "max_dispatches": lease.max_dispatches,
                        "signature": b64encode(lease.signature),
                    }
                )

            # Verification and lease signing can outlast each deadline. Decide
            # immediately before the authority writes. The ceremony checks its
            # own deadline before the commit.
            now = now if now is not None else int(time.time())
            if self.get_broker_request(request_id, now)["status"] != "pending":
                raise CeremonyError("request is not awaiting approval", Code.REQUEST_STATE_CONFLICT)
            hold_until = hold_end(pve_severity(request["action"]), hold_seconds, now)
            if is_pull:
                pickup_deadline = (hold_until or now) + PVE_PULL_PICKUP_WINDOW_SECONDS
                summary = (
                    f"approved by {passkey.operator}, arguments digest {request['arguments_digest']}"
                    + hold_summary(hold_until)
                )
            else:
                assert lease is not None
                if lease.expires_at < now:
                    raise CeremonyError("lease has expired", Code.REQUEST_EXPIRED)
                pickup_deadline = pve_pickup_deadline(request["expires_at"], now, lease.expires_at, hold_until)
                summary = (
                    f"approved by {passkey.operator}, lease {lease.lease_id}, fingerprint {canonical.ssh_fingerprint}"
                    + hold_summary(hold_until)
                )
            self._connection.execute(
                """UPDATE broker_requests SET
                    status = 'approved', approved_by = ?,
                    approved_admin_id = ?, approved_passkey = ?,
                    lease_id = ?, lease_json = ?,
                    expires_at = ?, pickup_deadline = ?, hold_until = ?
                WHERE request_id = ?""",
                (
                    passkey.operator,
                    passkey.admin_id,
                    passkey.reference,
                    lease_id,
                    lease_json,
                    pickup_deadline,
                    pickup_deadline,
                    hold_until,
                    request_id,
                ),
            )
            append_event(self, request_id, "request_approved", summary, now)

    def deny_no_auth(self, request_id: str, now: int | None = None) -> None:
        """Deny a pending request without requiring WebAuthn verification."""
        with self._decision(request_id, now):
            now = now if now is not None else int(time.time())
            if self.get_broker_request(request_id, now)["status"] != "pending":
                raise RefusedError("request is not awaiting approval", Code.REQUEST_STATE_CONFLICT)
            self._connection.execute(
                "UPDATE broker_requests SET status = 'denied' WHERE request_id = ?",
                (request_id,),
            )
            append_event(
                self,
                request_id,
                "request_denied",
                "denied without WebAuthn",
                now,
            )

    def cancel(self, request_id: str, client: VerifiedClient, now: int | None = None) -> None:
        """Cancel a pending request.  Only the original mTLS requester can cancel.

        The requester reads ``pending`` also during the hold after an approval,
        and can then still cancel. Without its deadline, the approval does not
        look like one that an operator withdrew.
        """
        with self._decision(request_id, now):
            now = now if now is not None else int(time.time())
            request = self.get_broker_request(request_id, now)
            self._require_original_client(request, client)
            held = request["pickup_state"] == "held"
            if request["status"] != "pending" and not held:
                raise RefusedError("request cannot be cancelled", Code.REQUEST_STATE_CONFLICT)
            self._connection.execute(
                "UPDATE broker_requests SET status = 'cancelled', pickup_deadline = NULL WHERE request_id = ?",
                (request_id,),
            )
            append_event(
                self,
                request_id,
                "request_cancelled",
                f"cancelled by {client.identity}" + (" during the hold of the approval" if held else ""),
                now,
            )

    def fetch_lease(self, request_id: str, client: VerifiedClient, now: int | None = None) -> dict[str, Any]:
        """Return the signed capability lease for an approved request.

        Only the original mTLS identity that created the request may fetch.
        """
        with self._decision(request_id, now):
            now = now if now is not None else int(time.time())
            request = self.get_broker_request(request_id, now)
            self._require_original_client(request, client)
            self._require_ssh(request)
            if request["status"] == "expired":
                raise RefusedError("request has expired", Code.REQUEST_EXPIRED)
            if request["status"] != "approved":
                raise RefusedError("request is not approved", Code.REQUEST_STATE_CONFLICT)
            self._require_no_hold(request)
            if request["expires_at"] < now:
                raise RefusedError("lease has expired", Code.REQUEST_EXPIRED)
            if request["lease_json"] is None:
                raise RefusedError("no lease available", Code.REQUEST_STATE_CONFLICT)
            lease_data = json.loads(request["lease_json"])
            if lease_data["expires_at"] < now:
                raise RefusedError("lease has expired", Code.REQUEST_EXPIRED)
            append_event(
                self,
                request_id,
                "lease_fetched",
                f"lease fetched by {client.identity}",
                now,
            )
            return lease_data

    def fetch_certificate_gate(
        self,
        request_id: str,
        client: VerifiedClient,
        ssh_public_key: str,
        cert_signer: CaCertificateSigner | None = None,
        now: int | None = None,
        *,
        report_expected: bool = False,
    ) -> str:
        """Validate preconditions and issue an SSH certificate.

        When *cert_signer* is ``None`` (testing/default), returns a structured
        ``"not_ready"`` string.  When a signer is supplied, the gate check,
        certificate signing, and one-time consumption happen atomically.
        The certificate serial is chosen here and recorded; callers have no say.
        *report_expected* is stored with the consumption and changes nothing else.

        Raises ``ValueError`` on any precondition failure and ``RuntimeError``
        on CA-key or ``ssh-keygen`` failures.
        """
        # Parse untrusted key material before taking the issuance lock. Every
        # authority decision and the production clock sample belong inside it.
        submitted_key = _request_key(ssh_public_key)
        with self._decision(request_id, now):
            checked_at = now if now is not None else int(time.time())
            request = self.get_broker_request(request_id, checked_at)
            self._require_original_client(request, client)
            self._require_ssh(request)
            if request["status"] == "expired" or (
                request["status"] == "approved" and request["expires_at"] < checked_at
            ):
                raise RefusedError("request has expired", Code.REQUEST_EXPIRED)
            if request["status"] != "approved":
                raise RefusedError("request is not approved", Code.REQUEST_STATE_CONFLICT)
            self._require_no_hold(request)
            if request["lease_json"] is None:
                raise RefusedError("no active lease", Code.REQUEST_STATE_CONFLICT)
            if json.loads(request["lease_json"])["expires_at"] < checked_at:
                raise RefusedError("lease has expired", Code.REQUEST_EXPIRED)
            stored_fingerprint = request["ssh_fingerprint"]
            # Rows from an earlier version may still hold a key comment.
            approved_key = normalize_public_key(request["ssh_public_key"])
            if submitted_key != approved_key:
                raise RefusedError("public key fingerprint does not match the original request", Code.KEY_MISMATCH)

            if cert_signer is None:
                append_event(
                    self,
                    request_id,
                    "certificate_gate_checked",
                    f"certificate gate checked for {client.identity}, fingerprint {stored_fingerprint}",
                    checked_at,
                )
                return "not_ready"
            if request["certificate_fetched"]:
                raise RefusedError("certificate has already been fetched", Code.CERTIFICATE_ALREADY_FETCHED)

            # 63 bits keeps the value inside SQLite's signed INTEGER and
            # ssh-keygen's uint64, and unpredictable to the requester.
            serial = secrets.randbits(63)
            certificate = cert_signer.sign(approved_key, str(serial))
            now = now if now is not None else int(time.time())
            if request["expires_at"] < now:
                raise RefusedError("request has expired", Code.REQUEST_EXPIRED)
            if json.loads(request["lease_json"])["expires_at"] < now:
                raise RefusedError("lease has expired", Code.REQUEST_EXPIRED)
            self._connection.execute(
                "UPDATE broker_requests SET certificate_fetched = 1, certificate_serial = ?, report_expected = ? "
                "WHERE request_id = ?",
                (serial, 1 if report_expected else None, request_id),
            )
            append_event(
                self,
                request_id,
                "certificate_issued",
                f"certificate issued for {client.identity}, serial {serial}, fingerprint {stored_fingerprint}",
                now,
            )
        return certificate

    def report_result(
        self, request_id: str, client: VerifiedClient, state: str, code: str, now: int | None = None
    ) -> dict[str, Any]:
        """Store what the worker says about the operation and return the row.

        The report is a claim: nothing that gives or refuses authority reads it.
        The same report again changes nothing. A different report makes the
        outcome ``uncertain`` for good, and this is stored before the refusal.
        """
        with self._decision(request_id, now):
            now = now if now is not None else int(time.time())
            request = self.get_broker_request(request_id, now)
            self._require_original_client(request, client)
            self._require_ssh(request)
            if not request["certificate_fetched"]:
                raise RefusedError(
                    "the certificate of this request was not fetched", Code.REQUEST_STATE_CONFLICT
                )
            conflict = record_result(self, request, state, code, now)
            request = self.get_broker_request(request_id, now)
        if conflict:
            raise RefusedError(CONFLICT_TEXT, Code.RESULT_CONFLICT)
        return request

    def _reconstruct_canonical(self, request: dict[str, Any]) -> CanonicalRequest:
        """Rebuild a ``CanonicalRequest`` from stored field values."""
        return CanonicalRequest(
            action=request["action"],
            ct_id=request["ct_id"],
            reason=request["reason"],
            requester=request["requester"],
            observed_source_ip=request["observed_source_ip"],
            mtls_identity=request["mtls_identity"],
            request_nonce=request["request_nonce"],
            ssh_public_key=request["ssh_public_key"],
            ssh_fingerprint=request["ssh_fingerprint"],
            self_reported_hostname=request["self_reported_hostname"],
        )

    def audit_events(self, request_id: str) -> list[dict[str, Any]]:
        """Return all audit events for a request, ordered chronologically."""
        return list_events(self, request_id)


# ---------------------------------------------------------------------------
# HTTP error helper
# ---------------------------------------------------------------------------


_LOG = logging.getLogger(__name__)

#: The only text that a client gets about an error inside the service.
INTERNAL_ERROR_TEXT = "the broker has an internal error; contact the operator of the broker"


def _http_error(exc: ValueError) -> Refusal:
    if isinstance(exc, PendingLimitError):
        return Refusal(429, exc.code, str(exc))
    if isinstance(exc, RefusedError):
        return Refusal(409, exc.code, str(exc))
    # Not a refusal: an error inside the service, for example in the certificate policy.
    # Do not log the repr of the exception: a codec error has the complete text in it.
    _LOG.error("internal error in a broker request: %s: %r", type(exc).__name__, str(exc))
    return Refusal(409, Code.INTERNAL_ERROR, INTERNAL_ERROR_TEXT)


def _agent_status_view(row: dict[str, Any]) -> dict[str, Any]:
    """Build the agent-facing status contract for one broker request.

    The view keeps the approval lifecycle (``status``) and the execution
    outcome (``execution_state``) distinct. During the hold after an approval,
    the ``status`` stays ``pending``. The outcome is what the worker
    reported, so ``execution_report`` marks it as not verified. Only a result
    of the executor that claimed the request is verified. An unknown stored
    value fails closed instead of leaking to the agent.
    """
    status = row["status"]
    if status not in APPROVAL_STATES:
        raise RefusedError("unknown broker request state", Code.REQUEST_STATE_CONFLICT)
    execution_state = pve_execution_state(row, int(time.time()))
    if execution_state not in EXECUTION_STATES:
        raise RefusedError("broker execution state is outside the status contract", Code.REQUEST_STATE_CONFLICT)
    report = None
    if row["result_state"] is not None:
        report = {"code": row["result_code"], "reported_at": row["reported_at"], "verified": False}
        if pve_is_pull(row):
            report |= {"verified": row["result_verified"] == 1, "execution_source": "executor"}
    pickup = agent_pickup_view(status, row, row["hold_until"])
    return {
        "request_id": row["request_id"],
        "action": row["action"],
        "ct_id": row["ct_id"],
        "reason": row["reason"],
        "execution_mode": row["execution_mode"] or "ssh",
        "execution_state": execution_state,
        "execution_report": report,
        "expires_at": row["expires_at"],
        "ssh_fingerprint": row["ssh_fingerprint"],
        "digest": row["digest"],
        "certificate_fetched": bool(row["certificate_fetched"]),
        **pickup,
        "poll_after_seconds": poll_after_seconds(
            status, execution_state, picked_up=pve_picked_up(row), report_expected=bool(row["report_expected"])
        ),
    }


def _agent_list_item(row: dict[str, Any]) -> dict[str, Any]:
    """Return what an agent needs to find its request again, in the words of the status view."""
    view = _agent_status_view(row)
    return {
        "request_id": view["request_id"],
        "action": view["action"],
        # Only a pull request stores its target kind.
        "target_kind": row["target_kind"] or "ct",
        "target_id": row["ct_id"] if row["target_id"] is None else row["target_id"],
        # A row from before schema step 16 has no mode and uses SSH.
        "execution_mode": row["execution_mode"] or "ssh",
        "status": view["status"],
        "execution_state": view["execution_state"],
        "pickup_state": view["pickup_state"],
        "pickup_deadline": view["pickup_deadline"],
        "has_result": view["execution_report"] is not None,
        "created_at": row["created_at"],
        "expires_at": view["expires_at"],
    }


def _browser_status(row: dict[str, Any]) -> dict[str, Any]:
    """Return what the approval page compares to find a change, and when to ask again."""
    return {
        "status": row["status"],
        "pickup_state": row["pickup_state"],
        "pickup_deadline": row["pickup_deadline"],
        "report_state": row["result_state"],
        "poll_after_seconds": poll_after_seconds(
            row["status"],
            pve_execution_state(row, int(time.time())),
            picked_up=pve_picked_up(row),
            report_expected=bool(row["report_expected"]),
        ),
    }


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def _notify(notifier: Notifier, store: BrokerStore, request_id: str, content: str) -> None:
    """Send one approval notification and audit the outcome; never raises."""
    try:
        notifier.send(content)
    except Exception as exc:  # noqa: BLE001 - any failure means undelivered
        detail = describe_error(exc)
        _LOG.warning("approval notification for %s failed: %s", request_id, detail)
        append_event(store, request_id, "notification_failed", detail, int(time.time()))
    else:
        append_event(store, request_id, "notification_sent", notifier.backend, int(time.time()))


def missing_report_job(store: BrokerStore) -> Job:
    """Open the case of one batch of requests whose announced report did not arrive in each step."""
    return open_cases_job(store, "pve", _MISSING_REPORT_SQL, wait=_REPORT_WAIT_SECONDS)


def missing_result_job(store: BrokerStore) -> Job:
    """Open the case of one batch of claimed requests whose grant ended without a result in each step."""
    return open_cases_job(store, "pve", _MISSING_RESULT_SQL)


def request_retention_job(store: BrokerStore, retention_seconds: int) -> Job:
    """Delete one batch of old requests that nothing needs in each step. Their audit events stay.

    The caller refuses a retention below :data:`MINIMUM_REQUEST_RETENTION_SECONDS`.
    """

    def prune(now: int) -> bool:
        cutoff = max(now - retention_seconds, 0)
        with store.transaction():
            rows = store.connection.execute(_PRUNE_SQL, {"cutoff": cutoff, "batch": _RETENTION_BATCH_SIZE}).fetchall()
            if rows:
                store.connection.executemany(
                    "DELETE FROM broker_requests WHERE request_id = ?", [(row["request_id"],) for row in rows]
                )
                summary = f"deleted {len(rows)} request(s) with a deadline up to {cutoff}"
                append_event(store, "pve-retention", "pve_requests_pruned", summary, now)
        return len(rows) == _RETENTION_BATCH_SIZE

    return prune


def _retention_too_short(name: str) -> str:
    minimum = _RETENTION_MINIMUMS[name]
    return f"the {name} retention must be at least {minimum} seconds ({minimum // 86400} days)"


def create_broker_app(
    store: BrokerStore,
    signer: LeaseSigner,
    extractor: MtlsIdentityExtractor | None = None,
    rp_id: str = "broker.example.test",
    origin: str = "https://broker.example.test",
    enrollment_key: str = "",
    enrollment_enabled: bool = False,
    verifier: AssertionVerifier | None = None,
    registration_verifier: RegistrationVerifier | None = None,
    cert_signer: CaCertificateSigner | None = None,
    *,
    policy: Policy,
    execution_mode: str = "ssh",
    executor_extractor: MtlsIdentityExtractor | None = None,
    notifier: Notifier | None = None,
    lifespan: Any = None,
    unifi_policy: UniFiPolicy | None = None,
    unifi_operator_token: str = "",
    pve_labels: PveDisplayLabels | None = None,
    operator_session_ttl_seconds: int = DEFAULT_OPERATOR_SESSION_TTL_SECONDS,
    trust_client_address: bool = False,
    monitoring_token: str = "",
    pve_request_retention_seconds: int | None = None,
    audit_retention_seconds: int | None = None,
    admin_management_enabled: bool = False,
    passkey_legacy_algorithms: bool = False,
    approval_hold_seconds: int = 0,
) -> FastAPI:
    """Create the broker FastAPI application.

    Parameters
    ----------
    store:
        Explicit SQLite-backed store. The caller owns its lifetime unless
        it transfers cleanup through the FastAPI lifespan. This function
        brings its schema up to date before anything else uses it.
    signer:
        Explicit Ed25519 lease signer; no implicit ephemeral production key.
    extractor:
        mTLS identity extractor.  Defaults to ``RejectingExtractor`` which
        denies every request — real deployments **must** supply a verified
        extractor.
    rp_id:
        WebAuthn relying party identifier.
    origin:
        WebAuthn origin URL.
    enrollment_key:
        Shared secret required to begin passkey enrollment.
    enrollment_enabled:
        Whether the one-time bootstrap enrollment endpoint is active.
    verifier:
        WebAuthn assertion verifier.  Defaults to real WebAuthn.
    registration_verifier:
        WebAuthn registration verifier.  Defaults to real WebAuthn.
    cert_signer:
        SSH certificate signer.  When omitted the endpoint returns
        ``not_ready``.
    policy:
        Which typed actions and containers may be requested.  Required: there
        is no permissive default.
    executor_extractor:
        Knows the PVE executors, which must have other identities than each
        requester. Without it, the executor routes do not exist.
    notifier:
        Sends each new request's approval link and a notice of each identity
        change to the operator.  ``None`` disables both. FastAPI owns the
        after-response delivery task; a delivery failure does not approve or
        invalidate the request, or undo the change.
    lifespan:
        Optional FastAPI lifespan for caller-owned resource cleanup. The
        environment factory uses it to close its store at shutdown. The
        maintenance task runs only inside the lifespan and stops before this
        cleanup.
    trust_client_address:
        Count browser routes per ``X-Broker-Client-Address``. Enable it only
        when the frontend overwrites that header on every request.
    monitoring_token:
        Bearer token for ``GET /ready`` and ``GET /metrics``. Without it, the
        paths do not exist.
    pve_request_retention_seconds:
        Time after the last deadline at which the maintenance task deletes a
        PVE request that nothing needs, at least 2 days. ``None`` deletes none.
    audit_retention_seconds:
        Age at which the maintenance task deletes an audit row that no request
        needs, at least 90 days. ``None`` deletes no row.
    admin_management_enabled:
        Serve the Security page and its routes. Without it, the paths do not
        exist, and everything else works.
    passkey_legacy_algorithms:
        Also offer ES256 and EdDSA for a passkey that an admin adds. The
        bootstrap enrollment and a recovery always offer them.
    approval_hold_seconds:
        Time from 0 to 30 after the approval of a sensitive operation, of either
        provider, in which nobody can pick it up. 0 is no hold. The environment
        factory uses 15 if the setting is missing.
    """
    if store is None or signer is None:
        raise ValueError("an explicit store and lease signer are required")
    if execution_mode not in ("ssh", "pull"):
        raise ValueError("execution_mode must be 'ssh' or 'pull'")
    for name, seconds in (("request", pve_request_retention_seconds), ("audit", audit_retention_seconds)):
        if seconds is not None and seconds < _RETENTION_MINIMUMS[name]:
            raise ValueError(_retention_too_short(name))
    if type(approval_hold_seconds) is not int or not 0 <= approval_hold_seconds <= MAX_APPROVAL_HOLD_SECONDS:
        raise ValueError(f"the approval hold must be an integer from 0 to {MAX_APPROVAL_HOLD_SECONDS}")
    migrate(store)
    store.adopt_passkeys()
    effective_pve_labels = pve_labels if pve_labels is not None else PveDisplayLabels()
    validate_session_ttl(operator_session_ttl_seconds)
    extractor = extractor or RejectingExtractor()
    lease_factory = LeaseFactory(signer, policy)
    verifier = verifier or WebAuthnAssertionVerifier(rp_id, origin)
    registration_verifier = registration_verifier or WebAuthnRegistrationVerifier(rp_id, origin)

    # Before the retention, so that a request is not deleted without its event.
    jobs = [
        expiry_job(store),
        store.expire_requests,
        request_expiry_job(store),
        missing_report_job(store),
        missing_result_job(store),
        unknown_outcome_job(store),
    ]
    if unifi_policy is not None:
        jobs.append(retention_job(store, unifi_policy))
    if pve_request_retention_seconds is not None:
        jobs.append(request_retention_job(store, pve_request_retention_seconds))
    # After both, because an audit row can go only when its request is deleted.
    if audit_retention_seconds is not None:
        jobs.append(audit_retention_job(store, audit_retention_seconds))
    # The last job, because it can wait for the transport.
    notices = IdentityNotices(store, origin, notifier)
    jobs.append(notices.attempt)
    maintenance = Maintenance(jobs)

    @asynccontextmanager
    async def with_maintenance(app: FastAPI):
        async with lifespan(app) if lifespan is not None else nullcontext() as state:
            with maintenance.running():
                yield state

    app = FastAPI(title="PVE approval service", docs_url=None, redoc_url=None, lifespan=with_maintenance)
    install_request_body_rules(app)
    install_refusal_format(app)
    limiter = Limiter(
        key_func=client_address_key,
        default_limits=["60/minute"],
        headers_enabled=True,
    )
    app.state.limiter = limiter
    app.state.trust_client_address = trust_client_address
    app.add_middleware(SlowAPIASGIMiddleware)

    refuse = refusal(limiter)
    agent_extractors = [extractor]
    component_versions = ComponentVersions(pve_executors=executor_extractor is not None)

    def note_pve_version(client: VerifiedClient, request: Request) -> None:
        component_versions.note(client.identity, request.headers, allowed_components=COMPONENTS)

    @app.middleware("http")
    async def attach_mtls_identity(request: Request, call_next: Any) -> Any:
        """Expose the verified identity of an agent, of any provider, to the checks and limits."""
        for known in agent_extractors:
            try:
                client = known.extract(request)
            except PermissionError:
                continue
            bind_identity(request, client)
            break
        return await call_next(request)

    async def verified_client(request: Request) -> VerifiedClient:
        """Refuse an unverified caller before the route limit counts the call."""
        try:
            return extractor.extract(request)
        except PermissionError as exc:
            refuse(request, str(exc))

    async def operator_browser(request: Request) -> None:
        """Refuse an agent before the route reads the request, so 403 does not show if it exists."""
        if has_identity(request):
            refuse(request, "an agent identity cannot use the operator routes")

    mtls_client = Depends(verified_client)
    operator_only = [Depends(operator_browser)]

    def require_origin(request: Request) -> None:
        """Refuse a browser decision that another site could have sent."""
        if request.headers.getlist("origin") != [origin]:
            raise Refusal(403, Code.ACCESS_DENIED, "valid origin header is required")

    # -------------------------------------------------------------------
    # Health
    # -------------------------------------------------------------------

    @app.get("/health")
    @limiter.exempt
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # ===================================================================
    # mTLS-only endpoints  (extractor-verified client required)
    # ===================================================================

    @app.post("/v1/broker/requests", status_code=201)
    @agent_limit(limiter, "10/minute")
    def create_broker_request(
        body: CreateBrokerRequest,
        request: Request,
        response: Response,
        background_tasks: BackgroundTasks,
        client: VerifiedClient = mtls_client,
    ) -> dict[str, Any]:
        if execution_mode == "pull" and "ssh_public_key" in body.model_fields_set:
            raise Refusal(422, Code.INVALID_REQUEST, "ssh_public_key is not accepted in pull mode")
        if execution_mode == "ssh" and body.ssh_public_key is None:
            raise Refusal(422, Code.INVALID_REQUEST, "ssh_public_key is required")
        key = idempotency_key(request)
        try:
            row, created = store.submit_broker_request(
                action=body.action,
                ct_id=body.ct_id,
                reason=body.reason,
                requester=body.requester,
                self_reported_hostname=body.self_reported_hostname,
                client=client,
                ssh_public_key=body.ssh_public_key,
                policy=policy,
                execution_mode=execution_mode,
                key=key,
            )
            view = _agent_status_view(row)
        except ValueError as exc:
            raise _http_error(exc) from exc
        request_id = row["request_id"]
        approval_url = f"{origin}/v1/broker/requests/{request_id}/approval"
        if not created:
            response.status_code = 200
        elif notifier is not None:
            content = approval_message(
                action=row["action"],
                ct_id=row["ct_id"],
                reason=row["reason"],
                expires_at=row["expires_at"],
                approval_url=approval_url,
                ct_label=effective_pve_labels.ct_label(row["ct_id"]),
                plain=uses_plain_text(notifier),
            )
            background_tasks.add_task(_notify, notifier, store, request_id, content)
        note_pve_version(client, request)
        reply = {
            "request_id": request_id,
            "status": view["status"],
            "expires_at": view["expires_at"],
            "digest": view["digest"],
            "ssh_fingerprint": view["ssh_fingerprint"],
            "approval_url": approval_url,
            "poll_after_seconds": view["poll_after_seconds"],
        }
        if view["execution_mode"] == "pull":
            reply["execution_mode"] = "pull"
        return reply

    @app.get("/v1/broker/requests")
    @agent_limit(limiter, "60/minute")
    def list_broker_requests(
        query: Annotated[ListQuery, Query()],
        request: Request,
        response: Response,
        client: VerifiedClient = mtls_client,
    ) -> dict[str, Any]:
        if len(request.query_params.multi_items()) != len(request.query_params):
            raise Refusal(422, Code.INVALID_REQUEST, "a query parameter is repeated")
        try:
            rows, next_cursor = store.list_broker_requests(client, query.limit, query.cursor, query.status)
            items = [_agent_list_item(row) for row in rows]
            # Another process can change a row between the query and its read.
            items = [item for item in items if query.status in (None, item["status"])]
        except ValueError as exc:
            raise _http_error(exc) from exc
        note_pve_version(client, request)
        return {"requests": items, "next_cursor": next_cursor}

    @app.get("/v1/broker/requests/{request_id}")
    @agent_limit(limiter, "300/minute")
    def get_broker_request_status(
        request_id: str,
        request: Request,
        response: Response,
        client: VerifiedClient = mtls_client,
    ) -> dict[str, Any]:
        try:
            row = store.get_broker_request(request_id)
        except ValueError as exc:
            raise _http_error(exc) from exc
        if row["mtls_identity"] != client.identity or row["observed_source_ip"] != client.source_ip:
            raise Refusal(403, Code.ACCESS_DENIED, "access denied")
        try:
            view = _agent_status_view(row)
        except ValueError as exc:
            raise _http_error(exc) from exc
        note_pve_version(client, request)
        return view

    @app.get("/v1/broker/requests/{request_id}/lease")
    @agent_limit(limiter, "120/minute")
    def fetch_lease(
        request_id: str,
        request: Request,
        response: Response,
        client: VerifiedClient = mtls_client,
    ) -> dict[str, Any]:
        try:
            lease = store.fetch_lease(request_id, client)
        except ValueError as exc:
            raise _http_error(exc) from exc
        note_pve_version(client, request)
        return lease

    @app.post("/v1/broker/requests/{request_id}/certificate")
    @agent_limit(limiter, "60/minute")
    def fetch_certificate(
        request_id: str,
        request: Request,
        response: Response,
        body: CertificateRequest,
        client: VerifiedClient = mtls_client,
    ) -> dict[str, Any]:
        if not body.ssh_public_key:
            try:
                row = store.get_broker_request(request_id)
            except ValueError:
                row = None
            if (
                row is not None
                and row["mtls_identity"] == client.identity
                and row["observed_source_ip"] == client.source_ip
            ):
                try:
                    store._require_ssh(row)
                except ValueError as exc:
                    raise _http_error(exc) from exc
            raise Refusal(400, Code.INVALID_REQUEST, "ssh_public_key is required")
        try:
            certificate = store.fetch_certificate_gate(
                request_id,
                client,
                body.ssh_public_key,
                cert_signer=cert_signer,
                report_expected=request.headers.getlist(EXECUTION_REPORT_HEADER) == ["expected"],
            )
        except ValueError as exc:
            raise _http_error(exc) from exc

        note_pve_version(client, request)
        if certificate == "not_ready":
            return {
                "status": "not_ready",
                "message": "certificate signing is not configured",
            }

        lease_data = json.loads(store.get_broker_request(request_id)["lease_json"])
        return {
            "status": "issued",
            "certificate": certificate,
            "lease_id": lease_data.get("lease_id", ""),
            "expires_at": lease_data.get("expires_at", 0),
        }

    @app.post("/v1/broker/requests/{request_id}/result")
    @agent_limit(limiter, "120/minute")
    def report_result(
        request_id: str,
        body: ExecutionReport,
        request: Request,
        response: Response,
        client: VerifiedClient = mtls_client,
    ) -> dict[str, Any]:
        try:
            view = _agent_status_view(store.report_result(request_id, client, body.state, body.code))
        except ValueError as exc:
            raise _http_error(exc) from exc
        note_pve_version(client, request)
        return view

    @app.get("/v1/broker/lease-public-key")
    @agent_limit(limiter, "60/minute")
    def lease_public_key(request: Request, response: Response) -> dict[str, str]:
        try:
            client = extractor.extract(request)
        except PermissionError:
            client = None
        if client is not None:
            note_pve_version(client, request)
        return {"public_key": signer.public_key_openssh(), "format": "openssh"}

    @app.post("/v1/broker/requests/{request_id}/cancel")
    @agent_limit(limiter, "60/minute")
    def cancel_request(
        request_id: str,
        request: Request,
        response: Response,
        client: VerifiedClient = mtls_client,
    ) -> dict[str, str]:
        try:
            store.cancel(request_id, client)
        except ValueError as exc:
            raise _http_error(exc) from exc
        note_pve_version(client, request)
        return {"status": "cancelled"}

    # ===================================================================
    # Browser / WebAuthn endpoints — no mTLS required
    # ===================================================================

    # -- Enrollment -------------------------------------------------------

    def registration_options(key: RegistrationKey) -> dict[str, Any]:
        """Start one attempt and return its WebAuthn options. Only those of an invitation have a mark for the page."""
        start = begin_registration(store, key)
        options = generate_registration_options(
            rp_id=rp_id,
            rp_name="PVE SSH Broker",
            user_name=start.name,
            user_display_name=start.name,
            user_id=start.user_handle,
            challenge=start.challenge,
            exclude_credentials=[PublicKeyCredentialDescriptor(id=b64decode(k.credential_id)) for k in start.exclude],
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            supported_pub_key_algs=start.algorithms,
            # Milliseconds: the lifetime of the challenge. Without it, the library sends 60 seconds.
            timeout=CHALLENGE_TTL_SECONDS * 1000,
        )
        mark = {"invitation": True} if start.purpose is RegistrationPurpose.INVITATION else {}
        return json.loads(options_to_json(options)) | mark

    def enrollment_error(exc: ValueError) -> Refusal:
        """Say if a new enrollment can help. It cannot after the one-time bootstrap is closed."""
        if isinstance(exc, RefusedError) and exc.code is Code.REQUEST_STATE_CONFLICT:
            closed = str(exc) == BOOTSTRAP_CLOSED or store.bootstrap_closed()
            exc = RefusedError(BOOTSTRAP_CLOSED if closed else "enrollment is not pending", exc.code)
        return _http_error(exc)

    @app.post("/v1/broker/enrollments", status_code=201)
    @limiter.limit("3/15minutes")
    def begin_enrollment(
        body: BeginEnrollment,
        request: Request,
        response: Response,
        x_broker_enrollment_key: str | None = Header(default=None),
    ) -> dict[str, str]:
        if not enrollment_enabled:
            raise Refusal(404, Code.ROUTE_NOT_FOUND, "not found")
        if store.bootstrap_closed():
            store.audit_bootstrap_rejection("bootstrap attempted after it was closed")
            raise Refusal(404, Code.ROUTE_NOT_FOUND, "not found")
        if not enrollment_key or not x_broker_enrollment_key:
            store.audit_bootstrap_rejection("enrollment key was missing")
            raise Refusal(401, Code.AUTHENTICATION_REQUIRED, "enrollment authentication required")
        if not secrets.compare_digest(enrollment_key, x_broker_enrollment_key):
            store.audit_bootstrap_rejection("enrollment key did not match")
            raise Refusal(401, Code.AUTHENTICATION_REQUIRED, "enrollment authentication failed")
        try:
            with store.transaction():
                key = open_bootstrap(store, body.operator, int(time.time()))
        except ValueError as exc:
            raise _http_error(exc) from exc
        return {"enrollment_id": key.registration_id, "status": "pending"}

    @app.get("/v1/broker/enrollments/{enrollment_id}/options")
    def enrollment_options(enrollment_id: str) -> dict[str, Any]:
        try:
            if store.bootstrap_closed():
                raise RefusedError(BOOTSTRAP_CLOSED, Code.REQUEST_STATE_CONFLICT)
            return registration_options(RegistrationKey(enrollment_id))
        except ValueError as exc:
            raise enrollment_error(exc) from exc

    @app.post("/v1/broker/enrollments/{enrollment_id}/complete")
    def complete_enrollment(
        enrollment_id: str, body: CompleteRegistration, request: Request, background_tasks: BackgroundTasks
    ) -> dict[str, str]:
        require_origin(request)
        try:
            passkey = complete_bootstrap(
                store, RegistrationKey(enrollment_id), body.credential, registration_verifier, enrollment_key
            )
        except ValueError as exc:
            raise enrollment_error(exc) from exc
        background_tasks.add_task(notices.send_first, revision(store))
        return {"status": "enrolled", "operator": passkey.operator}

    @app.get("/v1/broker/enroll/{enrollment_id}", response_class=HTMLResponse)
    def enrollment_page(enrollment_id: str) -> HTMLResponse:
        return html_page(_ENROLLMENT_HTML_TEMPLATE, {"__ENROLLMENT_ID__": html_json_attribute(enrollment_id)})

    # -- Registration with a link -----------------------------------------
    # The host opens a recovery, and a confirmed change opens an invitation.
    # These routes give no authority and no session.

    def link_error(exc: ValueError) -> Refusal:
        """Give one refusal for each token that cannot be used. The audit log has the reason if the row exists."""
        if isinstance(exc, RefusedError) and exc.code is Code.REQUEST_STATE_CONFLICT:
            exc = RefusedError("registration link cannot be used", exc.code)
        return _http_error(exc)

    @app.get("/v1/broker/register", response_class=HTMLResponse, dependencies=operator_only)
    @limiter.limit("60/minute", key_func=identity_key)
    def registration_page(request: Request, response: Response) -> HTMLResponse:
        return html_page(_REGISTRATION_HTML_TEMPLATE, {})

    @app.post("/v1/broker/registrations/options", dependencies=operator_only)
    @limiter.limit("20/minute", key_func=identity_key)
    def link_registration_options(body: LinkToken, request: Request, response: Response) -> dict[str, Any]:
        require_origin(request)
        try:
            return registration_options(RegistrationKey(token=body.token))
        except ValueError as exc:
            raise link_error(exc) from exc

    @app.post("/v1/broker/registrations/complete", dependencies=operator_only)
    @limiter.limit("10/minute", key_func=identity_key)
    def complete_link_registration(
        body: CompleteLinkRegistration, request: Request, response: Response
    ) -> dict[str, str]:
        require_origin(request)
        try:
            code = accept_registration(
                store, RegistrationKey(token=body.token), body.credential, registration_verifier
            )
        except ValueError as exc:
            raise link_error(exc) from exc
        return {"comparison_code": code}

    # -- Approval ---------------------------------------------------------

    @app.get("/v1/broker/requests/{request_id}/approval/options", dependencies=operator_only)
    @limiter.limit("30/minute", key_func=identity_key)
    def broker_approval_options(request_id: str, request: Request, response: Response) -> dict[str, Any]:
        try:
            challenge, passkeys = store.begin_authentication(request_id)
        except ValueError as exc:
            raise _http_error(exc) from exc
        options = generate_authentication_options(
            rp_id=rp_id,
            challenge=challenge,
            allow_credentials=[PublicKeyCredentialDescriptor(id=b64decode(k.credential_id)) for k in passkeys],
            user_verification=UserVerificationRequirement.REQUIRED,
            timeout=CHALLENGE_TTL_SECONDS * 1000,
        )
        return json.loads(options_to_json(options))

    @app.post("/v1/broker/requests/{request_id}/approval", dependencies=operator_only)
    @limiter.limit("5/minute", key_func=identity_key)
    def broker_approve(
        request_id: str, body: CompleteAssertion, request: Request, response: Response
    ) -> dict[str, str]:
        require_origin(request)
        try:
            store.approve(
                request_id,
                body.credential,
                verifier,
                lease_factory,
                hold_seconds=approval_hold_seconds,
                ssh_signing_available=execution_mode == "ssh" or cert_signer is not None,
            )
        except ValueError as exc:
            raise _http_error(exc) from exc
        # Browser receives status only — never the lease or certificate data.
        return {"status": "approved"}

    @app.post("/v1/broker/requests/{request_id}/denial", dependencies=operator_only)
    @limiter.limit("3/minute", key_func=identity_key)
    def broker_deny(request_id: str, request: Request, response: Response) -> dict[str, str]:
        require_origin(request)
        try:
            store.deny_no_auth(request_id)
        except ValueError as exc:
            raise _http_error(exc) from exc
        return {"status": "denied"}

    @app.get("/v1/broker/requests/{request_id}/approval", response_class=HTMLResponse, dependencies=operator_only)
    @limiter.limit("30/minute", key_func=identity_key)
    def broker_approval_page(request_id: str, request: Request, response: Response) -> HTMLResponse:
        try:
            req = store.get_broker_request(request_id)
        except ValueError as exc:
            raise Refusal(404, Code.REQUEST_NOT_FOUND, "request not found") from exc
        now = int(time.time())
        view_model, shown = build_pve_approval_view(
            request_id=request_id,
            req=req,
            snapshot_retention_days=policy.snapshot_retention_days,
            pve_labels=effective_pve_labels,
            now=now,
            grant_ttl_seconds=BROKER_GRANT_TTL_SECONDS,
            hold_seconds=approval_hold_seconds,
        )
        view_model |= _browser_status(req)
        return html_page(
            APPROVAL_HTML_TEMPLATE,
            {
                "__REQUEST_ID__": html_json_attribute(request_id),
                "__DETAILS__": html_json_attribute(shown),
                "__VIEW__": html_json_attribute(view_model),
                "__EXPIRES_AT__": html_json_attribute(req["expires_at"]),
                "__TITLE__": "PVE Approval",
                "__HEADING__": "PVE operation approval",
                "__REQUEST_API_PREFIX__": "/v1/broker/requests",
            },
        )

    # -- Browser status poll -----------------------------------------------

    @app.get("/v1/broker/requests/{request_id}/status", dependencies=operator_only)
    @limiter.limit("30/minute", key_func=identity_key)
    def broker_request_status_browser(request_id: str, request: Request, response: Response) -> dict[str, Any]:
        try:
            req = store.get_broker_request(request_id)
        except ValueError as exc:
            raise Refusal(404, Code.REQUEST_NOT_FOUND, "not found") from exc
        return _browser_status(req)

    pve_claims, pve_results = claim_counter(), result_counter()
    if executor_extractor is not None:
        agent_extractors.append(executor_extractor)
        install_pull_routes(
            app, store, signer, policy, executor_extractor, limiter, refuse, component_versions, pve_claims,
            pve_results,
        )
    if unifi_policy is not None:
        def notify_unifi(request_id: str, message: str) -> None:
            if notifier is not None:
                _notify(notifier, store, request_id, message)

        agent_extractors += install_unifi_routes(
            app, store, signer, verifier, limiter, refuse, unifi_policy, unifi_operator_token,
            rp_id, origin, APPROVAL_HTML_TEMPLATE, notify_unifi,
            plain_notices=uses_plain_text(notifier),
            component_versions=component_versions,
            hold_seconds=approval_hold_seconds,
        )
    install_operator_ui(
        app,
        store,
        verifier,
        limiter,
        rp_id=rp_id,
        origin=origin,
        pve_labels=effective_pve_labels,
        unifi_policy=unifi_policy,
        session_ttl_seconds=operator_session_ttl_seconds,
        pve_grant_ttl_seconds=BROKER_GRANT_TTL_SECONDS,
        unifi_request_ttl_seconds=UNIFI_REQUEST_TTL,
        unifi_grant_ttl_seconds=UNIFI_GRANT_TTL,
        security_page=admin_management_enabled,
        component_versions=component_versions,
    )
    if admin_management_enabled:
        install_admin_ui(
            app,
            store,
            verifier,
            limiter,
            notices,
            rp_id=rp_id,
            origin=origin,
            operator_only=operator_only,
            registration_verifier=registration_verifier,
            registration_options=registration_options,
            algorithms=(*ADDED_PASSKEY_ALGORITHMS, *(LEGACY_ALGORITHMS if passkey_legacy_algorithms else ())),
        )
    # Added before the monitoring layer, so its pages also answer while the service is closed.
    app.add_middleware(ClosedLayer, directory=store.directory)
    if monitoring_token:
        readiness = _readiness(store, cert_signer, policy, execution_mode=execution_mode)
        replies = HttpReplies(app.routes)
        # The last layer that is added runs first, before the limits and the identity checks.
        app.add_middleware(
            monitoring.MonitoringLayer,
            token=monitoring_token,
            pages={
                "/ready": readiness.reply,
                "/metrics": lambda: metrics_reply(
                    store, readiness, replies, maintenance, component_versions,
                    pve_claims.samples() if executor_extractor is not None else None,
                    pve_results.samples() if executor_extractor is not None else None,
                ),
            },
        )
        app.add_middleware(ReplyCounterLayer, replies=replies)
    return app


def _readiness(
    store: BrokerStore,
    cert_signer: CaCertificateSigner | None,
    policy: Policy,
    *,
    execution_mode: str = "ssh",
) -> monitoring.Readiness:
    """Check the certificate key when the execution mode, policy or active SSH work needs it."""
    always_signs = execution_mode == "ssh" and any(policy.grants.values())
    state: dict[str, str] = {}

    def database() -> str:
        state.clear()
        return monitoring.check_database(store)

    def probe() -> str:
        if always_signs:
            return "active"
        if "ssh" not in state:
            state["ssh"] = store.ssh_requests_status()
        return state["ssh"]

    def certificate_authority() -> str:
        status = probe()
        if status == "none":
            return monitoring.NOT_REQUIRED
        return (cert_signer.check_key() if cert_signer is not None else "missing") if status == "active" else status

    def temporary_directory() -> str:
        status = probe()
        if status == "none":
            return monitoring.NOT_REQUIRED
        return monitoring.check_temporary_directory() if status == "active" else status

    return monitoring.Readiness(
        {
            "database": database,
            "storage": lambda: monitoring.check_storage(store.directory),
            "certificate_authority": certificate_authority,
            "temporary_directory": temporary_directory,
        }
    )


def _show_log_lines() -> None:
    """Write the log lines of this package to stderr, unless the deployment configured logging.

    uvicorn configures only its own loggers. The root logger stays as it is, so
    that the lines of other libraries do not become visible.
    """
    logger = logging.getLogger("privilege_broker")
    if logger.hasHandlers():
        return
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def _boolean_setting(name: str) -> bool:
    """Read a setting that is on or off, or refuse a value that does not clearly say which."""
    value = os.environ.get(name, "").strip().casefold()
    if value == "true":
        return True
    if value in ("", "false", "0", "no", "off"):
        return False
    # The value is not echoed: a credential can land in the wrong variable.
    raise RuntimeError(f"{name} is invalid: it must be true, false, 0, no, off or empty")


def _integer_setting(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read an integer setting. Without a value, it is *default*."""
    raw = os.environ.get(name, "")
    if not raw:
        return default
    with suppress(ValueError):
        value = int(raw)
        if str(value) == raw.strip() and minimum <= value <= maximum:
            return value
    # The value is not echoed: a credential can land in the wrong variable.
    raise RuntimeError(f"{name} is invalid: it must be a plain integer from {minimum} to {maximum}")


def _secret_setting(name: str) -> tuple[str, str]:
    """Read a secret from the variable *name*, or from the file that ``name_FILE`` names.

    Return the variable that is in use and the secret. No error has the value or the path.
    """
    value, variable = os.environ.get(name, ""), f"{name}_FILE"
    path = os.environ.get(variable, "")
    if not path:
        return name, value
    if value:
        raise RuntimeError(f"{name} and {variable} are both set: use only one of them")
    try:
        value = read_private_file(path)
        # The secret is the value of a header. With another character, no request could match it.
        if not value.strip() or not value.isprintable():
            raise ValueError("the file needs one line of printable ASCII text")
    except OSError as exc:
        raise RuntimeError(f"{variable} is invalid: the file cannot be read ({exc.strerror})") from None
    except ValueError as exc:
        raise RuntimeError(f"{variable} is invalid: {exc}") from None
    return variable, value


def _mtls_identities(variable: str) -> tuple[set[str], TrustedProxyMtlsExtractor | None]:
    """Read the identities of one role and their addresses. Without the setting, the role has no identity."""
    raw = os.environ.get(variable, "")
    if not raw:
        return set(), None
    try:
        extractor = extractor_from_json(raw)
    except ValueError as reason:
        raise RuntimeError(f"{variable} {reason}") from None
    return set(extractor.identities), extractor


def read_settings() -> tuple[Path, dict[str, Any]]:
    """Read and check every setting. Return the database path and the other arguments of ``create_broker_app``.

    It reads the files that the settings name. It opens no database, writes
    nothing and makes no network call, so ``check-config`` uses it too.
    """
    database_path = os.environ.get("PVE_BROKER_DATABASE", "")
    key_path = os.environ.get("PVE_BROKER_LEASE_KEY_PATH", "")
    rp_id = os.environ.get("PVE_BROKER_RP_ID", "")
    origin = os.environ.get("PVE_BROKER_ORIGIN", "")
    _, enrollment_key = _secret_setting("PVE_BROKER_ENROLLMENT_KEY")
    enrollment_enabled = _boolean_setting("PVE_BROKER_ENROLLMENT_ENABLED")
    policy_path = os.environ.get("PVE_BROKER_POLICY_FILE", "")
    execution_mode = os.environ.get("PVE_BROKER_EXECUTION_MODE", "").strip() or "ssh"
    if execution_mode not in ("ssh", "pull"):
        raise RuntimeError("PVE_BROKER_EXECUTION_MODE is invalid: it must be ssh or pull")
    cert_source = os.environ.get("PVE_BROKER_CERT_SOURCE", "")
    ca_key_path = os.environ.get("PVE_BROKER_CA_KEY_PATH", "")
    unifi_policy_path = os.environ.get("UNIFI_BROKER_POLICY_FILE", "")
    operator_token_setting, unifi_operator_token = _secret_setting("UNIFI_BROKER_OPERATOR_PROXY_TOKEN")
    required = {
        "PVE_BROKER_DATABASE": database_path,
        "PVE_BROKER_LEASE_KEY_PATH": key_path,
        "PVE_BROKER_RP_ID": rp_id,
        "PVE_BROKER_ORIGIN": origin,
        "PVE_BROKER_POLICY_FILE": policy_path,
    }
    if enrollment_enabled:
        required["PVE_BROKER_ENROLLMENT_KEY"] = enrollment_key.strip()
    if execution_mode == "ssh" and ca_key_path:
        required["PVE_BROKER_CERT_SOURCE"] = cert_source
    if unifi_policy_path:
        required["UNIFI_BROKER_OPERATOR_PROXY_TOKEN"] = unifi_operator_token
    missing = [f"{name} is required" for name, value in required.items() if not value]
    if missing:
        raise RuntimeError(f"broker runtime configuration is incomplete: {', '.join(missing)}")
    try:
        https_origin(origin)
    except ValueError:
        raise RuntimeError(
            "PVE_BROKER_ORIGIN must be an https:// origin as a browser sends it (http:// only for localhost)"
        ) from None
    host = urlsplit(origin).hostname or ""
    if host != rp_id and not host.endswith(f".{rp_id}"):
        raise RuntimeError("PVE_BROKER_RP_ID must be the host of PVE_BROKER_ORIGIN or a parent domain of it")
    try:
        policy = load_policy(Path(policy_path))
    except PolicyError as exc:
        # The message of an unreadable file contains its path.
        reason = "the file cannot be read as JSON" if exc.__cause__ else str(exc)
        raise RuntimeError(f"PVE_BROKER_POLICY_FILE is invalid: {reason}") from None
    if cert_source:
        try:
            CertificatePolicy(source=cert_source)
        except ValueError:
            raise RuntimeError("PVE_BROKER_CERT_SOURCE must be a restricted CIDR") from None
    unifi_policy = None
    if unifi_policy_path:
        try:
            unifi_policy = load_unifi_policy(Path(unifi_policy_path))
        except (ValueError, OSError):
            raise RuntimeError("UNIFI_BROKER_POLICY_FILE is invalid") from None
        if len(unifi_operator_token) < OPERATOR_TOKEN_MIN_LENGTH:
            raise RuntimeError(
                f"{operator_token_setting} must have at least {OPERATOR_TOKEN_MIN_LENGTH} characters"
            )
    unifi_identities = {*unifi_policy.requesters, unifi_policy.executor} if unifi_policy is not None else set()
    clients, extractor = _mtls_identities("PVE_BROKER_MTLS_CLIENTS_JSON")
    if clients & unifi_identities:
        raise RuntimeError("PVE and UniFi mTLS identities must be disjoint")
    executors, executor_extractor = _mtls_identities("PVE_BROKER_EXECUTORS_JSON")
    if executors & (clients | unifi_identities):
        raise RuntimeError(
            "PVE_BROKER_EXECUTORS_JSON is invalid: an executor must not be a PVE requester or a UniFi identity"
        )

    cert_signer: CaCertificateSigner | None = None
    if execution_mode == "ssh" and ca_key_path:
        cert_signer = CaCertificateSigner(
            ca_key_path,
            CertificateCommandBuilder(CertificatePolicy(source=cert_source)),
        )

    # The value is not echoed: a credential can land in the wrong variable.
    backend = os.environ.get("PVE_BROKER_NOTIFY_BACKEND", "") or "discord"
    if backend not in ("discord", "ntfy", "apprise"):
        raise RuntimeError("PVE_BROKER_NOTIFY_BACKEND is invalid: it must be discord, ntfy or apprise")
    token_path = os.environ.get("PVE_BROKER_NOTIFY_TOKEN_FILE", "")
    if token_path and backend == "discord":
        raise RuntimeError(
            "PVE_BROKER_NOTIFY_TOKEN_FILE needs PVE_BROKER_NOTIFY_BACKEND=ntfy or apprise, or remove the file"
        )
    try:
        token = read_login_file(token_path) if backend == "apprise" else read_token_file(token_path)
    except ValueError as exc:
        raise RuntimeError(f"PVE_BROKER_NOTIFY_TOKEN_FILE is invalid: {exc}") from None
    # A path, never the URL itself: the webhook URL is a credential.
    webhook_path = os.environ.get("PVE_BROKER_NOTIFY_WEBHOOK_FILE", "")
    notifier: Notifier | None
    try:
        if backend == "ntfy":
            notifier = NtfyNotifier.from_file(webhook_path, token)
        elif backend == "apprise":
            notifier = AppriseNotifier.from_file(webhook_path, token)
        else:
            notifier = DiscordNotifier.from_file(webhook_path)
    except ValueError as exc:
        raise RuntimeError(f"PVE_BROKER_NOTIFY_WEBHOOK_FILE is invalid: {exc}") from None
    if notifier is None:
        _LOG.info("approval notifications disabled: PVE_BROKER_NOTIFY_WEBHOOK_FILE is not set")

    pve_labels_path = os.environ.get("PVE_BROKER_LABELS_FILE", "")
    pve_labels: PveDisplayLabels | None = None
    if pve_labels_path:
        try:
            pve_labels = load_pve_labels(Path(pve_labels_path))
        except ValueError as exc:
            reason = "the file cannot be read as JSON" if exc.__cause__ else str(exc)
            raise RuntimeError(f"PVE_BROKER_LABELS_FILE is invalid: {reason}") from None

    operator_session_ttl = _integer_setting(
        "PVE_BROKER_OPERATOR_SESSION_TTL_SECONDS", DEFAULT_OPERATOR_SESSION_TTL_SECONDS,
        MIN_OPERATOR_SESSION_TTL_SECONDS, MAX_OPERATOR_SESSION_TTL_SECONDS,
    )
    approval_hold = _integer_setting(
        "PVE_BROKER_APPROVAL_HOLD_SECONDS", DEFAULT_APPROVAL_HOLD_SECONDS, 0, MAX_APPROVAL_HOLD_SECONDS
    )

    retentions: dict[str, int] = {}
    for name, minimum in _RETENTION_MINIMUMS.items():
        variable = f"PVE_BROKER_{name.upper()}_RETENTION_SECONDS"
        raw = os.environ.get(variable, "")
        if not raw:
            continue
        try:
            retentions[name] = int(raw)
            if str(retentions[name]) != raw.strip():
                raise ValueError("must be a plain integer")
        except ValueError:
            raise RuntimeError(f"{variable} is invalid: it must be a plain integer") from None
        if retentions[name] < minimum:
            raise RuntimeError(f"{variable} is invalid: {_retention_too_short(name)}")

    monitoring_token = ""
    monitoring_token_path = os.environ.get("PVE_BROKER_MONITORING_TOKEN_FILE", "")
    if monitoring_token_path:
        try:
            monitoring_token = monitoring.load_token(Path(monitoring_token_path))
        except ValueError as exc:
            raise RuntimeError(f"PVE_BROKER_MONITORING_TOKEN_FILE is invalid: {exc}") from None

    trust_client_address = _boolean_setting("PVE_BROKER_TRUST_CLIENT_ADDRESS_HEADER")
    admin_management = _boolean_setting("PVE_BROKER_ADMIN_MANAGEMENT_ENABLED")
    legacy_algorithms = _boolean_setting("PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS")
    try:
        signer = LeaseSigner.from_pem_file(key_path)
    except RuntimeError as exc:
        raise RuntimeError(f"PVE_BROKER_LEASE_KEY_PATH is invalid: {exc}") from None
    return Path(database_path), {
        "signer": signer,
        "extractor": extractor,
        "executor_extractor": executor_extractor,
        "cert_signer": cert_signer,
        "rp_id": rp_id,
        "origin": origin,
        "enrollment_key": enrollment_key,
        "enrollment_enabled": enrollment_enabled,
        "policy": policy,
        "execution_mode": execution_mode,
        "notifier": notifier,
        "unifi_policy": unifi_policy,
        "unifi_operator_token": unifi_operator_token,
        "pve_labels": pve_labels,
        "operator_session_ttl_seconds": operator_session_ttl,
        "trust_client_address": trust_client_address,
        "monitoring_token": monitoring_token,
        "pve_request_retention_seconds": retentions.get("request"),
        "audit_retention_seconds": retentions.get("audit"),
        "admin_management_enabled": admin_management,
        "passkey_legacy_algorithms": legacy_algorithms,
        "approval_hold_seconds": approval_hold,
    }


def create_broker_app_from_env() -> FastAPI:
    """Create an approval app from explicit deployment configuration.

    Deployment must provide a persistent, private Ed25519 lease key. The mTLS
    extractor deliberately remains rejecting until the separate TLS front-end
    adapter is configured; this prevents an accidental plain HTTP client path.
    """
    _show_log_lines()
    database, settings = read_settings()
    store = BrokerStore(database, settings["enrollment_key"])

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            store.close()

    try:
        return create_broker_app(store=store, lifespan=lifespan, **settings)
    except Exception:
        store.close()
        raise


# ---------------------------------------------------------------------------
# HTML templates
# ---------------------------------------------------------------------------

_ENROLLMENT_HTML_TEMPLATE = files(__package__).joinpath("templates/enrollment.html").read_text(encoding="utf-8")
_REGISTRATION_HTML_TEMPLATE = files(__package__).joinpath("templates/registration.html").read_text(encoding="utf-8")

"""Regression tests for the PVE SSH broker service.

Covers: default mTLS rejection, browser-only approval, altered public key,
wrong client identity, denial, approval, lease scope, one-time fetch gate,
source isolation, and audit integrity.
"""

from __future__ import annotations

import base64
import json
import re
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from callers import without_certificate_in_the_browser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient
from test_notifications import listener
from test_unifi import proposal

from privilege_broker.core.canonical import b64decode, b64encode
from privilege_broker.core.migrations import migrate
from privilege_broker.core.pickup import PVE_PICKUP_WINDOW_SECONDS
from privilege_broker.core.registrations import (
    RegistrationKey,
    begin_registration,
    complete_bootstrap,
    open_bootstrap,
)
from privilege_broker.pve import authorization as broker
from privilege_broker.pve import service as svc
from privilege_broker.unifi import UniFiPolicy

if TYPE_CHECKING:
    from fastapi import FastAPI as _FastAPI
    from httpx import Response as _Response

    from privilege_broker.pve.authorization import LeaseSigner as _LeaseSigner
    from privilege_broker.pve.authorization import RejectingExtractor as _RejectingExtractor
    from privilege_broker.pve.service import BrokerPasskey as _BrokerPasskey
    from privilege_broker.pve.service import BrokerStore as _BrokerStore
    from privilege_broker.pve.service import RegistrationResult as _RegistrationResult

# ---------------------------------------------------------------------------
# Real Ed25519 public keys for tests
# ---------------------------------------------------------------------------

_VALID_PUB_KEY = (
    Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
)
_ALT_PUB_KEY = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
_THIRD_PUB_KEY = (
    Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
)

# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------


_CERT_BUILDER = broker.CertificateCommandBuilder(broker.CertificatePolicy(source="192.0.2.0/24"))


@pytest.fixture
def resources():
    with ExitStack() as stack:
        yield stack


@pytest.fixture
def client_factory(resources):
    return lambda app: resources.enter_context(TestClient(app))


@pytest.fixture
def ca_key_path(tmp_path: Path) -> str:
    """Root-only Ed25519 CA private key for ssh-keygen signing tests."""
    key_path = tmp_path / "ca-key.pem"
    priv = Ed25519PrivateKey.generate()
    pem_bytes = priv.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
    key_path.write_bytes(pem_bytes)
    key_path.chmod(0o600)
    return str(key_path)


# ---------------------------------------------------------------------------
# Test fakes
# ---------------------------------------------------------------------------

_ENROLLMENT_KEY = "enrollment-key"
_ORIGIN = {"origin": "https://broker.example.test"}
_POLICY = broker.Policy(
    grants={
        action: frozenset({9001})
        for action in ("ct.reboot", "ct.start", "ct.stop", "ct.shutdown", "ct.snapshot", "ct.snapshot_prune")
    },
    snapshot_retention_days=7,
)


class FixedIdentityExtractor:
    """Stands in for mTLS verification: every request is this identity."""

    def __init__(self, source_ip: str, identity: str = "agent-demo") -> None:
        self._client = broker.VerifiedClient(identity=identity, source_ip=source_ip)

    def extract(self, request: object = None) -> object:
        without_certificate_in_the_browser(request)
        return self._client


def _assertion(challenge: bytes, credential_id: str = "credential-1") -> dict[str, object]:
    """Return a fake assertion with the client data of a browser."""
    client_data = json.dumps({"challenge": b64encode(challenge)}).encode()
    return {"id": credential_id, "proof": "verified", "response": {"clientDataJSON": b64encode(client_data)}}


def _registration(challenge: str) -> dict[str, object]:
    """Return a fake new passkey with the client data of a browser."""
    client_data = b64encode(json.dumps({"challenge": challenge}).encode())
    return {"proof": "registered", "response": {"clientDataJSON": client_data}}


def _begin_enrollment(store: _BrokerStore, now: int) -> tuple[RegistrationKey, dict[str, object]]:
    """Open an enrollment and return its key and a passkey for its challenge."""
    with store.transaction():
        key = open_bootstrap(store, "operator", now)
    return key, _registration(b64encode(begin_registration(store, key, now).challenge))


def _approve_in_browser(client: TestClient, request_id: str) -> _Response:
    """Do what the approval page does on a click."""
    url = f"/v1/broker/requests/{request_id}/approval"
    options = client.get(f"{url}/options")
    assert options.status_code == 200, options.text
    credential = _assertion(b64decode(options.json()["challenge"]))
    return client.post(url, json={"credential": credential}, headers=_ORIGIN)


class FakeVerifier:
    """Fake WebAuthn assertion verifier for tests."""

    def verify(self, credential: dict[str, object], challenge: bytes, passkey: _BrokerPasskey) -> tuple[str, int]:
        if credential != _assertion(challenge, passkey.credential_id):
            raise ValueError("WebAuthn verification failed")
        return passkey.operator, passkey.sign_count + 1


class FakeRegistrationVerifier:
    """Fake WebAuthn registration verifier for tests."""

    def verify(self, credential: dict[str, object], challenge: bytes, algorithms: object) -> _RegistrationResult:
        assert challenge
        if credential.get("proof") != "registered":
            raise ValueError("WebAuthn registration failed")
        return svc.RegistrationResult("new-credential", b"new-public-key", 1)


# ---------------------------------------------------------------------------
# Canonical request body helper
# ---------------------------------------------------------------------------


def _body(
    action: str = "ct.reboot",
    ct_id: int = 9001,
    reason: str = "Apply kernel update",
    requester: str = "test-operator",
    ssh_public_key: str = _VALID_PUB_KEY,
    self_reported_hostname: str = "agent-demo",
) -> dict[str, object]:
    return {
        "action": action,
        "ct_id": ct_id,
        "reason": reason,
        "requester": requester,
        "ssh_public_key": ssh_public_key,
        "self_reported_hostname": self_reported_hostname,
    }


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def store(tmp_path: Path, resources) -> _BrokerStore:
    s = svc.BrokerStore(tmp_path / "broker.sqlite3", _ENROLLMENT_KEY)
    resources.callback(s.close)
    migrate(s)
    s.add_passkey(svc.BrokerPasskey("credential-1", "operator", b"public-key", 0))
    return s


@pytest.fixture
def empty_store(tmp_path: Path, resources) -> _BrokerStore:
    store = svc.BrokerStore(tmp_path / "empty.sqlite3", _ENROLLMENT_KEY)
    resources.callback(store.close)
    migrate(store)
    return store


@pytest.fixture
def signer() -> _LeaseSigner:
    return broker.LeaseSigner.generate()


@pytest.fixture
def extractor() -> FixedIdentityExtractor:
    return FixedIdentityExtractor(identity="agent-demo", source_ip="192.0.2.10")


@pytest.fixture
def rejecting_extractor() -> _RejectingExtractor:
    return broker.RejectingExtractor()


@pytest.fixture
def alt_extractor() -> FixedIdentityExtractor:
    """Different mTLS identity for source-isolation tests."""
    return FixedIdentityExtractor(identity="intruder", source_ip="198.51.100.99")


@pytest.fixture
def app(store: _BrokerStore, signer: _LeaseSigner, extractor: FixedIdentityExtractor) -> _FastAPI:
    return svc.create_broker_app(
        policy=_POLICY,
        store=store,
        signer=signer,
        extractor=extractor,
        rp_id="broker.example.test",
        origin="https://broker.example.test",
        enrollment_key="enrollment-key",
        enrollment_enabled=True,
        verifier=FakeVerifier(),
        registration_verifier=FakeRegistrationVerifier(),
    )


@pytest.fixture
def client(app: _FastAPI, client_factory) -> TestClient:
    return client_factory(app)


# ===================================================================
# 1. Default mTLS rejection
# ===================================================================


@pytest.mark.parametrize("target", [True, 9001.0, "9001", None, []])
def test_http_target_must_be_a_real_integer(client, target):
    assert client.post("/v1/broker/requests", json={**_body(), "ct_id": target}).status_code == 422


@pytest.mark.parametrize("missing", ["store", "signer"])
def test_no_implicit_store_or_signer(store, signer, missing):
    arguments = {"store": store, "signer": signer, "policy": _POLICY}
    arguments[missing] = None
    with pytest.raises(ValueError, match="explicit store and lease signer"):
        svc.create_broker_app(**arguments)


def test_import_does_not_honor_legacy_autostart_or_load_private_state():
    result = subprocess.run(
        [sys.executable, "-I", "-c", "import privilege_broker.pve.service"],
        env={"PVE_BROKER_AUTOSTART": "1"},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr


def test_a_repeated_trusted_header_is_refused(store, signer, resources):
    app = svc.create_broker_app(
        policy=_POLICY,
        store=store,
        signer=signer,
        extractor=broker.TrustedProxyMtlsExtractor({"agent-demo": "192.0.2.10"}),
        rp_id="broker.example.test",
        origin="https://broker.example.test",
        verifier=FakeVerifier(),
    )
    client = resources.enter_context(TestClient(app, client=("127.0.0.1", 40000)))
    agent = {"x-pve-broker-mtls-identity": "agent-demo", "x-pve-broker-mtls-source-ip": "192.0.2.10"}
    for name, value in agent.items():
        repeated = [*agent.items(), (name, value)]
        assert client.post("/v1/broker/requests", json=_body(), headers=repeated).status_code == 403
    created = client.post("/v1/broker/requests", json=_body(), headers=agent)
    assert created.status_code == 201, created.text
    url = f"/v1/broker/requests/{created.json()['request_id']}"
    repeated = [*_ORIGIN.items(), *_ORIGIN.items()]
    assert client.post(f"{url}/denial", headers=repeated).status_code == 403
    assert client.post(f"{url}/denial", headers=_ORIGIN).status_code == 200


class TestDefaultMtlsRejection:
    """Every mTLS endpoint must reject when no verified extractor is supplied."""

    @pytest.fixture
    def app_no_mtls(self, store: _BrokerStore, signer: _LeaseSigner) -> _FastAPI:
        return svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=None,  # defaults to RejectingExtractor
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )

    @pytest.fixture
    def client_no_mtls(self, app_no_mtls: _FastAPI, client_factory) -> TestClient:
        return client_factory(app_no_mtls)

    def test_create_request_rejected(self, client_no_mtls: TestClient) -> None:
        resp = client_no_mtls.post("/v1/broker/requests", json=_body())
        assert resp.status_code == 403
        assert "mTLS" in resp.json()["detail"]

    def test_get_request_rejected(self, client_no_mtls: TestClient) -> None:
        resp = client_no_mtls.get("/v1/broker/requests/nonexistent")
        assert resp.status_code == 403

    def test_fetch_lease_rejected(self, client_no_mtls: TestClient) -> None:
        resp = client_no_mtls.get("/v1/broker/requests/nonexistent/lease")
        assert resp.status_code == 403

    def test_certificate_fetch_rejected(self, client_no_mtls: TestClient) -> None:
        resp = client_no_mtls.post(
            "/v1/broker/requests/nonexistent/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )
        assert resp.status_code == 403

    def test_cancel_rejected(self, client_no_mtls: TestClient) -> None:
        resp = client_no_mtls.post("/v1/broker/requests/nonexistent/cancel")
        assert resp.status_code == 403


# ===================================================================
# 2. Browser cannot fetch lease or certificate
# ===================================================================


class TestBrowserCannotFetchLease:
    """Browser/WebAuthn endpoints never return lease or certificate data."""

    def test_approval_page_shows_status_only(self, client: TestClient) -> None:
        # Create a request first
        resp = client.post("/v1/broker/requests", json=_body())
        assert resp.status_code == 201
        request_id = resp.json()["request_id"]

        # Approval page should exist and show details
        page_resp = client.get(f"/v1/broker/requests/{request_id}/approval")
        assert page_resp.status_code == 200
        assert "SSH public key fingerprint" in page_resp.text
        assert "lease" not in page_resp.text.lower()
        assert "# noqa" not in page_resp.text

    def test_approve_returns_only_status(self, client: TestClient) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        # Begin authentication

        # Approve
        approve_resp = _approve_in_browser(client, request_id)
        assert approve_resp.status_code == 200
        data = approve_resp.json()
        assert data == {"status": "approved"}
        # Browser must never receive lease data
        assert "lease" not in json.dumps(data)

    def test_deny_returns_only_status(self, client: TestClient) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        deny_resp = client.post(f"/v1/broker/requests/{request_id}/denial", headers=_ORIGIN)
        assert deny_resp.status_code == 200
        assert deny_resp.json() == {"status": "denied"}


# ===================================================================
# 3. Altered public key
# ===================================================================


class TestAlteredPublicKey:
    """Certificate fetch must reject a public key different from the original."""

    def test_different_key_fingerprint_rejected(self, client: TestClient, store: _BrokerStore) -> None:
        # Create request with _VALID_PUB_KEY
        resp = client.post("/v1/broker/requests", json=_body(ssh_public_key=_VALID_PUB_KEY))
        assert resp.status_code == 201
        request_id = resp.json()["request_id"]

        # Approve
        _approve_in_browser(client, request_id)

        # Try cert fetch with _ALT_PUB_KEY
        cert_resp = client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _ALT_PUB_KEY},
        )
        assert cert_resp.status_code == 409
        assert "fingerprint" in cert_resp.json()["detail"]


# ===================================================================
# 4. Wrong client identity
# ===================================================================


class TestWrongClientIdentity:
    """Non-matching mTLS identity must be rejected for lease/certificate fetch."""

    def _create_and_approve(self, store: _BrokerStore, signer: _LeaseSigner, client_factory) -> tuple[str, TestClient]:
        """Helper: create a request and approve it using the primary identity."""
        ext = FixedIdentityExtractor(identity="agent-demo", source_ip="192.0.2.10")
        app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=ext,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            enrollment_key="enrollment-key",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        c = client_factory(app)
        resp = c.post("/v1/broker/requests", json=_body())
        assert resp.status_code == 201
        request_id = resp.json()["request_id"]

        # Approve
        _approve_in_browser(c, request_id)
        return request_id, c

    def test_lease_fetch_with_wrong_identity(self, store: _BrokerStore, signer: _LeaseSigner, client_factory) -> None:
        request_id, _ = self._create_and_approve(store, signer, client_factory=client_factory)

        # Try fetching lease with a different identity
        intruder_ext = FixedIdentityExtractor(identity="intruder", source_ip="198.51.100.99")
        intruder_app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=intruder_ext,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        intruder_client = client_factory(intruder_app)
        lease_resp = intruder_client.get(f"/v1/broker/requests/{request_id}/lease")
        assert lease_resp.status_code == 409
        assert "original requester" in lease_resp.json()["detail"]

    def test_certificate_fetch_with_wrong_identity(
        self, store: _BrokerStore, signer: _LeaseSigner, client_factory
    ) -> None:
        request_id, _ = self._create_and_approve(store, signer, client_factory=client_factory)

        intruder_ext = FixedIdentityExtractor(identity="intruder", source_ip="198.51.100.99")
        intruder_app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=intruder_ext,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        intruder_client = client_factory(intruder_app)
        cert_resp = intruder_client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )
        assert cert_resp.status_code == 409
        assert "original requester" in cert_resp.json()["detail"]


# ===================================================================
# 5. Denial
# ===================================================================


class TestDenial:
    """WebAuthn denial must not create a lease and must block certificate fetch."""

    def test_denied_request_has_no_lease(self, client: TestClient, store: _BrokerStore) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        deny_resp = client.post(f"/v1/broker/requests/{request_id}/denial", headers=_ORIGIN)
        assert deny_resp.status_code == 200

        row = store.get_broker_request(request_id)
        assert row["status"] == "denied"
        assert row["lease_id"] is None
        assert row["lease_json"] is None

        lease_resp = client.get(f"/v1/broker/requests/{request_id}/lease")
        assert lease_resp.status_code == 409
        assert "not approved" in lease_resp.json()["detail"]

    def test_denied_request_cannot_fetch_certificate(self, client: TestClient) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        client.post(f"/v1/broker/requests/{request_id}/denial", headers=_ORIGIN)

        cert_resp = client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )
        assert cert_resp.status_code == 409
        # The "request is not approved" check fires before the "not_ready" path
        assert "not approved" in cert_resp.json()["detail"]


# ===================================================================
# 6. Approval pipeline
# ===================================================================


class TestApproval:
    """Full approval pipeline: create → approve → fetch lease → cert gate."""

    def _create_and_approve(self, client: TestClient, ssh_key: str = _VALID_PUB_KEY) -> str:
        resp = client.post("/v1/broker/requests", json=_body(ssh_public_key=ssh_key))
        assert resp.status_code == 201
        request_id = resp.json()["request_id"]
        _approve_in_browser(client, request_id)
        return request_id

    def test_create_returns_fingerprint(self, client: TestClient) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        assert resp.status_code == 201
        data = resp.json()
        assert data["status"] == "pending"
        assert data["ssh_fingerprint"].startswith("SHA256:")
        assert len(data["digest"]) == 64

    def test_full_approval_and_lease_fetch(self, client: TestClient, store: _BrokerStore) -> None:
        request_id = self._create_and_approve(client)

        # Verify stored state
        row = store.get_broker_request(request_id)
        assert row["status"] == "approved"
        assert row["approved_by"] == "operator"
        assert row["lease_id"] is not None
        assert row["lease_json"] is not None

        # Fetch lease via mTLS
        lease_resp = client.get(f"/v1/broker/requests/{request_id}/lease")
        assert lease_resp.status_code == 200
        lease = lease_resp.json()
        assert lease["profile"] == "operate"
        assert lease["action_classes"] == ["ct.reboot"]
        assert lease["target_cts"] == [9001]
        assert lease["audience"] == broker.BROKER_AUDIENCE
        assert lease["max_dispatches"] == 1
        assert lease["policy_version"] == broker.POLICY_VERSION
        assert "approval_binding" in lease
        assert "execution_binding" in lease
        assert "signature" in lease

    def test_certificate_fetch_returns_not_ready(self, client: TestClient) -> None:
        request_id = self._create_and_approve(client)

        cert_resp = client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )
        assert cert_resp.status_code == 200
        data = cert_resp.json()
        assert data["status"] == "not_ready"
        assert data["message"] == "certificate signing is not configured"

    def test_get_request_status_after_approval(self, client: TestClient) -> None:
        request_id = self._create_and_approve(client)

        status_resp = client.get(f"/v1/broker/requests/{request_id}")
        assert status_resp.status_code == 200
        data = status_resp.json()
        assert data["status"] == "approved"
        assert data["ssh_fingerprint"].startswith("SHA256:")
        assert data["certificate_fetched"] is False


# ===================================================================
# 7. Lease scope
# ===================================================================


class TestLeaseScope:
    """Verify the issued lease has correct scope."""

    def test_lease_has_operate_profile_and_ct9001(self, client: TestClient) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        _approve_in_browser(client, request_id)

        lease_resp = client.get(f"/v1/broker/requests/{request_id}/lease")
        lease = lease_resp.json()
        assert lease["profile"] == "operate"
        assert lease["action_classes"] == ["ct.reboot"]
        assert lease["target_cts"] == [9001]
        assert lease["audience"] == broker.BROKER_AUDIENCE
        assert lease["expires_at"] > lease["issued_at"]
        assert lease["max_dispatches"] == 1
        assert lease["policy_version"] == broker.POLICY_VERSION

    def test_lease_signature_verifiable(self, client: TestClient, signer: _LeaseSigner) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        _approve_in_browser(client, request_id)

        lease_resp = client.get(f"/v1/broker/requests/{request_id}/lease")
        lease_data = lease_resp.json()

        # Reconstruct CapabilityLease and verify signature
        lease = broker.CapabilityLease(
            lease_id=lease_data["lease_id"],
            profile=broker.CapabilityProfile(lease_data["profile"]),
            action_classes=tuple(lease_data["action_classes"]),
            target_cts=tuple(lease_data["target_cts"]),
            approval_id=lease_data["approval_id"],
            approval_binding=lease_data["approval_binding"],
            execution_binding=lease_data["execution_binding"],
            audience=lease_data["audience"],
            policy_version=lease_data["policy_version"],
            issued_at=lease_data["issued_at"],
            expires_at=lease_data["expires_at"],
            max_dispatches=lease_data["max_dispatches"],
            signature=broker.b64decode(lease_data["signature"]),
        )
        public_key = signer.private_key.public_key()
        claims = signer.verify_lease(lease, public_key)
        assert claims["profile"] == "operate"
        assert claims["policy_version"] == broker.POLICY_VERSION


# ===================================================================
# 8. Certificate placeholder gate
# ===================================================================


class TestCertificatePlaceholderGate:
    """The placeholder validates scope but does not consume a future certificate."""

    def test_certificate_gate_can_be_rechecked_before_signing(self, client: TestClient) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        _approve_in_browser(client, request_id)

        # The placeholder validates but cannot consume state before signing exists.
        first = client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )
        assert first.status_code == 200

        # A second gate check remains possible until real signing is implemented.
        second = client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )
        assert second.status_code == 200

    def test_certificate_fetched_flag_remains_clear_until_signing(
        self, client: TestClient, store: _BrokerStore
    ) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        _approve_in_browser(client, request_id)

        client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )

        row = store.get_broker_request(request_id)
        assert row["certificate_fetched"] == 0

    def test_status_stays_unfetched_until_signing(self, client: TestClient) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        _approve_in_browser(client, request_id)

        # Before fetch
        before = client.get(f"/v1/broker/requests/{request_id}").json()
        assert before["certificate_fetched"] is False

        client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )

        # The authorization gate does not claim that a certificate exists.
        after = client.get(f"/v1/broker/requests/{request_id}").json()
        assert after["certificate_fetched"] is False


# ===================================================================
# 9. Source isolation
# ===================================================================


class TestSourceIsolation:
    """Different mTLS identity cannot access another's request."""

    def test_different_identity_cannot_read_request(
        self, store: _BrokerStore, signer: _LeaseSigner, client_factory
    ) -> None:
        # Create request with agent-demo
        ext1 = FixedIdentityExtractor(identity="agent-demo", source_ip="192.0.2.10")
        app1 = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=ext1,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        c1 = client_factory(app1)
        resp = c1.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        # Try reading with different identity
        ext2 = FixedIdentityExtractor(identity="other-agent", source_ip="198.51.100.50")
        app2 = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=ext2,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        c2 = client_factory(app2)
        get_resp = c2.get(f"/v1/broker/requests/{request_id}")
        assert get_resp.status_code == 403

    def test_same_identity_different_source_cannot_read_request(
        self, store: _BrokerStore, signer: _LeaseSigner, client_factory
    ) -> None:
        primary = FixedIdentityExtractor(identity="agent-demo", source_ip="192.0.2.10")
        primary_app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=primary,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        request_id = client_factory(primary_app).post("/v1/broker/requests", json=_body()).json()["request_id"]

        changed_source = FixedIdentityExtractor(identity="agent-demo", source_ip="192.0.2.11")
        changed_source_app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=changed_source,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        assert client_factory(changed_source_app).get(f"/v1/broker/requests/{request_id}").status_code == 403


# ===================================================================
# Agent-facing status contract (OpenSpec task 3.3, issue #7)
# ===================================================================


class TestAgentStatusContract:
    """The mTLS status view keeps approval and execution states distinct.

    An approved request is authorized but not executed; the broker never
    derives an execution outcome from approval, lease fetch or certificate
    issuance, and cross-identity reads are refused without disclosure.
    """

    def _create(self, client: TestClient) -> str:
        resp = client.post("/v1/broker/requests", json=_body())
        assert resp.status_code == 201
        return resp.json()["request_id"]

    def _create_and_approve(self, client: TestClient) -> str:
        request_id = self._create(client)
        _approve_in_browser(client, request_id)
        return request_id

    def test_status_view_shape_and_contract_enums(self, client: TestClient) -> None:
        request_id = self._create(client)
        data = client.get(f"/v1/broker/requests/{request_id}").json()
        assert set(data) == {
            "request_id",
            "action",
            "ct_id",
            "reason",
            "execution_mode",
            "status",
            "execution_state",
            "execution_report",
            "expires_at",
            "ssh_fingerprint",
            "digest",
            "certificate_fetched",
            "pickup_state",
            "pickup_deadline",
            "poll_after_seconds",
        }
        assert data["status"] in svc.APPROVAL_STATES
        assert data["execution_state"] == "not_executed"
        assert data["execution_state"] in svc.EXECUTION_STATES

    def test_contract_vocabularies_are_closed_and_disjoint(self) -> None:
        # Approval states and execution states never overlap, so an approved
        # request can never be relabelled as an execution outcome.
        assert svc.APPROVAL_STATES == frozenset({"pending", "approved", "denied", "expired", "cancelled"})
        assert svc.EXECUTION_STATES == frozenset(
            {"not_executed", "claimed", "awaiting_report", "executing", "succeeded", "failed", "refused", "uncertain"}
        )
        assert not svc.APPROVAL_STATES & svc.EXECUTION_STATES

    def test_approved_is_authorized_but_not_executed(self, client: TestClient) -> None:
        request_id = self._create_and_approve(client)

        data = client.get(f"/v1/broker/requests/{request_id}").json()
        assert data["status"] == "approved"
        assert data["execution_state"] == "not_executed"
        assert data["certificate_fetched"] is False

        # The certificate gate is an authorization event, not execution.
        cert_resp = client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )
        assert cert_resp.status_code == 200
        after = client.get(f"/v1/broker/requests/{request_id}").json()
        assert after["status"] == "approved"
        assert after["execution_state"] == "not_executed"

        payload = json.dumps(after)
        assert "succeeded" not in payload
        assert "completed" not in payload

    def test_lifecycle_states_stay_distinguishable(self, client: TestClient, store: _BrokerStore) -> None:
        pending_id = self._create(client)
        approved_id = self._create_and_approve(client)

        denied_id = self._create(client)
        client.post(f"/v1/broker/requests/{denied_id}/denial", headers=_ORIGIN)

        cancelled_id = self._create(client)
        assert client.post(f"/v1/broker/requests/{cancelled_id}/cancel").status_code == 200

        expired_id = self._create(client)
        # Reading past the deadline flips and persists the terminal state.
        assert store.get_broker_request(expired_id, now=int(time.time()) + 10_000)["status"] == "expired"

        seen = {}
        for request_id in (pending_id, approved_id, denied_id, cancelled_id, expired_id):
            data = client.get(f"/v1/broker/requests/{request_id}").json()
            seen[data["status"]] = data["execution_state"]
        assert seen == {
            "pending": "not_executed",
            "approved": "not_executed",
            "denied": "not_executed",
            "cancelled": "not_executed",
            "expired": "not_executed",
        }

    def test_cross_identity_read_is_refused_without_disclosure(
        self, store: _BrokerStore, signer: _LeaseSigner, client_factory
    ) -> None:
        ext1 = FixedIdentityExtractor(identity="agent-demo", source_ip="192.0.2.10")
        app1 = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=ext1,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        request_id = client_factory(app1).post("/v1/broker/requests", json=_body()).json()["request_id"]

        ext2 = FixedIdentityExtractor(identity="intruder", source_ip="198.51.100.99")
        app2 = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=ext2,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        resp = client_factory(app2).get(f"/v1/broker/requests/{request_id}")
        assert resp.status_code == 403
        assert resp.json() == {"detail": "access denied", "code": "access_denied"}

    def test_status_view_fails_closed_on_unknown_state(self, client: TestClient, store: _BrokerStore) -> None:
        request_id = self._create(client)
        row = store.get_broker_request(request_id)
        # A regression that relabelled approval as an execution outcome must
        # be rejected, not passed through to the agent.
        with pytest.raises(ValueError, match="unknown broker request state"):
            svc._agent_status_view({**row, "status": "succeeded"})
        with pytest.raises(ValueError, match="unknown broker request state"):
            svc._agent_status_view({**row, "status": "completed"})

    def test_status_view_never_claims_execution_even_with_certificate(
        self, client: TestClient, store: _BrokerStore
    ) -> None:
        request_id = self._create_and_approve(client)
        row = store.get_broker_request(request_id)
        row["certificate_fetched"] = 1
        view = svc._agent_status_view(row)
        assert view["status"] == "approved"
        assert (view["execution_state"], view["execution_report"]) == ("awaiting_report", None)


# ===================================================================
# 10. Health endpoint
# ===================================================================


class TestHealth:
    def test_health_ok(self, client: TestClient) -> None:
        assert client.get("/health").json() == {"status": "ok"}


# ===================================================================
# 11. Rate limiting
# ===================================================================


class TestRateLimiting:
    def test_headers_present_on_limited_endpoint_and_absent_on_health(self, client: TestClient) -> None:
        request_response = client.post("/v1/broker/requests", json=_body())
        request_id = request_response.json()["request_id"]

        approval_response = client.get(f"/v1/broker/requests/{request_id}/approval")
        assert approval_response.status_code == 200
        assert "X-RateLimit-Limit" in approval_response.headers

        health_response = client.get("/health")
        assert "X-RateLimit-Limit" not in health_response.headers

    def test_denial_limit_returns_429_with_retry_after(self, client: TestClient) -> None:
        request_id = client.post("/v1/broker/requests", json=_body()).json()["request_id"]
        denial_path = f"/v1/broker/requests/{request_id}/denial"

        assert client.post(denial_path, headers=_ORIGIN).status_code == 200
        assert client.post(denial_path, headers=_ORIGIN).status_code == 409
        assert client.post(denial_path, headers=_ORIGIN).status_code == 409
        limited_response = client.post(denial_path, headers=_ORIGIN)

        assert limited_response.status_code == 429
        assert "Retry-After" in limited_response.headers


def test_factory_from_env_requires_persistent_broker_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "PVE_BROKER_DATABASE",
        "PVE_BROKER_LEASE_KEY_PATH",
        "PVE_BROKER_RP_ID",
        "PVE_BROKER_ORIGIN",
        "PVE_BROKER_ENROLLMENT_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(RuntimeError, match="runtime configuration is incomplete"):
        svc.create_broker_app_from_env()


# ===================================================================
# 11. Passkey enrollment
# ===================================================================


class TestPasskeyEnrollment:
    @pytest.fixture
    def enrollment_client(
        self, empty_store: _BrokerStore, signer: _LeaseSigner, extractor: FixedIdentityExtractor, client_factory
    ) -> tuple[TestClient, _BrokerStore]:
        app = svc.create_broker_app(
            policy=_POLICY,
            store=empty_store,
            signer=signer,
            extractor=extractor,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            enrollment_key="enrollment-key",
            enrollment_enabled=True,
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        return client_factory(app), empty_store

    def test_enrollment_requires_key(self, enrollment_client: tuple[TestClient, _BrokerStore]) -> None:
        client, _ = enrollment_client
        resp = client.post("/v1/broker/enrollments", json={"operator": "test-operator"})
        assert resp.status_code == 401

    def test_enrollment_is_disabled_by_default(
        self, empty_store: _BrokerStore, signer: _LeaseSigner, extractor: FixedIdentityExtractor, client_factory
    ) -> None:
        app = svc.create_broker_app(
            policy=_POLICY,
            store=empty_store,
            signer=signer,
            extractor=extractor,
            enrollment_key="enrollment-key",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        response = client_factory(app).post(
            "/v1/broker/enrollments",
            json={"operator": "test-operator"},
            headers={"X-Broker-Enrollment-Key": "enrollment-key"},
        )
        assert response.status_code == 404

    def test_enrollment_is_hidden_after_a_passkey_exists(self, client: TestClient) -> None:
        response = client.post(
            "/v1/broker/enrollments",
            json={"operator": "test-operator"},
            headers={"X-Broker-Enrollment-Key": "enrollment-key"},
        )
        assert response.status_code == 404

    def test_has_passkey(self, empty_store: _BrokerStore) -> None:
        assert empty_store.has_passkey() is False
        empty_store.add_passkey(svc.BrokerPasskey("credential", "operator", b"key", 0))
        assert empty_store.has_passkey() is True

    def test_consume_bootstrap_is_atomic(self, empty_store: _BrokerStore) -> None:
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(
                executor.map(
                    empty_store.consume_bootstrap,
                    ("enrollment-key", "enrollment-key"),
                )
            )
        assert sorted(results) == [False, True]

    def test_rejected_bootstrap_is_audited(self, enrollment_client: tuple[TestClient, _BrokerStore]) -> None:
        client, store = enrollment_client
        response = client.post(
            "/v1/broker/enrollments",
            json={"operator": "test-operator"},
            headers={"X-Broker-Enrollment-Key": "wrong-key"},
        )
        assert response.status_code == 401
        assert "enrollment_bootstrap_rejected" in [event["event"] for event in store.audit_events("bootstrap")]

    def test_enrollment_flow(self, enrollment_client: tuple[TestClient, _BrokerStore]) -> None:
        client, store = enrollment_client
        # Begin enrollment
        resp = client.post(
            "/v1/broker/enrollments",
            json={"operator": "test-operator"},
            headers={"X-Broker-Enrollment-Key": "enrollment-key"},
        )
        assert resp.status_code == 201
        enrollment_id = resp.json()["enrollment_id"]

        # Options
        opts_resp = client.get(f"/v1/broker/enrollments/{enrollment_id}/options")
        assert opts_resp.status_code == 200
        # ML-DSA-87, -65, -44, RS256, ES256, EdDSA: a new webauthn default must not extend this list.
        assert [item["alg"] for item in opts_resp.json()["pubKeyCredParams"]] == [-50, -49, -48, -257, -7, -8]

        # Complete
        credential = _registration(opts_resp.json()["challenge"])
        complete_resp = client.post(
            f"/v1/broker/enrollments/{enrollment_id}/complete",
            json={"credential": credential},
            headers=_ORIGIN,
        )
        assert complete_resp.status_code == 200
        assert complete_resp.json()["status"] == "enrolled"
        event_types = [event["event"] for event in store.audit_events(enrollment_id)]
        assert "enrollment_bootstrap_completed" in event_types

        # Second completion fails
        retry = client.post(
            f"/v1/broker/enrollments/{enrollment_id}/complete",
            json={"credential": credential},
            headers=_ORIGIN,
        )
        assert retry.status_code == 409

    def test_enrollment_page_serves_html(self, enrollment_client: tuple[TestClient, _BrokerStore]) -> None:
        client, _ = enrollment_client
        resp = client.post(
            "/v1/broker/enrollments",
            json={"operator": "test-operator"},
            headers={"X-Broker-Enrollment-Key": "enrollment-key"},
        )
        enrollment_id = resp.json()["enrollment_id"]

        page = client.get(f"/v1/broker/enroll/{enrollment_id}")
        assert page.status_code == 200
        assert "Enroll broker passkey" in page.text
        assert "# noqa" not in page.text


# ===================================================================
# 12. Request validation
# ===================================================================


class TestRequestValidation:
    def test_invalid_action_rejected(self, client: TestClient) -> None:
        resp = client.post(
            "/v1/broker/requests",
            json=_body(action="invalid_action"),
        )
        assert resp.status_code == 409
        assert resp.json()["detail"] == ("action 'invalid_action' on CT 9001 is not permitted by the operate policy")

    def test_excluded_action_rejected(self, client: TestClient) -> None:
        resp = client.post(
            "/v1/broker/requests",
            json=_body(action="ct.destroy"),
        )
        assert resp.status_code == 409
        assert "excluded" in resp.json()["detail"]

    def test_wrong_ct_rejected(self, client: TestClient) -> None:
        resp = client.post(
            "/v1/broker/requests",
            json=_body(ct_id=9900),
        )
        assert resp.status_code == 409
        assert resp.json()["detail"] == ("action 'ct.reboot' on CT 9900 is not permitted by the operate policy")

    def test_empty_public_key_rejected_through_broker(self, store: _BrokerStore) -> None:
        """The core broker rejects empty/bad public keys."""
        with pytest.raises(ValueError, match="at least two space-separated parts"):
            broker.create_request(
                action="ct.reboot",
                ct_id=9001,
                reason="test",
                requester="user",
                observed_source_ip="198.51.100.1",
                mtls_identity="agent",
                ssh_public_key="",
            )


# ===================================================================
# 13. Cancel
# ===================================================================


class TestCancel:
    def test_cancel_by_original_requester(self, client: TestClient) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        cancel_resp = client.post(f"/v1/broker/requests/{request_id}/cancel")
        assert cancel_resp.status_code == 200
        assert cancel_resp.json() == {"status": "cancelled"}

    def test_cancel_by_different_identity_fails(
        self, store: _BrokerStore, signer: _LeaseSigner, client_factory
    ) -> None:
        ext = FixedIdentityExtractor(identity="agent-demo", source_ip="192.0.2.10")
        app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=ext,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        c = client_factory(app)
        resp = c.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        # Different identity attempts cancel
        intruder_ext = FixedIdentityExtractor(identity="intruder", source_ip="198.51.100.99")
        intruder_app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=intruder_ext,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        intruder_client = client_factory(intruder_app)
        cancel_resp = intruder_client.post(f"/v1/broker/requests/{request_id}/cancel")
        assert cancel_resp.status_code == 409
        assert "original requester" in cancel_resp.json()["detail"]

    def test_cancel_approved_request_fails(self, client: TestClient) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        # Approve first
        _approve_in_browser(client, request_id)

        # Cancel should fail since status is 'approved', not 'pending'
        cancel_resp = client.post(f"/v1/broker/requests/{request_id}/cancel")
        assert cancel_resp.status_code == 409
        assert "cannot be cancelled" in cancel_resp.json()["detail"]


# ===================================================================
# 14. Audit events
# ===================================================================


class TestAudit:
    def test_audit_records_required_fields(self, client: TestClient, store: _BrokerStore) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        events = store.audit_events(request_id)
        assert len(events) == 1
        event = events[0]
        assert event["event"] == "request_created"
        assert "fingerprint" in event["summary"]
        assert "agent-demo" in event["summary"]

    def test_audit_on_approval(self, client: TestClient, store: _BrokerStore) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        _approve_in_browser(client, request_id)

        events = store.audit_events(request_id)
        event_types = [e["event"] for e in events]
        assert "request_created" in event_types
        assert "approval_challenge_created" in event_types
        assert "request_approved" in event_types
        approved_event = [e for e in events if e["event"] == "request_approved"][0]
        assert "operator" in approved_event["summary"]
        assert "lease" in approved_event["summary"]
        assert "fingerprint" in approved_event["summary"]

    def test_audit_on_denial(self, client: TestClient, store: _BrokerStore) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        client.post(f"/v1/broker/requests/{request_id}/denial", headers=_ORIGIN)

        events = store.audit_events(request_id)
        event_types = [e["event"] for e in events]
        assert "request_denied" in event_types

    def test_audit_on_certificate_fetch(self, client: TestClient, store: _BrokerStore) -> None:
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        _approve_in_browser(client, request_id)
        client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )

        events = store.audit_events(request_id)
        event_types = [e["event"] for e in events]
        assert "certificate_gate_checked" in event_types
        fetch_event = [e for e in events if e["event"] == "certificate_gate_checked"][0]
        assert "fingerprint" in fetch_event["summary"]
        assert "agent-demo" in fetch_event["summary"]

    def test_audit_no_secrets_in_summary(self, client: TestClient, store: _BrokerStore) -> None:
        """Verify audit summaries contain no secret values (private keys, tokens)."""
        resp = client.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        _approve_in_browser(client, request_id)
        client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )

        for event in store.audit_events(request_id):
            summary = event["summary"]
            # Should contain fingerprint but not the full key
            if "fingerprint" in summary:
                assert re.search(r"SHA256:[A-Za-z0-9+/=]+", summary)
            # Should NOT contain base64-encoded private key parts
            assert "AAAAC3NzaC1lZDI1NTE5" not in summary
            assert "private" not in summary.lower()


# ===================================================================
# 15. No requests without passkey
# ===================================================================


class TestNoPasskey:
    def test_no_passkey_cannot_begin_auth(
        self, empty_store: _BrokerStore, signer: _LeaseSigner, client_factory
    ) -> None:
        ext = FixedIdentityExtractor(identity="agent-demo", source_ip="192.0.2.10")
        app = svc.create_broker_app(
            policy=_POLICY,
            store=empty_store,
            signer=signer,
            extractor=ext,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
        )
        c = client_factory(app)
        resp = c.post("/v1/broker/requests", json=_body())
        request_id = resp.json()["request_id"]

        opts_resp = c.get(f"/v1/broker/requests/{request_id}/approval/options")
        assert opts_resp.status_code == 409
        assert "no registered passkeys" in opts_resp.json()["detail"]


# ===================================================================
# 16. Module has no PVE nor SSH transport path
# ===================================================================


class TestModuleIsolation:
    def test_approval_does_not_execute_an_operation(self, client: TestClient, monkeypatch) -> None:
        def forbidden(*args, **kwargs):
            raise AssertionError("approval must not execute a command or connect to a target")

        monkeypatch.setattr(subprocess, "run", forbidden)
        monkeypatch.setattr("socket.socket.connect", forbidden)
        created = client.post("/v1/broker/requests", json=_body())
        assert created.status_code == 201
        request_id = created.json()["request_id"]
        assert client.get(f"/v1/broker/requests/{request_id}/approval/options").status_code == 200
        approved = _approve_in_browser(client, request_id)
        assert approved.json() == {"status": "approved"}
        lease = client.get(f"/v1/broker/requests/{request_id}/lease")
        assert lease.status_code == 200
        assert lease.json()["signature"]
        certificate = client.post(
            f"/v1/broker/requests/{request_id}/certificate", json={"ssh_public_key": _VALID_PUB_KEY}
        )
        assert certificate.json()["status"] == "not_ready"


# ===================================================================
# 12. CaCertificateSigner
# ===================================================================


class TestCaCertificateSigner:
    """Real ssh-keygen signing through the CaCertificateSigner class."""

    def test_sign_returns_certificate(self, ca_key_path: str) -> None:
        signer = svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER)
        cert = signer.sign(_VALID_PUB_KEY, "1")
        assert cert.startswith("ssh-ed25519-cert-v01@openssh.com")

    def test_invalid_public_key_rejected(self, ca_key_path: str) -> None:
        signer = svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER)
        with pytest.raises(ValueError, match="invalid SSH public key"):
            signer.sign("not-a-key", "1")

    def test_wrong_key_type_rejected(self, ca_key_path: str) -> None:
        signer = svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER)
        rsa_key = _RSA_PUB_KEY
        with pytest.raises(ValueError, match="only Ed25519"):
            signer.sign(rsa_key, "1")

    def test_ca_key_not_found(self) -> None:
        signer = svc.CaCertificateSigner("/nonexistent/ca-key.pem", builder=_CERT_BUILDER)
        with pytest.raises(RuntimeError, match="CA key not found"):
            signer.sign(_VALID_PUB_KEY, "1")

    def test_serial_must_be_alphanumeric(self, ca_key_path: str) -> None:
        signer = svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER)
        with pytest.raises(ValueError, match="serial"):
            signer.sign(_VALID_PUB_KEY, ";rm -rf /")


# ===================================================================
# 13. Real certificate issuance (integration)
# ===================================================================


class TestRealCertificateIssuance:
    """End-to-end certificate issuance through the broker service."""

    @pytest.fixture
    def cert_client(
        self,
        store: _BrokerStore,
        signer: _LeaseSigner,
        extractor: FixedIdentityExtractor,
        ca_key_path: str,
        client_factory,
    ) -> TestClient:
        cert_signer = svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER)
        app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=extractor,
            rp_id="broker.example.test",
            origin="https://broker.example.test",
            enrollment_key="enrollment-key",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
            cert_signer=cert_signer,
        )
        return client_factory(app)

    def test_full_issuance_flow(
        self,
        cert_client: TestClient,
        store: _BrokerStore,
        signer: _LeaseSigner,
    ) -> None:
        now = int(time.time())
        body = _body()
        req_resp = cert_client.post("/v1/broker/requests", json=body)
        assert req_resp.status_code == 201
        request_id = req_resp.json()["request_id"]

        challenge, _ = store.begin_authentication(request_id, now=now)
        passkeys = store.connection.execute("SELECT * FROM broker_passkeys").fetchall()
        assert len(passkeys) >= 1
        passkey = svc.BrokerPasskey(
            passkeys[0]["credential_id"],
            passkeys[0]["operator"],
            passkeys[0]["public_key"],
            passkeys[0]["sign_count"],
        )

        factory = broker.LeaseFactory(signer, _POLICY)
        store.approve(
            request_id,
            _assertion(challenge, passkey.credential_id),
            verifier=FakeVerifier(),
            lease_factory=factory,
            now=now,
        )

        fetch_body = {"ssh_public_key": _VALID_PUB_KEY}
        cert_resp = cert_client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json=fetch_body,
        )
        assert cert_resp.status_code == 200
        data = cert_resp.json()
        assert data["status"] == "issued"
        assert data["certificate"].startswith("ssh-ed25519-cert-v01@openssh.com")
        assert isinstance(data["expires_at"], int)

    def test_second_fetch_returns_409(
        self,
        cert_client: TestClient,
        store: _BrokerStore,
        signer: _LeaseSigner,
        ca_key_path: str,
        extractor: FixedIdentityExtractor,
    ) -> None:
        now = int(time.time())
        body = _body()
        req_resp = cert_client.post("/v1/broker/requests", json=body)
        assert req_resp.status_code == 201
        request_id = req_resp.json()["request_id"]

        challenge, _ = store.begin_authentication(request_id, now=now)
        passkeys = store.connection.execute("SELECT * FROM broker_passkeys").fetchall()
        passkey = svc.BrokerPasskey(
            passkeys[0]["credential_id"],
            passkeys[0]["operator"],
            passkeys[0]["public_key"],
            passkeys[0]["sign_count"],
        )

        factory = broker.LeaseFactory(signer, _POLICY)
        store.approve(
            request_id,
            _assertion(challenge, passkey.credential_id),
            verifier=FakeVerifier(),
            lease_factory=factory,
            now=now,
        )

        r1 = cert_client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )
        assert r1.status_code == 200

        r2 = cert_client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )
        assert r2.status_code == 409

    @pytest.mark.parametrize("client_serial", ["42", "609be8c1"])
    def test_certificate_serial_is_assigned_by_the_broker(
        self,
        cert_client: TestClient,
        store: _BrokerStore,
        signer: _LeaseSigner,
        tmp_path: Path,
        client_serial: str,
    ) -> None:
        """A caller-supplied serial is ignored, well-formed or not.

        The serial used to come from the worker's clock, so two workers -- or
        one worker within a second -- could issue duplicates, and a malformed
        one died inside ssh-keygen. The broker now picks it and records it.
        """
        request_id = cert_client.post("/v1/broker/requests", json=_body()).json()["request_id"]
        challenge, passkeys = store.begin_authentication(request_id)
        store.approve(
            request_id,
            _assertion(challenge, passkeys[0].credential_id),
            verifier=FakeVerifier(),
            lease_factory=broker.LeaseFactory(signer, _POLICY),
        )

        response = cert_client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY, "serial": client_serial},
        )

        assert response.status_code == 200
        cert_path = tmp_path / "issued-cert.pub"
        cert_path.write_text(response.json()["certificate"] + "\n")
        listing = subprocess.run(
            ["ssh-keygen", "-L", "-f", str(cert_path)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        issued_serial = int(re.search(r"Serial: (\d+)", listing).group(1))  # type: ignore[union-attr]
        recorded = store.get_broker_request(request_id)["certificate_serial"]
        assert issued_serial == recorded
        assert str(issued_serial) != client_serial
        issued_event = [e for e in store.audit_events(request_id) if e["event"] == "certificate_issued"]
        assert f"serial {recorded}" in issued_event[0]["summary"]

    def test_certificate_fetch_after_expiry_is_rejected(
        self,
        store: _BrokerStore,
        signer: _LeaseSigner,
        extractor: FixedIdentityExtractor,
        ca_key_path: str,
    ) -> None:
        now = 1_000_000
        _, request_id, _ = store.create_broker_request(
            "ct.reboot",
            9001,
            "expire certificate request",
            "test-operator",
            "agent-demo",
            extractor.extract(),
            _VALID_PUB_KEY,
            policy=_POLICY,
            now=now,
        )
        challenge, passkeys = store.begin_authentication(request_id, now=now)
        store.approve(
            request_id,
            _assertion(challenge, passkeys[0].credential_id),
            verifier=FakeVerifier(),
            lease_factory=broker.LeaseFactory(signer, _POLICY),
            now=now,
        )

        with pytest.raises(ValueError, match="request has expired"):
            store.fetch_certificate_gate(
                request_id,
                extractor.extract(),
                _VALID_PUB_KEY,
                cert_signer=svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER),
                now=now + svc.BROKER_GRANT_TTL_SECONDS + 1,
            )

    def test_concurrent_certificate_fetch_issues_once(
        self,
        store: _BrokerStore,
        signer: _LeaseSigner,
        extractor: FixedIdentityExtractor,
        ca_key_path: str,
    ) -> None:
        now = int(time.time())
        _, request_id, _ = store.create_broker_request(
            "ct.reboot",
            9001,
            "concurrent certificate request",
            "test-operator",
            "agent-demo",
            extractor.extract(),
            _VALID_PUB_KEY,
            policy=_POLICY,
            now=now,
        )
        challenge, passkeys = store.begin_authentication(request_id, now=now)
        store.approve(
            request_id,
            _assertion(challenge, passkeys[0].credential_id),
            verifier=FakeVerifier(),
            lease_factory=broker.LeaseFactory(signer, _POLICY),
            now=now,
        )
        cert_signer = svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER)

        def fetch() -> str:
            return store.fetch_certificate_gate(
                request_id,
                extractor.extract(),
                _VALID_PUB_KEY,
                cert_signer=cert_signer,
                now=now,
            )

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(fetch) for _ in range(2)]

        results = []
        errors = []
        for future in futures:
            try:
                results.append(future.result())
            except ValueError as exc:
                errors.append(str(exc))

        assert len(results) == 1
        assert results[0].startswith("ssh-ed25519-cert-v01@openssh.com")
        assert errors == ["certificate has already been fetched"]


# ===================================================================
# Negative matrix — broker-level rejection tests
# ===================================================================


_RSA_PUB_KEY = (
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    .public_key()
    .public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    .decode()
)


class TestRejectWrongKeyFormat:
    def test_rsa_key_rejected_on_request_creation(
        self,
        client: TestClient,
    ) -> None:
        r = client.post(
            "/v1/broker/requests",
            json=_body(ssh_public_key=_RSA_PUB_KEY),
        )
        assert r.status_code == 409

    def test_garbage_key_rejected(
        self,
        client: TestClient,
    ) -> None:
        r = client.post(
            "/v1/broker/requests",
            json=_body(ssh_public_key="not-a-valid-key"),
        )
        assert r.status_code == 409

    def test_certificate_fetch_rejects_wrong_public_key(
        self,
        store: _BrokerStore,
        signer: _LeaseSigner,
        extractor: FixedIdentityExtractor,
        ca_key_path: str,
        client_factory,
    ) -> None:
        cert_app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=extractor,
            rp_id="localhost",
            origin="http://localhost",
            cert_signer=svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER),
        )
        cert_client = client_factory(cert_app)

        resp = cert_client.post("/v1/broker/requests", json=_body())
        assert resp.status_code == 201
        request_id = resp.json()["request_id"]

        challenge, _ = store.begin_authentication(request_id)
        passkeys = store.connection.execute("SELECT * FROM broker_passkeys").fetchall()
        passkey = svc.BrokerPasskey(
            passkeys[0]["credential_id"],
            passkeys[0]["operator"],
            passkeys[0]["public_key"],
            passkeys[0]["sign_count"],
        )
        factory = broker.LeaseFactory(signer, _POLICY)
        store.approve(
            request_id,
            _assertion(challenge, passkey.credential_id),
            verifier=FakeVerifier(),
            lease_factory=factory,
        )

        r = cert_client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _THIRD_PUB_KEY},
        )
        assert r.status_code == 409
        assert "fingerprint" in json.loads(r.text)["detail"].lower()


class TestCertificateGateResilience:
    def test_wrong_key_does_not_consume_cert_gate(
        self,
        store: _BrokerStore,
        signer: _LeaseSigner,
        extractor: FixedIdentityExtractor,
        ca_key_path: str,
        client_factory,
    ) -> None:
        cert_app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=extractor,
            rp_id="localhost",
            origin="http://localhost",
            cert_signer=svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER),
        )
        cert_client = client_factory(cert_app)

        resp = cert_client.post("/v1/broker/requests", json=_body())
        assert resp.status_code == 201
        request_id = resp.json()["request_id"]

        challenge, _ = store.begin_authentication(request_id)
        passkeys = store.connection.execute("SELECT * FROM broker_passkeys").fetchall()
        p = svc.BrokerPasskey(
            passkeys[0]["credential_id"],
            passkeys[0]["operator"],
            passkeys[0]["public_key"],
            passkeys[0]["sign_count"],
        )
        factory = broker.LeaseFactory(signer, _POLICY)
        store.approve(
            request_id,
            _assertion(challenge, p.credential_id),
            verifier=FakeVerifier(),
            lease_factory=factory,
        )

        # First: wrong key → rejected
        r1 = cert_client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _THIRD_PUB_KEY},
        )
        assert r1.status_code == 409

        # Second: correct key → still works (gate not consumed by wrong key)
        r2 = cert_client.post(
            f"/v1/broker/requests/{request_id}/certificate",
            json={"ssh_public_key": _VALID_PUB_KEY},
        )
        assert r2.status_code == 200
        assert r2.json()["status"] == "issued"


def _approved_request(store, signer, extractor, public_key=_VALID_PUB_KEY) -> str:
    _, request_id, _ = store.create_broker_request(
        "ct.reboot", 9001, "key binding", "operator", "agent-demo", extractor.extract(), public_key, policy=_POLICY
    )
    challenge, _ = store.begin_authentication(request_id)
    store.approve(
        request_id,
        _assertion(challenge),
        FakeVerifier(),
        broker.LeaseFactory(signer, _POLICY),
    )
    return request_id


class TestCertificateKeyBinding:
    """The approved, stored and certified keys are the same key."""

    def test_comment_is_accepted_but_not_stored(self, store, extractor) -> None:
        canonical, request_id, _ = store.create_broker_request(
            "ct.reboot",
            9001,
            "key binding",
            "operator",
            "agent-demo",
            extractor.extract(),
            f"{_VALID_PUB_KEY} agent@example",
            policy=_POLICY,
        )
        row = store.get_broker_request(request_id)
        assert row["ssh_public_key"] == _VALID_PUB_KEY
        assert json.loads(row["canonical"])["ssh_public_key"] == _VALID_PUB_KEY
        assert row["digest"] == canonical.digest()

    @pytest.mark.parametrize("oversized", [f"{_VALID_PUB_KEY} {'c' * 5000}", f"{_VALID_PUB_KEY}\n{_ALT_PUB_KEY}"])
    def test_creation_refuses_unbounded_or_multiline_key(self, client, store, oversized) -> None:
        assert client.post("/v1/broker/requests", json=_body(ssh_public_key=oversized)).status_code == 409
        assert store.connection.execute("SELECT COUNT(*) FROM broker_requests").fetchone()[0] == 0

    def test_signer_receives_the_stored_key(self, store, signer, extractor) -> None:
        request_id = _approved_request(store, signer, extractor)
        signed = []

        class RecordingSigner:
            def sign(self, key, serial):
                signed.append(key)
                return "synthetic certificate"

        store.fetch_certificate_gate(
            request_id, extractor.extract(), f"{_VALID_PUB_KEY} other-comment", RecordingSigner()
        )
        assert signed == [_VALID_PUB_KEY]

    def test_refused_key_text_leaves_the_certificate_available(
        self, store, signer, extractor, ca_key_path
    ) -> None:
        request_id = _approved_request(store, signer, extractor)
        ca = svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER)
        submitted = f"{_VALID_PUB_KEY}\n{_ALT_PUB_KEY}"
        with pytest.raises(ValueError, match="invalid SSH public key"):
            store.fetch_certificate_gate(request_id, extractor.extract(), submitted, ca)
        assert not store.get_broker_request(request_id)["certificate_fetched"]

        certificate = store.fetch_certificate_gate(request_id, extractor.extract(), _VALID_PUB_KEY, ca)
        assert svc._certified_public_key(certificate) == _VALID_PUB_KEY

    def test_row_with_a_comment_from_an_earlier_version_still_works(
        self, store, signer, extractor, ca_key_path
    ) -> None:
        request_id = _approved_request(store, signer, extractor)
        stored = f"{_VALID_PUB_KEY} agent@example"
        store.connection.execute(
            "UPDATE broker_requests SET ssh_public_key = ? WHERE request_id = ?", (stored, request_id)
        )
        ca = svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER)
        certificate = store.fetch_certificate_gate(request_id, extractor.extract(), stored, ca)
        assert svc._certified_public_key(certificate) == _VALID_PUB_KEY

    def test_certificate_for_another_key_is_not_released(
        self, store, signer, extractor, ca_key_path, monkeypatch
    ) -> None:
        request_id = _approved_request(store, signer, extractor)
        ca = svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER)
        real_run = subprocess.run

        def sign_another_key(argv, **kwargs):
            Path(argv[-1]).write_text(_ALT_PUB_KEY + "\n", encoding="ascii")
            return real_run(argv, **kwargs)

        monkeypatch.setattr(subprocess, "run", sign_another_key)
        with pytest.raises(RuntimeError, match="does not hold the approved public key"):
            store.fetch_certificate_gate(request_id, extractor.extract(), _VALID_PUB_KEY, ca)
        assert not store.get_broker_request(request_id)["certificate_fetched"]
        assert "certificate_issued" not in [event["event"] for event in store.audit_events(request_id)]


class TestExpiredRequest:
    def test_expired_request_cannot_be_approved(
        self, store: _BrokerStore, signer: _LeaseSigner, extractor: FixedIdentityExtractor, client_factory
    ) -> None:
        now = int(time.time())
        past = now - 3600  # 1 hour ago

        app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=extractor,
            rp_id="localhost",
            origin="http://localhost",
        )
        client = client_factory(app)

        resp = client.post("/v1/broker/requests", json=_body())
        assert resp.status_code == 201
        request_id = resp.json()["request_id"]

        with store.lock:
            store.connection.execute(
                "UPDATE broker_requests SET expires_at = ?, status = 'pending' WHERE request_id = ?",
                (past, request_id),
            )

        with pytest.raises(ValueError, match="not awaiting approval"):
            store.begin_authentication(request_id, now=now + 10)


@pytest.mark.parametrize(
    ("deadline_kind", "persist_expired"),
    [("request", False), ("request", True), ("lease", False)],
    ids=["request-deadline-passes", "reader-persists-expired", "lease-deadline-passes"],
)
def test_certificate_rechecks_expiry_after_validation_before_issuance(
    store, signer, extractor, monkeypatch, deadline_kind, persist_expired
):
    created_at = 1_000_000
    _, request_id, deadline = store.create_broker_request(
        "ct.reboot",
        9001,
        "expiry race",
        "operator",
        "agent-demo",
        extractor.extract(),
        _VALID_PUB_KEY,
        policy=_POLICY,
        now=created_at,
    )
    approval_time = deadline - 10 if deadline_kind == "request" else created_at
    lease_factory = broker.LeaseFactory(signer, _POLICY)
    if deadline_kind == "lease":
        # A shorter, genuinely signed capability is within the protocol's TTL
        # bound. It lets this refusal be tested independently of request expiry.
        class ShortLeaseFactory(broker.LeaseFactory):
            def create_lease(self, **kwargs):
                lease = super().create_lease(**kwargs)
                return signer.sign_lease(replace(lease, expires_at=lease.issued_at + 30, signature=""))

        lease_factory = ShortLeaseFactory(signer, _POLICY)
    challenge, _ = store.begin_authentication(request_id, now=approval_time)
    store.approve(
        request_id,
        _assertion(challenge),
        FakeVerifier(),
        lease_factory,
        now=approval_time,
    )
    approved = store.get_broker_request(request_id, now=approval_time)
    lease_deadline = json.loads(approved["lease_json"])["expires_at"]
    if deadline_kind == "lease":
        # The window never outlasts the lease here, but an earlier version kept
        # the later request deadline in this column.
        assert approved["expires_at"] == lease_deadline
        store.connection.execute(
            "UPDATE broker_requests SET expires_at = ? WHERE request_id = ?", (deadline, request_id)
        )
    else:
        deadline = approved["expires_at"]
    if deadline_kind == "request":
        assert lease_deadline > deadline
    else:
        assert lease_deadline < deadline
    crossing = deadline if deadline_kind == "request" else lease_deadline
    clock = [crossing - 1]
    monkeypatch.setattr(svc.time, "time", lambda: clock[0])
    reached = threading.Event()
    resume = threading.Event()
    original_normalize = svc.normalize_public_key

    def pause_after_validation(key):
        result = original_normalize(key)
        reached.set()
        assert resume.wait(5), "test did not release the fetcher"
        return result

    class RecordingSigner:
        calls = 0

        def sign(self, key, serial):
            self.calls += 1
            return "synthetic certificate"

    certificate_signer = RecordingSigner()
    monkeypatch.setattr(svc, "normalize_public_key", pause_after_validation)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            store.fetch_certificate_gate, request_id, extractor.extract(), _VALID_PUB_KEY, certificate_signer
        )
        try:
            assert reached.wait(5), "fetcher did not reach the validation barrier"
            clock[0] = crossing + 1
            if persist_expired:
                assert store.get_broker_request(request_id)["status"] == "expired"
        finally:
            resume.set()
        with pytest.raises(ValueError, match="expired"):
            future.result(timeout=5)
    assert certificate_signer.calls == 0
    assert store.get_broker_request(request_id)["certificate_fetched"] == 0
    assert "certificate_issued" not in [event["event"] for event in store.audit_events(request_id)]
    if deadline_kind == "lease":
        with pytest.raises(ValueError, match="lease has expired"):
            store.fetch_lease(request_id, extractor.extract())


def _across_a_real_lock_wait(store, monkeypatch, deadline, operation):
    """Keep real RLock semantics; signal before the worker's native acquire."""
    clock = [deadline - 1]
    monkeypatch.setattr(svc.time, "time", lambda: clock[0])
    native = store._lock
    waiting = threading.Event()
    main = threading.current_thread()

    class ObservedLock:
        def __enter__(self):
            if threading.current_thread() is not main:
                waiting.set()
            return native.__enter__()

        def __exit__(self, *exc):
            return native.__exit__(*exc)

    monkeypatch.setattr(store, "_lock", ObservedLock())
    with ThreadPoolExecutor(max_workers=1) as pool:
        with native:
            future = pool.submit(operation)
            assert waiting.wait(5), "worker did not contend for the real state lock"
            clock[0] = deadline + 1
        return future.result(timeout=5)


@pytest.mark.parametrize("operation", ["approval", "lease", "certificate", "denial", "cancel"])
def test_authority_decisions_sample_time_after_waiting_for_the_lock(store, signer, extractor, monkeypatch, operation):
    created = 1_000_000
    _, request_id, deadline = store.create_broker_request(
        "ct.reboot",
        9001,
        "lock expiry",
        "operator",
        "agent-demo",
        extractor.extract(),
        _VALID_PUB_KEY,
        policy=_POLICY,
        now=created,
    )
    challenge, _ = store.begin_authentication(request_id, now=deadline - 10)
    if operation in {"lease", "certificate"}:
        store.approve(
            request_id,
            _assertion(challenge),
            FakeVerifier(),
            broker.LeaseFactory(signer, _POLICY),
            now=deadline - 10,
        )
        deadline = store.get_broker_request(request_id, now=deadline - 10)["expires_at"]
    counter = store.list_passkeys()[0].sign_count

    class NoSigningAfterExpiry:
        calls = 0

        def sign(self, key, serial):
            self.calls += 1
            return "synthetic certificate"

    certificate_signer = NoSigningAfterExpiry()
    operations = {
        "approval": lambda: store.approve(
            request_id,
            _assertion(challenge),
            FakeVerifier(),
            broker.LeaseFactory(signer, _POLICY),
        ),
        "lease": lambda: store.fetch_lease(request_id, extractor.extract()),
        "certificate": lambda: store.fetch_certificate_gate(
            request_id,
            extractor.extract(),
            _VALID_PUB_KEY,
            certificate_signer,
        ),
        "denial": lambda: store.deny_no_auth(request_id),
        "cancel": lambda: store.cancel(request_id, extractor.extract()),
    }
    with pytest.raises(ValueError):
        _across_a_real_lock_wait(store, monkeypatch, deadline, operations[operation])
    row = store.get_broker_request(request_id)
    assert row["status"] == "expired"
    assert row["certificate_fetched"] == 0
    assert certificate_signer.calls == 0
    assert store.list_passkeys()[0].sign_count == counter
    events = [event["event"] for event in store.audit_events(request_id)]
    if operation == "approval":
        assert row["lease_json"] is None
        assert "request_approved" not in events
    assert "lease_fetched" not in events
    assert "certificate_issued" not in events
    assert "request_denied" not in events
    assert "request_cancelled" not in events


@pytest.mark.parametrize("operation", ["registration", "enrollment-options"])
def test_enrollment_expiry_is_checked_after_waiting_for_the_lock(empty_store, monkeypatch, operation):
    created = 1_000_000
    key, credential = _begin_enrollment(empty_store, created)

    def callback():
        if operation == "registration":
            return complete_bootstrap(empty_store, key, credential, FakeRegistrationVerifier(), _ENROLLMENT_KEY)
        return begin_registration(empty_store, key)

    with pytest.raises(ValueError, match="registration is expired"):
        _across_a_real_lock_wait(empty_store, monkeypatch, created + svc.CHALLENGE_TTL_SECONDS, callback)
    assert not empty_store.has_passkey()
    events = [event["event"] for event in empty_store.audit_events(key.registration_id)]
    assert "passkey_enrolled" not in events
    assert "enrollment_bootstrap_completed" not in events


@pytest.mark.parametrize("operation", ["status", "approval-options"])
def test_request_reads_do_not_use_a_timestamp_from_before_lock_contention(store, extractor, monkeypatch, operation):
    _, request_id, deadline = store.create_broker_request(
        "ct.reboot",
        9001,
        "read expiry",
        "operator",
        "agent-demo",
        extractor.extract(),
        _VALID_PUB_KEY,
        policy=_POLICY,
        now=1_000_000,
    )
    if operation == "status":
        row = _across_a_real_lock_wait(store, monkeypatch, deadline, lambda: store.get_broker_request(request_id))
        assert row["status"] == "expired"
    else:
        with pytest.raises(ValueError, match="not awaiting approval"):
            _across_a_real_lock_wait(store, monkeypatch, deadline, lambda: store.begin_authentication(request_id))
    assert "approval_challenge_created" not in [event["event"] for event in store.audit_events(request_id)]


@pytest.mark.parametrize("stage", ["approval", "registration", "certificate"])
def test_expiry_during_verification_or_signing_cannot_commit_authority(
    store, empty_store, signer, extractor, monkeypatch, stage
):
    created = 1_000_000
    if stage == "registration":
        key, credential = _begin_enrollment(empty_store, created)
        deadline = created + svc.CHALLENGE_TTL_SECONDS
    else:
        _, request_id, deadline = store.create_broker_request(
            "ct.reboot",
            9001,
            "blocking stage",
            "operator",
            "agent-demo",
            extractor.extract(),
            _VALID_PUB_KEY,
            policy=_POLICY,
            now=created,
        )
        challenge, _ = store.begin_authentication(request_id, now=deadline - 10)
        if stage == "certificate":
            store.approve(
                request_id,
                _assertion(challenge),
                FakeVerifier(),
                broker.LeaseFactory(signer, _POLICY),
                now=deadline - 10,
            )
            deadline = store.get_broker_request(request_id, now=deadline - 10)["expires_at"]
    clock = [deadline - 1]
    monkeypatch.setattr(svc.time, "time", lambda: clock[0])

    class SlowAssertion(FakeVerifier):
        def verify(self, *args):
            result = super().verify(*args)
            clock[0] = deadline + 1
            return result

    class SlowRegistration(FakeRegistrationVerifier):
        def verify(self, *args):
            result = super().verify(*args)
            clock[0] = deadline + 1
            return result

    class SlowSigner:
        def sign(self, key, serial):
            clock[0] = deadline + 1
            return "certificate must not be returned after expiry"

    with pytest.raises(ValueError):
        if stage == "registration":
            complete_bootstrap(empty_store, key, credential, SlowRegistration(), _ENROLLMENT_KEY)
        elif stage == "approval":
            store.approve(
                request_id,
                _assertion(challenge),
                SlowAssertion(),
                broker.LeaseFactory(signer, _POLICY),
            )
        else:
            store.fetch_certificate_gate(request_id, extractor.extract(), _VALID_PUB_KEY, SlowSigner())
    if stage == "registration":
        assert not empty_store.has_passkey()
        assert empty_store.connection.execute("SELECT COUNT(*) FROM broker_bootstrap_state").fetchone()[0] == 0
    else:
        row = store.get_broker_request(request_id)
        assert row["status"] == "expired"
        assert row["certificate_fetched"] == 0
        events = [event["event"] for event in store.audit_events(request_id)]
        assert "certificate_issued" not in events
        if stage == "approval":
            assert row["lease_json"] is None
            assert store.list_passkeys()[0].sign_count == 0
            assert "request_approved" not in events


def _assert_no_approval_commit(store, request_id):
    assert store.get_broker_request(request_id)["lease_json"] is None
    assert store.list_passkeys()[0].sign_count == 0
    # The attempt used up its challenge and left one event.
    assert store.connection.execute("SELECT COUNT(*) FROM broker_ceremonies").fetchone()[0] == 0
    events = [event["event"] for event in store.audit_events(request_id)]
    assert events.count("passkey_ceremony_refused") == 1
    assert "request_approved" not in events


@pytest.mark.parametrize("first_to_expire", ["request", "challenge"])
def test_approval_refuses_expiry_during_genuine_lease_signing(store, signer, extractor, monkeypatch, first_to_expire):
    _, request_id, deadline = store.create_broker_request(
        "ct.reboot",
        9001,
        "lease signing expiry",
        "operator",
        "agent-demo",
        extractor.extract(),
        _VALID_PUB_KEY,
        policy=_POLICY,
        now=1_000_000,
    )
    if first_to_expire == "challenge":
        monkeypatch.setattr(svc, "CHALLENGE_TTL_SECONDS", 5)
        deadline -= 5
        challenge, _ = store.begin_authentication(request_id, now=deadline - 5)
    else:
        challenge, _ = store.begin_authentication(request_id, now=deadline - 10)
    clock = [deadline - 1]
    monkeypatch.setattr(svc.time, "time", lambda: clock[0])
    signed = []

    class AdvancingLeaseFactory(broker.LeaseFactory):
        def create_lease(self, **kwargs):
            lease = super().create_lease(**kwargs)
            assert lease.signature
            signed.append(lease)
            clock[0] = deadline + 1
            return lease

    with pytest.raises(ValueError):
        store.approve(
            request_id,
            _assertion(challenge),
            FakeVerifier(),
            AdvancingLeaseFactory(signer, _POLICY),
        )
    assert signed
    _assert_no_approval_commit(store, request_id)


@pytest.mark.parametrize("operation", ["approval", "registration", "certificate", "lease"])
def test_transaction_acquisition_rechecks_deadlines_before_authority_writes(
    store, empty_store, signer, extractor, monkeypatch, tmp_path, resources, operation
):
    if operation != "registration":
        target = store
        database = tmp_path / "broker.sqlite3"
        _, request_id, deadline = target.create_broker_request(
            "ct.reboot",
            9001,
            "transaction expiry",
            "operator",
            "agent-demo",
            extractor.extract(),
            _VALID_PUB_KEY,
            policy=_POLICY,
            now=1_000_000,
        )
        challenge, _ = target.begin_authentication(request_id, now=deadline - 10)
        if operation in {"certificate", "lease"}:
            target.approve(
                request_id,
                _assertion(challenge),
                FakeVerifier(),
                broker.LeaseFactory(signer, _POLICY),
                now=deadline - 10,
            )
            deadline = target.get_broker_request(request_id, now=deadline - 10)["expires_at"]
    else:
        target = empty_store
        database = tmp_path / "empty.sqlite3"
        key, credential = _begin_enrollment(target, 1_000_000)
        deadline = 1_000_000 + svc.CHALLENGE_TTL_SECONDS
    clock = [deadline - 1]
    monkeypatch.setattr(svc.time, "time", lambda: clock[0])
    native = target.connection
    waiting = threading.Event()

    class ObservedConnection:
        def execute(self, sql, *args):
            if (
                sql == "BEGIN IMMEDIATE"
                or "SET certificate_fetched = 1" in sql
                or "INSERT INTO broker_audit_events" in sql
            ):
                waiting.set()
            return native.execute(sql, *args)

        def __getattr__(self, name):
            return getattr(native, name)

    monkeypatch.setattr(target, "_connection", ObservedConnection())
    writer = sqlite3.connect(database, isolation_level=None)
    resources.callback(writer.close)
    writer.execute("BEGIN IMMEDIATE")

    class CertificateSigner:
        calls = 0

        def sign(self, key, serial):
            self.calls += 1
            return "synthetic certificate"

    certificate_signer = CertificateSigner()

    def callback():
        if operation == "lease":
            return target.fetch_lease(request_id, extractor.extract())
        if operation == "certificate":
            return target.fetch_certificate_gate(request_id, extractor.extract(), _VALID_PUB_KEY, certificate_signer)
        if operation == "approval":
            return target.approve(
                request_id,
                _assertion(challenge),
                FakeVerifier(),
                broker.LeaseFactory(signer, _POLICY),
            )
        return complete_bootstrap(target, key, credential, FakeRegistrationVerifier(), _ENROLLMENT_KEY)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(callback)
        try:
            assert waiting.wait(5), "transition did not reach real SQLite transaction acquisition"
            clock[0] = deadline + 1
        finally:
            writer.execute("ROLLBACK")
        with pytest.raises(ValueError):
            future.result(timeout=5)
    if operation == "approval":
        _assert_no_approval_commit(target, request_id)
    elif operation in {"certificate", "lease"}:
        assert target.get_broker_request(request_id)["certificate_fetched"] == 0
        assert certificate_signer.calls == 0
        events = [event["event"] for event in target.audit_events(request_id)]
        assert "lease_fetched" not in events
        assert "certificate_issued" not in events
    else:
        assert not target.has_passkey()
        assert target.connection.execute("SELECT COUNT(*) FROM broker_bootstrap_state").fetchone()[0] == 0
        events = [event["event"] for event in target.audit_events(key.registration_id)]
        assert "enrollment_bootstrap_completed" not in events


class TestPublicKeyEndpoint:
    def test_public_key_endpoint_returns_openssh_key(
        self, store: _BrokerStore, signer: _LeaseSigner, extractor: FixedIdentityExtractor, client_factory
    ) -> None:
        app = svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=extractor,
            rp_id="localhost",
            origin="http://localhost",
        )
        client = client_factory(app)

        r = client.get("/v1/broker/lease-public-key")
        assert r.status_code == 200
        data = r.json()
        assert data["format"] == "openssh"
        assert data["public_key"].startswith("ssh-ed25519 ")
        assert len(data["public_key"].split()) == 2


# ===================================================================
# Approval and enrollment pages escape agent-supplied text
# ===================================================================


class PageDataParser(HTMLParser):
    def __init__(self, page):
        super().__init__(convert_charrefs=True)
        self.body_data = {}
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        if tag == "body":
            self.body_data = dict(attrs)


class TestPageEscaping:
    _SCRIPT_BREAKOUT = "</script><script>alert(1)</script>"

    def test_approval_page_does_not_let_request_fields_close_the_script(self, client: TestClient) -> None:
        hostname = "a&b" + chr(0x2028) + "c"
        body = _body(
            reason=self._SCRIPT_BREAKOUT,
            requester='"><img src=x onerror=alert(2)>',
            self_reported_hostname=hostname,
        )
        request_id = client.post("/v1/broker/requests", json=body).json()["request_id"]
        page = client.get(f"/v1/broker/requests/{request_id}/approval").text
        assert self._SCRIPT_BREAKOUT not in page
        assert "<img" not in page
        assert chr(0x2028) not in page
        assert page.count("</script>") == 1
        # Parse HTML entities and then JSON, just as the browser dataset does.
        attributes = PageDataParser(page).body_data
        details = json.loads(attributes["data-details"])
        assert json.loads(attributes["data-request-id"]) == request_id
        assert isinstance(json.loads(attributes["data-expires-at"]), int)
        assert details["reason"] == self._SCRIPT_BREAKOUT
        assert details["requester"] == body["requester"]
        assert details["self_reported_hostname"] == "a&b⟦U+2028⟧c"

    def test_enrollment_page_escapes_the_enrollment_id(self, client: TestClient) -> None:
        response = client.get("/v1/broker/enroll/%3Cimg%20src=x%20onerror=alert(1)%3E")
        assert response.status_code == 200
        assert "<img" not in response.text
        attributes = PageDataParser(response.text).body_data
        assert json.loads(attributes["data-enrollment-id"]) == "<img src=x onerror=alert(1)>"
        assert response.text.count("</script>") == 1


# ===================================================================
# Requests expire when read past their deadline
# ===================================================================


class TestRequestExpiry:
    def _create(self, store: _BrokerStore, extractor: FixedIdentityExtractor, now: int) -> str:
        _, request_id, _ = store.create_broker_request(
            "ct.reboot",
            9001,
            "expiry",
            "test-operator",
            "agent-demo",
            extractor.extract(),
            _VALID_PUB_KEY,
            policy=_POLICY,
            now=now,
        )
        return request_id

    def _approve(self, store: _BrokerStore, signer: _LeaseSigner, request_id: str, now: int) -> None:
        challenge, passkeys = store.begin_authentication(request_id, now=now)
        store.approve(
            request_id,
            _assertion(challenge, passkeys[0].credential_id),
            verifier=FakeVerifier(),
            lease_factory=broker.LeaseFactory(signer, _POLICY),
            now=now,
        )

    def test_pending_request_expires_once_and_is_audited_once(
        self, store: _BrokerStore, extractor: FixedIdentityExtractor
    ) -> None:
        now = 1_000_000
        request_id = self._create(store, extractor, now)
        late = now + svc.BROKER_GRANT_TTL_SECONDS + 1

        assert store.get_broker_request(request_id, now=now)["status"] == "pending"
        assert store.get_broker_request(request_id, now=late)["status"] == "expired"
        assert store.get_broker_request(request_id, now=late + 5)["status"] == "expired"
        events = [e["event"] for e in store.audit_events(request_id)]
        assert events.count("request_expired") == 1

    def test_approved_unfetched_request_expires(
        self, store: _BrokerStore, signer: _LeaseSigner, extractor: FixedIdentityExtractor
    ) -> None:
        now = 1_000_000
        request_id = self._create(store, extractor, now)
        self._approve(store, signer, request_id, now)
        late = now + svc.BROKER_GRANT_TTL_SECONDS + 1

        assert store.get_broker_request(request_id, now=late)["status"] == "expired"
        with pytest.raises(ValueError, match="request has expired"):
            store.fetch_lease(request_id, extractor.extract(), now=late)

    def test_fetched_request_is_not_expired(
        self,
        store: _BrokerStore,
        signer: _LeaseSigner,
        extractor: FixedIdentityExtractor,
        ca_key_path: str,
    ) -> None:
        """A dispatched request keeps its approved state; only dead ones expire."""
        now = int(time.time())
        request_id = self._create(store, extractor, now)
        self._approve(store, signer, request_id, now)
        store.fetch_certificate_gate(
            request_id,
            extractor.extract(),
            _VALID_PUB_KEY,
            cert_signer=svc.CaCertificateSigner(ca_key_path, builder=_CERT_BUILDER),
            now=now,
        )
        late = now + svc.BROKER_GRANT_TTL_SECONDS + 1

        assert store.get_broker_request(request_id, now=late)["status"] == "approved"
        assert "request_expired" not in [e["event"] for e in store.audit_events(request_id)]

    def test_last_second_approval_can_be_picked_up_within_the_window(self, store, signer, extractor) -> None:
        decided_at = 1_000_000 + svc.BROKER_GRANT_TTL_SECONDS
        request_id = self._create(store, extractor, 1_000_000)
        self._approve(store, signer, request_id, decided_at)
        last_moment = decided_at + PVE_PICKUP_WINDOW_SECONDS

        waiting = store.get_broker_request(request_id, now=last_moment)
        assert (waiting["status"], waiting["pickup_state"]) == ("approved", "waiting")
        assert waiting["pickup_deadline"] == last_moment
        lease = store.fetch_lease(request_id, extractor.extract(), now=last_moment)
        assert lease["expires_at"] - lease["issued_at"] == broker.OPERATE_MAX_TTL_SECONDS

        class SyntheticSigner:
            def sign(self, key, serial):
                return "synthetic certificate"

        store.fetch_certificate_gate(
            request_id, extractor.extract(), _VALID_PUB_KEY, SyntheticSigner(), now=last_moment
        )
        assert store.get_broker_request(request_id, now=last_moment + 1)["pickup_state"] == "picked_up"

    def test_pickup_after_the_window_is_refused(self, store, signer, extractor) -> None:
        decided_at = 1_000_000 + svc.BROKER_GRANT_TTL_SECONDS - 10
        request_id = self._create(store, extractor, 1_000_000)
        self._approve(store, signer, request_id, decided_at)
        late = decided_at + PVE_PICKUP_WINDOW_SECONDS + 1

        with pytest.raises(ValueError, match="request has expired"):
            store.fetch_certificate_gate(request_id, extractor.extract(), _VALID_PUB_KEY, now=late)
        with pytest.raises(ValueError, match="request has expired"):
            store.fetch_lease(request_id, extractor.extract(), now=late)
        row = store.get_broker_request(request_id, now=late)
        assert (row["status"], row["pickup_state"]) == ("expired", "expired_unused")

    def test_early_approval_stays_usable_until_the_decision_deadline(self, store, signer, extractor) -> None:
        request_id = self._create(store, extractor, 1_000_000)
        self._approve(store, signer, request_id, 1_000_010)
        deadline = 1_000_000 + svc.BROKER_GRANT_TTL_SECONDS
        row = store.get_broker_request(request_id, now=deadline)
        assert (row["pickup_state"], row["pickup_deadline"]) == ("waiting", deadline)
        assert store.get_broker_request(request_id, now=deadline + 1)["pickup_state"] == "expired_unused"

    def test_pending_and_undecided_requests_have_no_pickup_state(self, store, extractor) -> None:
        request_id = self._create(store, extractor, 1_000_000)
        for now, status in ((1_000_000, "pending"), (1_000_000 + svc.BROKER_GRANT_TTL_SECONDS + 1, "expired")):
            row = store.get_broker_request(request_id, now=now)
            assert (row["status"], row["pickup_state"], row["pickup_deadline"]) == (status, None, None)

    def test_request_approved_before_the_migration_keeps_its_deadline(
        self, store, signer, extractor, tmp_path, resources, monkeypatch
    ) -> None:
        now = 1_000_000
        # The upgrade happens before the deadline.
        monkeypatch.setattr("time.time", lambda: float(now))
        request_id = self._create(store, extractor, now)
        self._approve(store, signer, request_id, now)
        deadline = now + svc.BROKER_GRANT_TTL_SECONDS
        store.connection.execute("UPDATE broker_requests SET expires_at = ?", (deadline,))
        earlier = tmp_path / "earlier.sqlite3"
        with closing(sqlite3.connect(earlier, isolation_level=None)) as connection:
            connection.executescript((Path(__file__).parent / "schemas" / "step-1.sql").read_text(encoding="utf-8"))
            connection.execute("ALTER TABLE broker_requests DROP COLUMN pickup_deadline")
            names = ", ".join(row[1] for row in connection.execute("PRAGMA table_info(broker_requests)"))
            connection.execute("ATTACH ? AS present", (str(tmp_path / "broker.sqlite3"),))
            connection.execute(f"INSERT INTO broker_requests ({names}) SELECT {names} FROM present.broker_requests")

        upgraded = svc.BrokerStore(earlier, _ENROLLMENT_KEY)
        resources.callback(upgraded.close)
        migrate(upgraded)
        row = upgraded.get_broker_request(request_id, now=deadline)
        assert (row["status"], row["pickup_state"], row["pickup_deadline"]) == ("approved", None, None)
        assert upgraded.fetch_lease(request_id, extractor.extract(), now=deadline)["approval_id"] == request_id
        assert upgraded.get_broker_request(request_id, now=deadline + 1)["status"] == "expired"

    @pytest.mark.parametrize("operation", ["approve", "deny", "cancel"])
    def test_first_decision_of_two_processes_stays(self, store, signer, extractor, tmp_path, operation) -> None:
        now = 1_000_000
        request_id = self._create(store, extractor, now)
        challenge, _ = store.begin_authentication(request_id, now=now)
        operations = {
            "approve": lambda: store.approve(
                request_id,
                _assertion(challenge),
                FakeVerifier(),
                broker.LeaseFactory(signer, _POLICY),
                now=now,
            ),
            "deny": lambda: store.deny_no_auth(request_id, now=now),
            "cancel": lambda: store.cancel(request_id, extractor.extract(), now=now),
        }
        first = "denied" if operation == "cancel" else "cancelled"
        with pytest.raises(ValueError, match="not awaiting approval|cannot be cancelled"):
            self._run_behind_writer(
                store, tmp_path, f"UPDATE broker_requests SET status = '{first}'", operations[operation]
            )
        row = store.get_broker_request(request_id, now=now)
        assert (row["status"], row["lease_json"]) == (first, None)

    @pytest.mark.parametrize(
        ("change", "reason"),
        [
            ("DELETE FROM broker_passkeys", "credential is not registered"),
            ("UPDATE broker_requests SET reason = 'another reason'", "assertion verification failed"),
            ("DELETE FROM broker_ceremonies", "challenge is expired or missing"),
            ("UPDATE broker_ceremonies SET nonce = x'00'", "assertion verification failed"),
            ("UPDATE broker_ceremonies SET challenge = x'00'", "challenge is expired or missing"),
        ],
    )
    def test_approval_refuses_a_document_passkey_or_challenge_that_changed(
        self, store, signer, extractor, tmp_path, change, reason
    ) -> None:
        now = 1_000_000
        request_id = self._create(store, extractor, now)
        challenge, _ = store.begin_authentication(request_id, now=now)
        with pytest.raises(ValueError, match=reason):
            self._run_behind_writer(
                store,
                tmp_path,
                change,
                lambda: store.approve(
                    request_id,
                    _assertion(challenge),
                    FakeVerifier(),
                    broker.LeaseFactory(signer, _POLICY),
                    now=now,
                ),
            )
        row = store.get_broker_request(request_id, now=now)
        assert (row["status"], row["lease_json"]) == ("pending", None)

    def test_late_reader_does_not_expire_a_request_that_was_just_approved(self, store, extractor, tmp_path) -> None:
        request_id = self._create(store, extractor, 1_000_000)
        late = 1_000_000 + svc.BROKER_GRANT_TTL_SECONDS + 1
        row = self._run_behind_writer(
            store,
            tmp_path,
            f"UPDATE broker_requests SET status = 'approved', expires_at = {late + 59}",
            lambda: store.get_broker_request(request_id, now=late),
        )
        assert row["status"] == "approved"
        assert "request_expired" not in [event["event"] for event in store.audit_events(request_id)]

    def test_second_store_denies_during_an_approval(self, store, signer, extractor, tmp_path) -> None:
        now = 1_000_000
        request_id = self._create(store, extractor, now)
        challenge, _ = store.begin_authentication(request_id, now=now)
        with closing(svc.BrokerStore(tmp_path / "broker.sqlite3", _ENROLLMENT_KEY)) as other:
            transactions = []

            def deny_after_the_challenge_was_used(statement: str) -> None:
                if statement == "BEGIN IMMEDIATE":
                    transactions.append(statement)
                    if len(transactions) == 2:
                        other.deny_no_auth(request_id, now=now)

            class NoLease(broker.LeaseFactory):
                def create_lease(self, **_):
                    pytest.fail("a denied request must not get a signed lease")

            store.connection.set_trace_callback(deny_after_the_challenge_was_used)
            with pytest.raises(ValueError, match="not awaiting approval"):
                store.approve(
                    request_id,
                    _assertion(challenge),
                    FakeVerifier(),
                    NoLease(signer, _POLICY),
                    now=now,
                )
            store.connection.set_trace_callback(None)
            row = other.get_broker_request(request_id, now=now)
        assert (row["status"], row["lease_json"]) == ("denied", None)
        assert store.list_passkeys()[0].sign_count == 0

    def test_request_without_a_pickup_flag_expires(self, store, extractor) -> None:
        request_id = self._create(store, extractor, 1_000_000)
        store.connection.execute("UPDATE broker_requests SET certificate_fetched = NULL")
        late = 1_000_000 + svc.BROKER_GRANT_TTL_SECONDS + 1
        assert store.get_broker_request(request_id, now=late)["status"] == "expired"

    @staticmethod
    def _run_behind_writer(store, tmp_path, change, operation):
        """Run *operation* while another process holds an uncommitted *change*.

        The change is committed when the operation has read the old state and
        starts its write transaction.
        """
        reached = threading.Event()

        def trace(statement: str) -> None:
            if statement == "BEGIN IMMEDIATE":
                reached.set()

        with closing(sqlite3.connect(tmp_path / "broker.sqlite3", isolation_level=None)) as other:
            other.execute("BEGIN IMMEDIATE")
            other.execute(change)
            store.connection.set_trace_callback(trace)
            with ThreadPoolExecutor(1) as pool:
                waiting = pool.submit(operation)
                began = reached.wait(timeout=10)
                other.execute("COMMIT")
                assert began, "the operation did not start a write transaction"
                return waiting.result(timeout=10)

    @pytest.mark.parametrize("operation", ["lease", "certificate"])
    def test_refused_pickup_stores_the_expiry(self, store, signer, extractor, operation) -> None:
        now = 1_000_000
        request_id = self._create(store, extractor, now)
        self._approve(store, signer, request_id, now)
        fetch = {
            "lease": lambda at: store.fetch_lease(request_id, extractor.extract(), now=at),
            "certificate": lambda at: store.fetch_certificate_gate(
                request_id, extractor.extract(), _VALID_PUB_KEY, now=at
            ),
        }[operation]
        # The clock moves back after the first refusal.
        for at in (now + svc.BROKER_GRANT_TTL_SECONDS + 1, now + 1):
            with pytest.raises(ValueError, match="request has expired"):
                fetch(at)
        events = [event["event"] for event in store.audit_events(request_id)]
        assert (events.count("approval_not_picked_up"), events.count("request_expired")) == (1, 0)

    def test_status_endpoints_report_pickup(self, client: TestClient, store, signer) -> None:
        request_id = client.post("/v1/broker/requests", json=_body()).json()["request_id"]
        now = int(time.time())
        self._approve(store, signer, request_id, now)
        expected = {
            "status": "approved",
            "pickup_state": "waiting",
            "pickup_deadline": store.get_broker_request(request_id, now)["created_at"] + svc.BROKER_GRANT_TTL_SECONDS,
        }
        agent = client.get(f"/v1/broker/requests/{request_id}").json()
        assert {key: agent[key] for key in expected} == expected
        assert agent["expires_at"] == expected["pickup_deadline"]
        page = expected | {"report_state": None, "poll_after_seconds": 5}
        assert client.get(f"/v1/broker/requests/{request_id}/status").json() == page

    def test_status_endpoints_report_expired(self, client: TestClient, store: _BrokerStore) -> None:
        request_id = client.post("/v1/broker/requests", json=_body()).json()["request_id"]
        store.connection.execute(
            "UPDATE broker_requests SET expires_at = ? WHERE request_id = ?",
            (int(time.time()) - 1, request_id),
        )

        assert client.get(f"/v1/broker/requests/{request_id}").json()["status"] == "expired"
        assert client.get(f"/v1/broker/requests/{request_id}/status").json() == {
            "status": "expired",
            "pickup_state": None,
            "pickup_deadline": None,
            "report_state": None,
            "poll_after_seconds": None,
        }


# ===================================================================
# The policy file, not a constant, decides what may be requested
# ===================================================================


class TestRequestPolicy:
    def test_broker_admits_only_the_policy_targets(
        self, store: _BrokerStore, signer: _LeaseSigner, extractor: FixedIdentityExtractor, client_factory
    ) -> None:
        policy = broker.Policy(
            grants={"ct.start": frozenset({9002}), "ct.stop": frozenset({9002, 9001})},
            snapshot_retention_days=7,
        )
        client = client_factory(
            svc.create_broker_app(
                store=store,
                signer=signer,
                extractor=extractor,
                policy=policy,
                verifier=FakeVerifier(),
                registration_verifier=FakeRegistrationVerifier(),
            )
        )

        admitted = client.post("/v1/broker/requests", json=_body(action="ct.start", ct_id=9002))
        admitted_stop = client.post("/v1/broker/requests", json=_body(action="ct.stop", ct_id=9001))
        refused_ct = client.post("/v1/broker/requests", json=_body(action="ct.start", ct_id=9001))
        refused_action = client.post("/v1/broker/requests", json=_body(action="ct.reboot", ct_id=9002))

        assert admitted.status_code == 201
        assert admitted_stop.status_code == 201
        # The synthetic target is granted ct.stop but not ct.start: grants are per action.
        assert refused_ct.status_code == 409
        assert refused_ct.json()["detail"] == ("action 'ct.start' on CT 9001 is not permitted by the operate policy")
        assert refused_action.status_code == 409
        assert refused_action.json()["detail"] == (
            "action 'ct.reboot' on CT 9002 is not permitted by the operate policy"
        )

    def test_prune_approval_page_states_the_retention_from_policy(
        self, store: _BrokerStore, signer: _LeaseSigner, extractor: FixedIdentityExtractor, client_factory
    ) -> None:
        policy = broker.Policy(
            grants={"ct.snapshot_prune": frozenset({9001}), "ct.stop": frozenset({9001})},
            snapshot_retention_days=11,
        )
        client = client_factory(
            svc.create_broker_app(
                store=store,
                signer=signer,
                extractor=extractor,
                policy=policy,
                verifier=FakeVerifier(),
                registration_verifier=FakeRegistrationVerifier(),
            )
        )

        def page(action: str) -> str:
            request_id = client.post("/v1/broker/requests", json=_body(action=action)).json()["request_id"]
            return client.get(f"/v1/broker/requests/{request_id}/approval").text

        details = json.loads(PageDataParser(page("ct.snapshot_prune")).body_data["data-details"])
        assert details["effect"] == "removes broker-* snapshots older than 11 days"
        assert "effect" not in json.loads(PageDataParser(page("ct.stop")).body_data["data-details"])

    def test_lease_body_carries_no_openspec_field(self, client: TestClient) -> None:
        request_id = client.post("/v1/broker/requests", json=_body()).json()["request_id"]
        _approve_in_browser(client, request_id)
        lease = client.get(f"/v1/broker/requests/{request_id}/lease").json()
        assert "openspec_change_ref" not in lease


class TestFactoryFromEnv:
    @pytest.fixture
    def complete_env(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
        key_path = tmp_path / "lease.pem"
        key_path.write_bytes(broker.LeaseSigner.generate().to_pem())
        key_path.chmod(0o600)
        policy_path = tmp_path / "policy.json"
        policy_path.write_text(
            json.dumps({"version": 2, "grants": {"ct.start": [9002]}, "snapshot_retention_days": 7})
        )
        for name, value in {
            "PVE_BROKER_DATABASE": str(tmp_path / "broker.sqlite3"),
            "PVE_BROKER_LEASE_KEY_PATH": str(key_path),
            "PVE_BROKER_RP_ID": "broker.example.test",
            "PVE_BROKER_ORIGIN": "https://broker.example.test",
            "PVE_BROKER_ENROLLMENT_KEY": _ENROLLMENT_KEY,
            "PVE_BROKER_POLICY_FILE": str(policy_path),
        }.items():
            monkeypatch.setenv(name, value)
        for name in ("PVE_BROKER_MTLS_CLIENTS_JSON", "PVE_BROKER_CA_KEY_PATH", "PVE_BROKER_CERT_SOURCE"):
            monkeypatch.delenv(name, raising=False)
        return policy_path

    def test_complete_configuration_builds_an_app(self, complete_env: Path, client_factory) -> None:
        app = svc.create_broker_app_from_env()
        assert client_factory(app).get("/health").json() == {"status": "ok"}

    def test_lifespan_closes_the_real_factory_owned_connection(self, complete_env, monkeypatch, resources):
        original = svc.BrokerStore
        opened = []

        class RecordingStore(original):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                opened.append(self)

        monkeypatch.setattr(svc, "BrokerStore", RecordingStore)
        app = svc.create_broker_app_from_env()
        resources.callback(opened[0].close)
        with TestClient(app) as client:
            assert client.get("/health").json() == {"status": "ok"}
            assert opened[0].connection.execute("SELECT 1").fetchone()[0] == 1
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            opened[0].connection.execute("SELECT 1")

    def test_ca_requires_an_explicit_certificate_source(self, complete_env, monkeypatch):
        monkeypatch.setenv("PVE_BROKER_CA_KEY_PATH", str(complete_env.with_name("unused-ca")))
        with pytest.raises(RuntimeError, match="PVE_BROKER_CERT_SOURCE is required"):
            svc.create_broker_app_from_env()

    def test_monitoring_token_file(self, complete_env, monkeypatch, client_factory):
        token_path = complete_env.with_name("monitoring-token")
        monkeypatch.setenv("PVE_BROKER_MONITORING_TOKEN_FILE", str(token_path))
        with pytest.raises(RuntimeError, match="PVE_BROKER_MONITORING_TOKEN_FILE is invalid") as error:
            svc.create_broker_app_from_env()
        assert str(token_path) not in str(error.value)
        assert not complete_env.with_name("broker.sqlite3").exists()
        token_path.write_text("t" * 32 + "\n")
        client = client_factory(svc.create_broker_app_from_env())
        assert client.get("/ready").status_code == 404
        reply = client.get("/ready", headers={"Authorization": "Bearer " + "t" * 32})
        assert reply.json()["checks"]["certificate_authority"] == "missing"

    @pytest.mark.parametrize(
        ("value", "status"), [(None, 404), ("", 404), ("false", 404), ("true", 200), ("TRUE", 200)]
    )
    def test_admin_management_setting(self, complete_env, monkeypatch, client_factory, value, status):
        monkeypatch.delenv("PVE_BROKER_ADMIN_MANAGEMENT_ENABLED", raising=False)
        if value is not None:
            monkeypatch.setenv("PVE_BROKER_ADMIN_MANAGEMENT_ENABLED", value)
        assert client_factory(svc.create_broker_app_from_env()).get("/security").status_code == status

    @pytest.mark.parametrize(("value", "legacy"), [(None, False), ("false", False), ("true", True)])
    def test_legacy_algorithms_setting(self, complete_env, monkeypatch, value, legacy):
        monkeypatch.delenv("PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS", raising=False)
        if value is not None:
            monkeypatch.setenv("PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS", value)
        given = {}
        monkeypatch.setattr(svc, "create_broker_app", lambda **options: given.update(options))
        svc.create_broker_app_from_env()
        assert given["passkey_legacy_algorithms"] is legacy
        given["store"].close()

    # Each on or off setting, with the argument of the application that it sets.
    _SWITCHES = {
        "PVE_BROKER_ENROLLMENT_ENABLED": "enrollment_enabled",
        "PVE_BROKER_TRUST_CLIENT_ADDRESS_HEADER": "trust_client_address",
        "PVE_BROKER_ADMIN_MANAGEMENT_ENABLED": "admin_management_enabled",
        "PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS": "passkey_legacy_algorithms",
    }

    @pytest.mark.parametrize(("name", "option"), _SWITCHES.items())
    @pytest.mark.parametrize(
        ("value", "on"),
        [
            (None, False),
            ("", False),
            (" \t", False),
            ("false", False),
            ("False", False),
            ("0", False),
            ("no", False),
            ("NO", False),
            ("off", False),
            (" Off\n", False),
            ("true", True),
            ("TRUE", True),
            (" true ", True),
        ],
    )
    def test_on_or_off_setting(self, complete_env, monkeypatch, name, option, value, on):
        monkeypatch.delenv(name, raising=False)
        if value is not None:
            monkeypatch.setenv(name, value)
        given = {}
        monkeypatch.setattr(svc, "create_broker_app", lambda **options: given.update(options))
        svc.create_broker_app_from_env()
        given["store"].close()
        assert given[option] is on

    @pytest.mark.parametrize("name", _SWITCHES)
    @pytest.mark.parametrize("value", ["1", "yes", "on", "enabled", "tru", "true false", "synthetic-secret"])
    def test_unclear_on_or_off_setting_refuses_to_start(self, complete_env, monkeypatch, name, value):
        monkeypatch.setenv(name, value)
        # The message is compared as a whole, so it cannot contain the value.
        assert self._refused(complete_env, "synthetic-secret") == (
            f"{name} is invalid: it must be true, false, 0, no, off or empty"
        )

    @pytest.mark.parametrize("key", [None, "", " ", " \t\n"], ids=["unset", "empty", "space", "blank"])
    def test_enrollment_needs_a_key(self, complete_env, monkeypatch, key):
        monkeypatch.setenv("PVE_BROKER_ENROLLMENT_ENABLED", "true")
        monkeypatch.delenv("PVE_BROKER_ENROLLMENT_KEY")
        if key is not None:
            monkeypatch.setenv("PVE_BROKER_ENROLLMENT_KEY", key)
        assert self._refused(complete_env, "") == (
            "broker runtime configuration is incomplete: PVE_BROKER_ENROLLMENT_KEY is required"
        )

    @pytest.mark.parametrize("key", [None, ""], ids=["unset", "empty"])
    def test_without_enrollment_the_service_starts_without_a_key(
        self, complete_env, monkeypatch, client_factory, key
    ):
        monkeypatch.delenv("PVE_BROKER_ENROLLMENT_ENABLED", raising=False)
        monkeypatch.delenv("PVE_BROKER_ENROLLMENT_KEY")
        if key is not None:
            monkeypatch.setenv("PVE_BROKER_ENROLLMENT_KEY", key)
        client = client_factory(svc.create_broker_app_from_env())
        assert client.get("/health").status_code == 200
        for headers in ({}, {"X-Broker-Enrollment-Key": ""}, {"X-Broker-Enrollment-Key": _ENROLLMENT_KEY}):
            reply = client.post("/v1/broker/enrollments", json={"operator": "test-operator"}, headers=headers)
            assert (reply.status_code, reply.json()) == (404, {"detail": "not found", "code": "route_not_found"})

    @pytest.mark.parametrize("value", ["7775999", "0", "90d", "7_776_000"])
    def test_wrong_audit_retention_refuses_to_start(self, complete_env, monkeypatch, value):
        monkeypatch.setenv("PVE_BROKER_AUDIT_RETENTION_SECONDS", value)
        with pytest.raises(RuntimeError, match="PVE_BROKER_AUDIT_RETENTION_SECONDS is invalid"):
            svc.create_broker_app_from_env()
        assert not complete_env.with_name("broker.sqlite3").exists()

    @pytest.mark.parametrize(("value", "expected"), [(None, []), ("", []), ("7776000", [7776000])])
    def test_audit_retention_setting(self, complete_env, monkeypatch, client_factory, value, expected):
        if value is not None:
            monkeypatch.setenv("PVE_BROKER_AUDIT_RETENTION_SECONDS", value)
        given = []
        monkeypatch.setattr(svc, "audit_retention_job", lambda _store, seconds: given.append(seconds))
        client_factory(svc.create_broker_app_from_env())
        assert given == expected

    @pytest.mark.parametrize("value", ["172799", "0", "2d", "172_800"])
    def test_wrong_request_retention_refuses_to_start(self, complete_env, monkeypatch, value):
        monkeypatch.setenv("PVE_BROKER_REQUEST_RETENTION_SECONDS", value)
        with pytest.raises(RuntimeError, match="PVE_BROKER_REQUEST_RETENTION_SECONDS is invalid"):
            svc.create_broker_app_from_env()
        assert not complete_env.with_name("broker.sqlite3").exists()

    @pytest.mark.parametrize(("value", "expected"), [(None, []), ("", []), ("172800", [172800])])
    def test_request_retention_setting(self, complete_env, monkeypatch, client_factory, value, expected):
        if value is not None:
            monkeypatch.setenv("PVE_BROKER_REQUEST_RETENTION_SECONDS", value)
        given = []
        monkeypatch.setattr(svc, "request_retention_job", lambda _store, seconds: given.append(seconds))
        client_factory(svc.create_broker_app_from_env())
        assert given == expected

    @pytest.mark.parametrize(
        "content",
        [
            None,
            "",
            " \n",
            "http://notify.example.test/synthetic-secret",
            "https://notify.example.test:synthetic-secret",
        ],
        ids=["missing", "empty", "blank", "plain-http", "wrong-port"],
    )
    def test_unusable_webhook_file_refuses_to_start(self, complete_env, monkeypatch, content):
        webhook_path = complete_env.with_name("webhook")
        if content is not None:
            webhook_path.write_text(content)
        monkeypatch.setenv("PVE_BROKER_NOTIFY_WEBHOOK_FILE", str(webhook_path))
        with pytest.raises(RuntimeError, match="PVE_BROKER_NOTIFY_WEBHOOK_FILE is invalid") as error:
            svc.create_broker_app_from_env()
        shown = "".join(traceback.format_exception(error.value))
        assert str(webhook_path) not in shown
        assert "synthetic-secret" not in shown
        assert not complete_env.with_name("broker.sqlite3").exists()

    @pytest.mark.parametrize(
        ("backend", "token", "problem"),
        [
            ("synthetic-secret", None, "BACKEND is invalid"),
            ("Ntfy", None, "BACKEND is invalid"),
            (" ", None, "BACKEND is invalid"),
            ("", "synthetic-secret", "TOKEN_FILE needs"),
            ("discord", "synthetic-secret", "TOKEN_FILE needs"),
            ("ntfy", "", "TOKEN_FILE is invalid"),
            ("ntfy", "synthetic-secret x", "TOKEN_FILE is invalid"),
            ("apprise", "", "TOKEN_FILE is invalid"),
            ("apprise", "synthetic-secret", "TOKEN_FILE is invalid"),
            ("apprise", ":synthetic-secret", "TOKEN_FILE is invalid"),
            ("apprise", "synthetic-secret:", "TOKEN_FILE is invalid"),
            ("apprise", "synthetic:synthetic-secret x", "TOKEN_FILE is invalid"),
            ("Apprise", None, "BACKEND is invalid: it must be discord, ntfy or apprise"),
            ("discord", "synthetic:synthetic-secret", "TOKEN_FILE needs PVE_BROKER_NOTIFY_BACKEND=ntfy or apprise"),
        ],
    )
    def test_wrong_notify_settings_refuse_to_start(self, complete_env, monkeypatch, backend, token, problem):
        monkeypatch.setenv("PVE_BROKER_NOTIFY_BACKEND", backend)
        token_path = complete_env.with_name("token")
        if token is not None:
            token_path.write_text(token)
            monkeypatch.setenv("PVE_BROKER_NOTIFY_TOKEN_FILE", str(token_path))
        with pytest.raises(RuntimeError, match=f"PVE_BROKER_NOTIFY_{problem}") as error:
            svc.create_broker_app_from_env()
        shown = "".join(traceback.format_exception(error.value))
        assert str(token_path) not in shown and "synthetic-secret" not in shown
        assert not complete_env.with_name("broker.sqlite3").exists()

    def test_ntfy_settings_select_the_notifier_and_its_token(self, complete_env, monkeypatch):
        given = []
        monkeypatch.setattr(svc, "create_broker_app", lambda **options: given.append(options))
        webhook_path, token_path = complete_env.with_name("webhook"), complete_env.with_name("token")
        token_path.write_text("synthetic-token\n")
        monkeypatch.setenv("PVE_BROKER_NOTIFY_BACKEND", "ntfy")
        monkeypatch.setenv("PVE_BROKER_NOTIFY_TOKEN_FILE", str(token_path))
        with listener() as (url, received):
            webhook_path.write_text(url)
            monkeypatch.setenv("PVE_BROKER_NOTIFY_WEBHOOK_FILE", str(webhook_path))
            svc.create_broker_app_from_env()
            given[0]["notifier"].send("synthetic message")
        given[0]["store"].close()
        assert received[0][0]["Authorization"] == "Bearer synthetic-token"

    @pytest.mark.parametrize("login", [None, "synthetic-user:synthetic-password"])
    def test_apprise_settings_select_the_notifier_and_its_login(self, complete_env, monkeypatch, login):
        given = []
        monkeypatch.setattr(svc, "create_broker_app", lambda **options: given.append(options))
        webhook_path, token_path = complete_env.with_name("webhook"), complete_env.with_name("token")
        monkeypatch.setenv("PVE_BROKER_NOTIFY_BACKEND", "apprise")
        if login:
            token_path.write_text(login + "\n")
            monkeypatch.setenv("PVE_BROKER_NOTIFY_TOKEN_FILE", str(token_path))
        with listener() as (url, received):
            webhook_path.write_text(url)
            monkeypatch.setenv("PVE_BROKER_NOTIFY_WEBHOOK_FILE", str(webhook_path))
            svc.create_broker_app_from_env()
            given[0]["notifier"].send("synthetic message")
        given[0]["store"].close()
        assert given[0]["notifier"].backend == "apprise"
        sent = received[0][0]["Authorization"]
        assert sent == (login and "Basic " + base64.b64encode(login.encode()).decode())

    def test_usable_webhook_file_starts_without_a_log_line(self, complete_env, monkeypatch, client_factory, caplog):
        webhook_path = complete_env.with_name("webhook")
        webhook_path.write_text("https://notify.example.test/synthetic-only\n")
        monkeypatch.setenv("PVE_BROKER_NOTIFY_WEBHOOK_FILE", str(webhook_path))
        with caplog.at_level("INFO", logger="privilege_broker"):
            assert client_factory(svc.create_broker_app_from_env()).get("/health").status_code == 200
        assert "notif" not in caplog.text

    def test_missing_policy_file_setting_is_incomplete(
        self, complete_env: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("PVE_BROKER_POLICY_FILE")
        with pytest.raises(RuntimeError, match="runtime configuration is incomplete"):
            svc.create_broker_app_from_env()

    @pytest.mark.parametrize(
        "content",
        [
            None,
            "not json",
            '{"version": 1, "actions": ["ct.start"], "targets": [9002]}',
            '{"version": 2, "grants": {"ct.start": [9002]}}',
        ],
    )
    def test_unusable_policy_file_refuses_to_start(self, complete_env: Path, content: str | None) -> None:
        if content is None:
            complete_env.unlink()
        else:
            complete_env.write_text(content)
        with pytest.raises(RuntimeError, match="PVE_BROKER_POLICY_FILE is invalid"):
            svc.create_broker_app_from_env()

    @pytest.mark.parametrize(
        "source",
        [
            "192.0.2.20/32 ; rm -rf /",
            "192.0.2.0/24,198.51.100.0/24",
            "0.0.0.0/0",
            "::/0",
            "192.0.2.0/255.255.255.0",
            "fe80::1%eth0",
        ],
    )
    def test_malformed_certificate_source_refuses_to_start(
        self, complete_env: Path, monkeypatch: pytest.MonkeyPatch, source
    ) -> None:
        monkeypatch.setenv("PVE_BROKER_CERT_SOURCE", source)
        with pytest.raises(RuntimeError, match="PVE_BROKER_CERT_SOURCE"):
            svc.create_broker_app_from_env()


    @staticmethod
    def _refused(complete_env: Path, secret: str) -> str:
        """Start, expect a refusal without a database and without *secret*, and return the message."""
        with pytest.raises(RuntimeError) as error:
            svc.create_broker_app_from_env()
        assert not complete_env.with_name("broker.sqlite3").exists()
        if secret:
            assert secret not in "".join(traceback.format_exception(error.value))
        return str(error.value)

    def test_one_error_names_every_missing_variable(self, complete_env, monkeypatch):
        required = [
            "PVE_BROKER_DATABASE",
            "PVE_BROKER_LEASE_KEY_PATH",
            "PVE_BROKER_RP_ID",
            "PVE_BROKER_ORIGIN",
            "PVE_BROKER_ENROLLMENT_KEY",
            "PVE_BROKER_POLICY_FILE",
        ]
        for name in required:
            monkeypatch.delenv(name)
        monkeypatch.delenv("UNIFI_BROKER_OPERATOR_PROXY_TOKEN", raising=False)
        monkeypatch.setenv("PVE_BROKER_ENROLLMENT_ENABLED", "true")
        monkeypatch.setenv("PVE_BROKER_CA_KEY_PATH", "synthetic-ca")
        monkeypatch.setenv("UNIFI_BROKER_POLICY_FILE", "synthetic-unifi-policy")
        message = self._refused(complete_env, "synthetic")
        assert message.startswith("broker runtime configuration is incomplete: ")
        for name in [*required, "PVE_BROKER_CERT_SOURCE", "UNIFI_BROKER_OPERATOR_PROXY_TOKEN"]:
            assert f"{name} is required" in message

    @pytest.mark.parametrize(
        ("origin", "rp_id"),
        [
            ("http://localhost:8765", "localhost"),
            ("http://localhost", "localhost"),
            ("http://app.localhost:8765", "localhost"),
            ("https://localhost:8765", "localhost"),
            ("https://broker.example.test:8443", "example.test"),
            ("https://broker.example.test:80", "broker.example.test"),
            ("https://my_broker.example_lab.test", "example_lab.test"),
        ],
    )
    def test_origin_and_relying_party_that_start(self, complete_env, monkeypatch, client_factory, origin, rp_id):
        monkeypatch.setenv("PVE_BROKER_ORIGIN", origin)
        monkeypatch.setenv("PVE_BROKER_RP_ID", rp_id)
        assert client_factory(svc.create_broker_app_from_env()).get("/health").status_code == 200

    @pytest.mark.parametrize(
        "origin",
        [
            "https://broker.example.test/",
            "https://broker.example.test/synthetic",
            "https://Broker.example.test",
            "HTTPS://broker.example.test",
            " https://broker.example.test",
            "https://broker.example.test ",
            "https://broker.example.test\n",
            "https://broker.example.test:443",
            "http://localhost:80",
            "https://broker.example.test:0",
            "https://broker.example.test:08443",
            "https://broker.example.test:65536",
            "http://broker.example.test",
            "http://127.0.0.1:8765",
            "https://192.0.2.10",
            "https://127.1",
            "https://[2001:db8::1]",
            "https://user@broker.example.test",
            "https://broker.example.test?synthetic",
            "broker.example.test",
        ],
    )
    def test_wrong_origin_refuses_to_start(self, complete_env, monkeypatch, origin):
        monkeypatch.setenv("PVE_BROKER_ORIGIN", origin)
        assert self._refused(complete_env, origin).startswith("PVE_BROKER_ORIGIN must be")

    @pytest.mark.parametrize(
        "rp_id",
        [
            "other.example.test",
            "ample.test",
            ".example.test",
            "sub.broker.example.test",
            "Broker.example.test",
            "https://broker.example.test",
            "broker.example.test:443",
        ],
    )
    def test_wrong_relying_party_refuses_to_start(self, complete_env, monkeypatch, rp_id):
        monkeypatch.setenv("PVE_BROKER_RP_ID", rp_id)
        message = self._refused(complete_env, "")
        assert message == "PVE_BROKER_RP_ID must be the host of PVE_BROKER_ORIGIN or a parent domain of it"

    @pytest.mark.parametrize(
        "clients",
        [
            "synthetic-not-json",
            '{"agent-synthetic": "192.0.2.10", "agent-synthetic": "192.0.2.11"}',
            '{"agent-synthetic": "synthetic-host"}',
            '{"agent-synthetic": ["192.0.2.10", "192.0.2.0/24"]}',
            '{"agent-synthetic": []}',
            '["synthetic"]',
            "{}",
            '{"": "192.0.2.10"}',
        ],
    )
    def test_wrong_client_map_refuses_to_start(self, complete_env, monkeypatch, clients):
        monkeypatch.setenv("PVE_BROKER_MTLS_CLIENTS_JSON", clients)
        assert "PVE_BROKER_MTLS_CLIENTS_JSON" in self._refused(complete_env, "synthetic")

    def test_short_unifi_operator_token_refuses_to_start(self, complete_env, monkeypatch):
        unifi_path = complete_env.with_name("unifi.json")
        unifi_path.write_text(
            UniFiPolicy(
                requesters={"agent-example": "192.0.2.10"},
                executor="executor-example",
                executor_sources=["192.0.2.12"],
                targets=[proposal()["target"]],
            ).model_dump_json()
        )
        monkeypatch.setenv("UNIFI_BROKER_POLICY_FILE", str(unifi_path))
        monkeypatch.setenv("UNIFI_BROKER_OPERATOR_PROXY_TOKEN", "synthetic-short")
        message = self._refused(complete_env, "synthetic-short")
        assert message.startswith("UNIFI_BROKER_OPERATOR_PROXY_TOKEN must have at least 32")

    @pytest.mark.parametrize(
        "variable",
        [
            "PVE_BROKER_LEASE_KEY_PATH",
            "PVE_BROKER_POLICY_FILE",
            "PVE_BROKER_LABELS_FILE",
            "PVE_BROKER_CERT_SOURCE",
            "PVE_BROKER_OPERATOR_SESSION_TTL_SECONDS",
            "PVE_BROKER_REQUEST_RETENTION_SECONDS",
            "PVE_BROKER_AUDIT_RETENTION_SECONDS",
        ],
    )
    def test_refusal_does_not_repeat_the_value(self, complete_env, monkeypatch, variable):
        monkeypatch.setenv(variable, "synthetic-value")
        assert variable in self._refused(complete_env, "synthetic-value")


# ===================================================================
# Store discipline: bootstrap key and SQL under the lock
# ===================================================================


class TestStoreDiscipline:
    def test_bootstrap_consumption_survives_reopen_and_secret_rotation(self, tmp_path, resources):
        database = tmp_path / "persisted.sqlite3"
        first = svc.BrokerStore(database, "first-synthetic-key")
        resources.callback(first.close)
        migrate(first)
        assert first.consume_bootstrap("first-synthetic-key") is True
        first.close()
        reopened = svc.BrokerStore(database, "rotated-synthetic-key")
        resources.callback(reopened.close)
        assert reopened.consume_bootstrap("rotated-synthetic-key") is False

    def test_database_and_live_wal_sidecars_are_private(self, store, tmp_path):
        for suffix in ("", "-wal", "-shm"):
            path = tmp_path / ("broker.sqlite3" + suffix)
            assert path.is_file()
            assert path.stat().st_mode & 0o777 == 0o600

    def test_consume_bootstrap_compares_the_configured_key_not_the_environment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, resources
    ) -> None:
        monkeypatch.setenv("PVE_BROKER_ENROLLMENT_KEY", "environment-key")

        configured = svc.BrokerStore(tmp_path / "configured.sqlite3", "configured-key")
        resources.callback(configured.close)
        migrate(configured)
        assert configured.consume_bootstrap("environment-key") is False
        assert configured.consume_bootstrap("configured-key") is True

        unconfigured = svc.BrokerStore(tmp_path / "unconfigured.sqlite3")
        resources.callback(unconfigured.close)
        migrate(unconfigured)
        assert unconfigured.consume_bootstrap("environment-key") is False
        assert unconfigured.consume_bootstrap("") is False
        # The refusals left the bootstrap open: an empty key did not use it up.
        assert unconfigured.bootstrap_closed() is False

    @pytest.mark.parametrize("headers", [{}, {"X-Broker-Enrollment-Key": ""}], ids=["missing", "empty"])
    def test_an_app_without_a_key_accepts_no_enrollment(
        self, tmp_path: Path, signer: _LeaseSigner, resources, client_factory, headers
    ) -> None:
        """The factory refuses this combination. A caller of the application gets no access with it either."""
        keyless = svc.BrokerStore(tmp_path / "keyless.sqlite3")
        resources.callback(keyless.close)
        client = client_factory(
            svc.create_broker_app(store=keyless, signer=signer, policy=_POLICY, enrollment_enabled=True)
        )
        reply = client.post("/v1/broker/enrollments", json={"operator": "test-operator"}, headers=headers)
        assert (reply.status_code, reply.json()["code"]) == (401, "authentication_required")

    def test_enrollment_options_runs_its_sql_under_the_store_lock(
        self,
        empty_store: _BrokerStore,
        signer: _LeaseSigner,
        extractor: FixedIdentityExtractor,
        monkeypatch: pytest.MonkeyPatch,
        client_factory,
    ) -> None:
        """The endpoint used to query the shared connection directly, racing
        the store's other threads for it."""
        client = client_factory(
            svc.create_broker_app(
                store=empty_store,
                signer=signer,
                extractor=extractor,
                policy=_POLICY,
                enrollment_key=_ENROLLMENT_KEY,
                enrollment_enabled=True,
                verifier=FakeVerifier(),
                registration_verifier=FakeRegistrationVerifier(),
            )
        )
        enrollment_id = client.post(
            "/v1/broker/enrollments",
            json={"operator": "test-operator"},
            headers={"X-Broker-Enrollment-Key": _ENROLLMENT_KEY},
        ).json()["enrollment_id"]

        unlocked: list[str] = []

        class LockCheckingConnection:
            def __init__(self, inner: object, lock: object) -> None:
                self._inner, self._lock = inner, lock

            def execute(self, sql: str, *args: object) -> object:
                if not self._lock._is_owned():  # type: ignore[attr-defined]
                    unlocked.append(sql)
                return self._inner.execute(sql, *args)  # type: ignore[attr-defined]

            def __getattr__(self, name: str) -> object:
                return getattr(self._inner, name)

        monkeypatch.setattr(
            empty_store,
            "_connection",
            LockCheckingConnection(empty_store._connection, empty_store._lock),
        )
        response = client.get(f"/v1/broker/enrollments/{enrollment_id}/options")

        assert response.status_code == 200
        assert unlocked == []

    def test_enrollment_options_refuses_an_unknown_enrollment(self, client: TestClient) -> None:
        response = client.get("/v1/broker/enrollments/does-not-exist/options")
        assert response.status_code == 409
        # This broker already has a passkey, so a new enrollment is not possible.
        assert response.json()["detail"] == "enrollment bootstrap is unavailable"


# ---------------------------------------------------------------------------
# Approval notification
# ---------------------------------------------------------------------------


class _FakeNotifier:
    backend = "discord"

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.sent: list[str] = []

    def send(self, content: str) -> None:
        self.sent.append(content)
        if self.error is not None:
            raise self.error


def _notify_app(store: _BrokerStore, signer: _LeaseSigner, extractor, notifier, client_factory) -> TestClient:  # noqa: ANN001
    return client_factory(
        svc.create_broker_app(
            policy=_POLICY,
            store=store,
            signer=signer,
            extractor=extractor,
            origin="https://broker.example.test",
            verifier=FakeVerifier(),
            registration_verifier=FakeRegistrationVerifier(),
            notifier=notifier,
        )
    )


def _wait_for_event(store: _BrokerStore, request_id: str, event: str) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if any(e["event"] == event for e in store.audit_events(request_id)):
            return
        time.sleep(0.01)
    raise AssertionError(f"no {event} audit event")


class TestApprovalNotification:
    def test_create_sends_the_approval_link(self, store, signer, extractor, client_factory) -> None:  # noqa: ANN001
        notifier = _FakeNotifier()
        response = _notify_app(store, signer, extractor, notifier, client_factory=client_factory).post(
            "/v1/broker/requests", json=_body(reason="@everyone reboot")
        )

        assert response.status_code == 201
        request_id = response.json()["request_id"]
        _wait_for_event(store, request_id, "notification_sent")
        (content,) = notifier.sent
        assert "ct.reboot on CT 9001" in content
        assert "@everyone" not in content
        assert f"https://broker.example.test/v1/broker/requests/{request_id}/approval" in content

    @pytest.mark.parametrize("error", [RuntimeError("boom"), TimeoutError()])
    def test_send_failure_keeps_201_and_is_audited(self, store, signer, extractor, error, client_factory) -> None:  # noqa: ANN001
        notifier = _FakeNotifier(error)
        response = _notify_app(store, signer, extractor, notifier, client_factory=client_factory).post(
            "/v1/broker/requests", json=_body()
        )

        assert response.status_code == 201
        assert response.json()["status"] == "pending"
        _wait_for_event(store, response.json()["request_id"], "notification_failed")

    def test_ntfy_gets_plain_text_and_the_audit_names_it(self, store, signer, extractor, client_factory) -> None:  # noqa: ANN001
        with listener() as (url, received):
            client = _notify_app(store, signer, extractor, svc.NtfyNotifier(url), client_factory=client_factory)
            response = client.post("/v1/broker/requests", json=_body(reason="see a.example.test (now)"))
            request_id = response.json()["request_id"]
            _wait_for_event(store, request_id, "notification_sent")
        assert "Reason: see a[.]example[.]test (now)\n" in received[0][1].decode()
        (sent,) = [e for e in store.audit_events(request_id) if e["event"] == "notification_sent"]
        assert sent["summary"] == "ntfy"

    def test_apprise_gets_plain_text_and_the_audit_names_it(self, store, signer, extractor, client_factory) -> None:  # noqa: ANN001
        with listener() as (url, received):
            client = _notify_app(store, signer, extractor, svc.AppriseNotifier(url), client_factory=client_factory)
            response = client.post("/v1/broker/requests", json=_body(reason="see a.example.test (now)"))
            request_id = response.json()["request_id"]
            _wait_for_event(store, request_id, "notification_sent")
        assert "Reason: see a[.]example[.]test (now)\n" in json.loads(received[0][1])["body"]
        (sent,) = [e for e in store.audit_events(request_id) if e["event"] == "notification_sent"]
        assert sent["summary"] == "apprise"

    def test_env_without_webhook_file_disables_notification(self, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.delenv("PVE_BROKER_NOTIFY_WEBHOOK_FILE", raising=False)
        assert svc.DiscordNotifier.from_file("") is None

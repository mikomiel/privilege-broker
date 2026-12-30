"""Tests for schema step 16, ``pve-grant-v1``, and pull-mode pickup/expiry alignment."""

from __future__ import annotations

import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest

from privilege_broker.core import migrations
from privilege_broker.core.canonical import b64encode, canonical_json, sha256
from privilege_broker.core.pickup import (
    POLL_EXECUTING_SECONDS,
    POLL_WAITING_SECONDS,
    PVE_GRANT_SECONDS,
    PVE_PULL_PICKUP_WINDOW_SECONDS,
    poll_after_seconds,
    pve_expired,
    pve_pull_expired,
    pve_pull_grant_deadline,
)
from privilege_broker.core.signing import SigningKey
from privilege_broker.core.store import Store
from privilege_broker.pve.grant import PVE_GRANT_MAX_TTL_SECONDS, PVE_GRANT_SCHEMA, PveGrant, sign_grant, verify_grant

SCHEMAS = Path(__file__).parent / "schemas"
NOW = 1_798_625_110
REQ_ID = "00000000-0000-4000-8000-000000000001"
EXECUTOR = "pve-node-a.example.test"
DIGEST_A = sha256(b"request-digest")
PROP_A = {"action": "ct.reboot", "target_kind": "ct", "target_id": 7001}
ARG_DIGEST_A = sha256(canonical_json(PROP_A).encode("ascii"))
REVISION_A = sha256(b"policy-revision-a")
REVISION_B = sha256(b"policy-revision-b")
SERVER = ("fastapi", "pydantic", "slowapi", "starlette", "uvicorn", "webauthn")


def _grant(**overrides) -> PveGrant:
    base = {
        "request_id": REQ_ID, "approval_id": REQ_ID, "request_digest": DIGEST_A,
        "arguments_digest": ARG_DIGEST_A, "executor": EXECUTOR, "policy_version": 3,
        "policy_revision": None, "issued_at": NOW, "expires_at": NOW + 90,
    }
    return PveGrant(**(base | overrides))


def _create_step_15(path: Path) -> None:
    with closing(sqlite3.connect(path, isolation_level=None)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript((SCHEMAS / "step-15.sql").read_text(encoding="utf-8"))
        conn.execute("PRAGMA user_version = 15")
        conn.execute(
            "INSERT INTO broker_requests (request_id, action, ct_id, reason, requester, self_reported_hostname, "
            "mtls_identity, observed_source_ip, ssh_public_key, ssh_fingerprint, request_nonce, canonical, digest, "
            "status, expires_at, certificate_fetched) VALUES "
            "('ssh-1', 'ct.reboot', 7001, 'r', 'demo', 'host', 'agent-a', '192.0.2.10', 'ssh-ed25519 AAAA', "
            "'SHA256:x', 'n1', '{}', ?, 'approved', ?, 1)",
            (DIGEST_A, NOW + 300),
        )


def test_step_16_preserves_legacy_ssh_rows_and_adds_partial_indexes(tmp_path) -> None:
    db = tmp_path / "broker.sqlite3"
    _create_step_15(db)
    with closing(Store(db)) as store:
        migrations.migrate(store)
        migrations.migrate(store)  # idempotent re-open at the last schema step
        assert migrations.schema_number(store.connection) == len(migrations.STEPS)
        row = dict(store.connection.execute("SELECT * FROM broker_requests WHERE request_id = 'ssh-1'").fetchone())
        assert (row["action"], row["ct_id"], row["certificate_fetched"], row["digest"]) == (
            "ct.reboot", 7001, 1, DIGEST_A
        )
        new_cols = (
            "execution_mode", "target_kind", "target_id", "proposal_json", "arguments_digest",
            "claimed_at", "claimed_by", "grant_expires_at", "result_verified",
        )
        assert all(row[col] is None for col in new_cols)
        indexes = {r[0] for r in store.connection.execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
        assert {
            "idx_broker_requests_pull_work", "idx_broker_requests_pull_recover",
            "idx_broker_requests_requester_created", "idx_broker_requests_pull_outcome_due",
        } <= indexes
        plan = store.connection.execute(
            "EXPLAIN QUERY PLAN SELECT request_id FROM broker_requests "
            "WHERE execution_mode = 'pull' AND claimed_at IS NULL AND status = 'approved' "
            "ORDER BY expires_at, request_id"
        ).fetchall()
        assert any("idx_broker_requests_pull_work" in r["detail"] for r in plan)


@pytest.mark.parametrize("policy_version", [2, 3])
@pytest.mark.parametrize("policy_revision", [None, REVISION_A])
def test_grant_round_trip_and_envelope(policy_version, policy_revision) -> None:
    signer = SigningKey.generate()
    signed = sign_grant(_grant(policy_version=policy_version, policy_revision=policy_revision), signer)
    env = signed.to_envelope()
    assert set(env) == {"grant", "signature"} and env["grant"]["schema"] == PVE_GRANT_SCHEMA
    assert set(env["grant"]) == {
        "schema", "request_id", "approval_id", "request_digest", "arguments_digest",
        "executor", "policy_version", "policy_revision", "issued_at", "expires_at",
    }
    parsed = PveGrant.from_claims(env["grant"], env["signature"])
    claims = verify_grant(
        parsed, signer.private_key.public_key(), expected_executor=EXECUTOR, expected_policy_version=policy_version,
        expected_policy_revision=policy_revision, expected_request_id=REQ_ID,
        expected_arguments_digest=ARG_DIGEST_A, now=NOW,
    )
    assert claims == env["grant"]


@pytest.mark.parametrize(("offset", "accepted"), [(-1, False), (0, True), (89, True), (90, False), (91, False)])
def test_grant_half_open_validity_boundaries(offset, accepted) -> None:
    signer = SigningKey.generate()
    signed = sign_grant(_grant(issued_at=NOW, expires_at=NOW + 90), signer)
    kwargs = {"expected_executor": EXECUTOR, "expected_policy_version": 3, "now": NOW + offset}
    if accepted:
        assert verify_grant(signed, signer.private_key.public_key(), **kwargs)
    else:
        with pytest.raises(ValueError, match="not yet valid|expired"):
            verify_grant(signed, signer.private_key.public_key(), **kwargs)


@pytest.mark.parametrize(
    ("overrides", "verify_kwargs", "match"),
    [
        ({"expires_at": NOW}, {}, "TTL"),
        ({"expires_at": NOW - 1}, {}, "TTL"),
        ({"expires_at": NOW + PVE_GRANT_MAX_TTL_SECONDS + 1}, {}, "TTL"),
        ({"issued_at": True}, {}, "integer"),
        ({"expires_at": False}, {}, "integer"),
        ({"policy_version": True}, {}, "integer"),
        ({"policy_version": False}, {}, "integer"),
        ({"policy_version": 4}, {}, "policy_version"),
        ({"policy_revision": "not-a-digest"}, {}, "policy_revision"),
        ({}, {"expected_executor": "pve-node-b.example.test"}, "executor"),
        ({}, {"expected_policy_version": 2}, "policy_version"),
        ({}, {"expected_policy_revision": REVISION_B}, "policy_revision"),
        ({}, {"expected_request_id": "00000000-0000-4000-8000-000000000002"}, "request_id"),
        ({}, {"expected_arguments_digest": sha256(canonical_json(PROP_A | {"action": "ct.stop"}).encode())}, "digest"),
        ({}, {"expected_arguments_digest": sha256(canonical_json(PROP_A | {"target_id": 7002}).encode())}, "digest"),
    ],
)
def test_grant_refusals(overrides, verify_kwargs, match) -> None:
    signer = SigningKey.generate()
    if overrides:
        with pytest.raises(ValueError, match=match):
            sign_grant(_grant(**overrides), signer)
        return
    signed = sign_grant(_grant(policy_revision=REVISION_A), signer)
    kwargs = {"expected_executor": EXECUTOR, "expected_policy_version": 3, "now": NOW} | verify_kwargs
    with pytest.raises(ValueError, match=match):
        verify_grant(signed, signer.private_key.public_key(), **kwargs)


def test_grant_rejects_tampered_fields_signature_and_extra_keys() -> None:
    signer = SigningKey.generate()
    pub = signer.private_key.public_key()
    signed = sign_grant(_grant(), signer)
    kwargs = {"expected_executor": EXECUTOR, "expected_policy_version": 3, "now": NOW}
    for tampered in (
        replace(signed, request_digest=sha256(b"other")),
        replace(signed, arguments_digest=sha256(b"other")),
        replace(signed, signature=bytes([signed.signature[0] ^ 1]) + signed.signature[1:]),
        replace(signed, signature=b""),
    ):
        with pytest.raises(ValueError, match="signature"):
            verify_grant(tampered, pub, **kwargs)
    with pytest.raises(ValueError, match="signature"):
        verify_grant(signed, SigningKey.generate().private_key.public_key(), **kwargs)
    with pytest.raises(ValueError, match="keys"):
        PveGrant.from_claims(signed.to_claims() | {"action": "ct.reboot"}, b64encode(signed.signature))
    with pytest.raises(ValueError, match="canonical"):
        PveGrant.from_claims(signed.to_claims(), b64encode(signed.signature) + "==")


def test_pickup_claimed_interval_and_pull_expiry_boundaries() -> None:
    assert (PVE_PULL_PICKUP_WINDOW_SECONDS, PVE_GRANT_SECONDS) == (90, 90)
    assert poll_after_seconds("approved", "claimed", picked_up=True) == POLL_EXECUTING_SECONDS == 15
    assert poll_after_seconds("approved", "not_executed", picked_up=False) == POLL_WAITING_SECONDS == 5
    assert poll_after_seconds("approved", "awaiting_report", picked_up=True, report_expected=False) is None
    assert poll_after_seconds("approved", "awaiting_report", picked_up=True, report_expected=True) == 15
    assert pve_pull_expired("approved", NOW, NOW - 1, claimed=False) is False
    assert pve_pull_expired("approved", NOW, NOW, claimed=False) is True
    assert pve_pull_expired("approved", NOW, NOW + 1, claimed=False) is True
    assert pve_pull_expired("approved", NOW, NOW, claimed=True) is False
    assert pve_pull_expired("pending", NOW, NOW, claimed=False) is True
    assert pve_pull_expired("denied", NOW, NOW + 10, claimed=False) is False
    assert pve_expired("approved", NOW, NOW, picked_up=False) is False  # legacy SSH unchanged in PR 1.2a
    assert pve_expired("approved", NOW, NOW + 1, picked_up=False) is True
    assert pve_pull_grant_deadline(NOW + 20, NOW, pickup_deadline=None) == NOW + 20
    assert pve_pull_grant_deadline(NOW + 20, NOW, pickup_deadline=NOW + 20) == NOW + 90


def test_grant_module_needs_no_server_extra() -> None:
    code = (
        f"import sys\nclass Block:\n"
        f"    @staticmethod\n"
        f"    def find_spec(name, path=None, target=None):\n"
        f"        if name in {SERVER!r}: raise ModuleNotFoundError(name)\n"
        f"sys.meta_path.insert(0, Block)\n"
        f"import privilege_broker.pve.grant\n"
    )
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30, check=False)
    assert res.returncode == 0, res.stderr

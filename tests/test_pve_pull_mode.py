"""End-to-end tests for ``PVE_BROKER_EXECUTION_MODE=pull`` and approval binding."""

from __future__ import annotations

import html
import json
import math
import sqlite3
import threading
import time
from contextlib import closing

import pytest
from fastapi.testclient import TestClient
from test_operator_ui import ORIGIN, PASSKEY_ID, _sign_in, _ssh_pubkey, _Verifier
from test_pve_pull_routes import AGENT, NODE_A, POLICY, TOKEN, _claim, _client, _row
from test_pve_pull_routes import KEY as LEASE_KEY
from test_pve_refusals import _passkey
from test_pve_result import NOW, clock  # noqa: F401

from privilege_broker.core import monitoring
from privilege_broker.core.audit import list_events
from privilege_broker.core.canonical import b64encode, canonical_json, sha256
from privilege_broker.core.codes import Code, RefusedError
from privilege_broker.core.identity import TrustedProxyMtlsExtractor, VerifiedClient
from privilege_broker.core.pickup import PVE_PULL_PICKUP_WINDOW_SECONDS
from privilege_broker.pve.service import BrokerStore, _strict_proposal_json, create_broker_app, read_settings

KEY = _ssh_pubkey()
CREATE_BODY = {"action": "ct.reboot", "ct_id": 7001, "reason": "restart", "requester": "demo"}
OTHER = {"x-pve-broker-mtls-identity": "other-agent", "x-pve-broker-mtls-source-ip": "192.0.2.99"}


def _pull_client(store: BrokerStore) -> TestClient:
    agents = TrustedProxyMtlsExtractor({"agent-demo": "192.0.2.10", "other-agent": "192.0.2.99"})
    execs = TrustedProxyMtlsExtractor({"pve-node-a": "192.0.2.21"})
    app = create_broker_app(
        store, LEASE_KEY, agents, origin=ORIGIN, verifier=_Verifier(), policy=POLICY,
        execution_mode="pull", executor_extractor=execs, monitoring_token=TOKEN,
    )
    return TestClient(app, base_url=ORIGIN, headers={"origin": ORIGIN}, client=("127.0.0.1", 40000),
                      raise_server_exceptions=False)


def _approve(client, request_id: str) -> None:
    url = f"/v1/broker/requests/{request_id}/approval"
    challenge = client.get(f"{url}/options").json()["challenge"]
    client_data = b64encode(json.dumps({"challenge": challenge}).encode())
    cred = {"id": PASSKEY_ID, "challenge": challenge, "response": {"clientDataJSON": client_data}}
    assert client.post(url, json={"credential": cred}).status_code == 200


def _create_pull(client, **extra) -> str:
    reply = client.post("/v1/broker/requests", headers=AGENT, json=CREATE_BODY | extra)
    assert reply.status_code == 201
    data = reply.json()
    assert data["execution_mode"] == "pull" and data["poll_after_seconds"] == 5
    return data["request_id"]


def test_read_settings_pull_mode_needs_no_ca_or_ssh_keygen(tmp_path, monkeypatch, clock) -> None:  # noqa: F811
    from privilege_broker.pve.authorization import LeaseSigner

    (tmp_path / "lease.pem").write_bytes(LeaseSigner.generate().to_pem())
    policy = {"version": 2, "grants": {"ct.reboot": [7001]}, "snapshot_retention_days": 7}
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    for name, value in {
        "PVE_BROKER_DATABASE": f"{tmp_path}/broker.sqlite3",
        "PVE_BROKER_LEASE_KEY_PATH": f"{tmp_path}/lease.pem",
        "PVE_BROKER_POLICY_FILE": f"{tmp_path}/policy.json",
        "PVE_BROKER_RP_ID": "broker.example.test",
        "PVE_BROKER_ORIGIN": ORIGIN,
        "PVE_BROKER_MTLS_CLIENTS_JSON": '{"agent-demo": "192.0.2.10"}',
        "PVE_BROKER_EXECUTION_MODE": "pull",
    }.items():
        monkeypatch.setenv(name, value)
    for var in ("PVE_BROKER_CA_KEY_PATH", "PVE_BROKER_CERT_SOURCE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PATH", "")
    _, settings = read_settings()
    assert settings["execution_mode"] == "pull" and settings["cert_signer"] is None
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as store:
        client = _client(store, execution_mode="pull", cert_signer=None)
        checks = client.get("/ready", headers={"Authorization": f"Bearer {TOKEN}"}).json()["checks"]
        assert checks["certificate_authority"] == "not_required"
        assert checks["temporary_directory"] == "not_required"
    monkeypatch.setenv("PVE_BROKER_CA_KEY_PATH", "/nonexistent/ca-key")
    assert read_settings()[1]["cert_signer"] is None
    monkeypatch.setenv("PVE_BROKER_EXECUTION_MODE", "bogus-mode")
    with pytest.raises(RuntimeError, match="PVE_BROKER_EXECUTION_MODE") as exc:
        read_settings()
    assert "bogus-mode" not in str(exc.value)


def test_pull_create_keyless_idempotency_and_strict_json(tmp_path, clock) -> None:  # noqa: F811
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as store:
        client = _client(store, execution_mode="pull")
        for supplied in (KEY, "", None):
            body = CREATE_BODY | {"ssh_public_key": supplied}
            refused = client.post("/v1/broker/requests", headers=AGENT, json=body)
            assert (refused.status_code, refused.json()["code"]) == (422, "invalid_request")
        for raw in (
            '{"action":"ct.reboot","ct_id":7001,"reason":"r","requester":"d","self_reported_hostname":"x\\ud800"}',
            '{"action":"ct.reboot","ct_id":7001,"reason":"r","requester":"d","x":NaN}',
            '{"action":"ct.reboot","ct_id":7001,"reason":"r","requester":"d","x":Infinity}',
        ):
            headers = AGENT | {"Content-Type": "application/json"}
            assert client.post("/v1/broker/requests", headers=headers, content=raw).status_code == 422
        for bad in ({"x": math.nan}, {"x": math.inf}, {"x": "\ud800"}):
            with pytest.raises(RefusedError) as exc:
                _strict_proposal_json(bad, "bad")
            assert exc.value.code == Code.INVALID_REQUEST
        with pytest.raises(RefusedError) as exc:
            store.submit_broker_request(
                "ct.reboot", 7001, "bad\ud800", "demo", "", VerifiedClient("agent-demo", "192.0.2.10"),
                policy=POLICY, execution_mode="pull", now=NOW,
            )
        assert exc.value.code == Code.INVALID_REQUEST
        idem = AGENT | {"Idempotency-Key": "00000000-0000-4000-8000-000000000001"}
        first = client.post("/v1/broker/requests", headers=idem, json=CREATE_BODY)
        replay = client.post("/v1/broker/requests", headers=idem, json=CREATE_BODY)
        assert (first.status_code, replay.status_code) == (201, 200)
        request_id = first.json()["request_id"]
        assert replay.json()["request_id"] == request_id
        row = _row(store, request_id)
        assert (row["execution_mode"], row["target_kind"], row["target_id"]) == ("pull", "ct", 7001)
        assert (row["ssh_public_key"], row["ssh_fingerprint"]) == ("", "")
        canonical = json.loads(row["canonical"])
        assert canonical["execution_mode"] == "pull" and canonical["arguments_digest"] == row["arguments_digest"]
        assert sha256(canonical_json(canonical).encode("ascii")) == row["digest"]
        # Reusing the same idempotency key under ssh mode fails closed.
        ssh_client = _client(store, execution_mode="ssh")
        conflict = ssh_client.post("/v1/broker/requests", headers=idem, json=CREATE_BODY | {"ssh_public_key": KEY})
        assert (conflict.status_code, conflict.json()["code"]) == (409, "idempotency_conflict")
        missing_key = ssh_client.post("/v1/broker/requests", headers=AGENT, json=CREATE_BODY)
        assert (missing_key.status_code, missing_key.json()["code"]) == (422, "invalid_request")


def test_pull_approval_binding_tamper_ssh_refusals_and_status(tmp_path, clock) -> None:  # noqa: F811
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as store:
        client = _pull_client(store)
        _passkey(store)
        _sign_in(client)
        request_id = _create_pull(client)
        page = html.unescape(client.get(f"/v1/broker/requests/{request_id}/approval").text)
        before = _row(store, request_id)
        assert before["arguments_digest"] in page and "Arguments digest" in page and "Parameters" in page
        _approve(client, request_id)
        approved = _row(store, request_id)
        assert (approved["status"], approved["lease_id"], approved["lease_json"]) == ("approved", None, None)
        assert approved["pickup_deadline"] == NOW + PVE_PULL_PICKUP_WINDOW_SECONDS
        assert f"arguments digest {approved['arguments_digest']}" in list_events(store, request_id)[-1]["summary"]

        # SSH routes refuse pull rows deterministically without leaking to other callers.
        for method, suffix, body in (
            ("POST", "/certificate", {"ssh_public_key": KEY}),
            ("POST", "/certificate", {}),
            ("GET", "/lease", None),
            ("POST", "/result", {"state": "succeeded", "code": "OK"}),
        ):
            url = f"/v1/broker/requests/{request_id}{suffix}"
            reply = client.request(method, url, headers=AGENT, json=body)
            assert (reply.status_code, reply.json()["code"]) == (409, "execution_mode_mismatch")
        leak_check = client.post(f"/v1/broker/requests/{request_id}/certificate", headers=OTHER, json={})
        assert (leak_check.status_code, leak_check.json()["code"]) == (400, "invalid_request")

        # Tampering 1 parameter + matching arguments_digest after approval fails /claim.
        tampered = json.loads(approved["proposal_json"])
        tampered["params"] = {"force": 1}
        tampered_json = canonical_json(tampered)
        tampered_digest = sha256(tampered_json.encode("ascii"))
        store.connection.execute(
            "UPDATE broker_requests SET proposal_json = ?, arguments_digest = ? WHERE request_id = ?",
            (tampered_json, tampered_digest, request_id),
        )
        refused = _claim(client, request_id)
        assert (refused.status_code, refused.json()["code"]) == (409, "digest_mismatch")
        assert _row(store, request_id)["claimed_at"] is None

        # Tampering canonical JSON without updating digest also fails /claim.
        store.connection.execute(
            "UPDATE broker_requests SET proposal_json = ?, arguments_digest = ? WHERE request_id = ?",
            (approved["proposal_json"], approved["arguments_digest"], request_id),
        )
        alt_doc = json.loads(approved["canonical"]) | {"reason": "altered"}
        store.connection.execute(
            "UPDATE broker_requests SET canonical = ? WHERE request_id = ?",
            (canonical_json(alt_doc), request_id),
        )
        refused = _claim(client, request_id)
        assert (refused.status_code, refused.json()["code"]) == (409, "digest_mismatch")

        # Restored approved row claims cleanly, exposes claimed state, then verified report.
        store.connection.execute(
            "UPDATE broker_requests SET canonical = ? WHERE request_id = ?", (approved["canonical"], request_id)
        )
        claimed = _claim(client, request_id)
        assert claimed.status_code == 200
        assert claimed.json()["grant"]["request_digest"] == approved["digest"]
        assert claimed.json()["grant"]["arguments_digest"] == approved["arguments_digest"]
        view = client.get(f"/v1/broker/requests/{request_id}", headers=AGENT).json()
        assert (view["execution_mode"], view["execution_state"], view["pickup_state"]) == (
            "pull", "claimed", "picked_up"
        )
        assert view["poll_after_seconds"] == 15 and view["execution_report"] is None
        res = client.post(
            f"/v1/pve/requests/{request_id}/result", headers=NODE_A, json={"state": "succeeded", "code": "TASK_OK"}
        )
        assert res.status_code == 200
        done = client.get(f"/v1/broker/requests/{request_id}", headers=AGENT).json()
        assert (done["execution_mode"], done["execution_state"]) == ("pull", "succeeded")
        assert done["execution_report"] == {
            "code": "TASK_OK", "reported_at": NOW, "verified": True, "execution_source": "executor"
        }

        # Legacy NULL row stays ssh with verified: false.
        store.connection.execute(
            "UPDATE broker_requests SET execution_mode = NULL, result_verified = NULL WHERE request_id = ?",
            (request_id,),
        )
        legacy = client.get(f"/v1/broker/requests/{request_id}", headers=AGENT).json()
        assert legacy["execution_mode"] == "ssh" and legacy["execution_report"]["verified"] is False


def test_pull_restart_with_active_ssh_rows_blocks_ready_and_approve(tmp_path, clock) -> None:  # noqa: F811
    auth = {"Authorization": f"Bearer {TOKEN}"}
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as store:
        ssh = _client(store, execution_mode="ssh")
        _passkey(store)
        ssh_id = ssh.post(
            "/v1/broker/requests", headers=AGENT, json=CREATE_BODY | {"ssh_public_key": KEY}
        ).json()["request_id"]
        pull = _client(store, execution_mode="pull", cert_signer=None)
        ready = pull.get("/ready", headers=auth)
        assert ready.status_code == 503 and ready.json()["checks"]["certificate_authority"] == "missing"
        _sign_in(pull)
        url = f"/v1/broker/requests/{ssh_id}/approval"
        challenge = pull.get(f"{url}/options").json()["challenge"]
        cred = {"id": PASSKEY_ID, "challenge": challenge,
                "response": {"clientDataJSON": b64encode(json.dumps({"challenge": challenge}).encode())}}
        refused = pull.post(url, json={"credential": cred})
        assert (refused.status_code, refused.json()["code"]) == (409, "execution_mode_mismatch")
        row = _row(store, ssh_id)
        assert (row["status"], row["lease_id"], row["lease_json"]) == ("pending", None, None)
        assert pull.post(f"/v1/broker/requests/{ssh_id}/denial").status_code == 200
        drained = _client(store, execution_mode="pull", cert_signer=None).get("/ready", headers=auth)
        assert drained.status_code == 200 and drained.json()["checks"]["certificate_authority"] == "not_required"
        assert drained.json()["checks"]["temporary_directory"] == "not_required"

        ssh2 = ssh.post(
            "/v1/broker/requests", headers=AGENT, json=CREATE_BODY | {"ssh_public_key": KEY}
        ).json()["request_id"]
        _sign_in(ssh)
        _approve(ssh, ssh2)
        blocked = _client(store, execution_mode="pull", cert_signer=None).get("/ready", headers=auth)
        assert blocked.status_code == 503 and blocked.json()["checks"]["certificate_authority"] == "missing"
        clock[0] = _row(store, ssh2)["expires_at"] + 1
        after = _client(store, execution_mode="pull", cert_signer=None).get("/ready", headers=auth)
        assert after.status_code == 200 and after.json()["checks"]["certificate_authority"] == "not_required"


def test_pull_readiness_bounded_under_held_lock_and_sqlite_error(tmp_path, monkeypatch, clock) -> None:  # noqa: F811
    auth = {"Authorization": f"Bearer {TOKEN}"}
    monkeypatch.setattr(monitoring, "LOCK_WAIT_SECONDS", 0.05)
    with closing(BrokerStore(tmp_path / "broker.sqlite3")) as store:
        pull = _client(store, execution_mode="pull", cert_signer=None)
        held, release = threading.Event(), threading.Event()

        def hold() -> None:
            with store.lock:
                held.set()
                release.wait(5)

        thread = threading.Thread(target=hold)
        thread.start()
        try:
            assert held.wait(5)
            started = time.monotonic()
            busy = pull.get("/ready", headers=auth)
            assert time.monotonic() - started < 2.0
        finally:
            release.set()
            thread.join(5)
        checks = busy.json()["checks"]
        assert busy.status_code == 503
        assert (checks["database"], checks["certificate_authority"], checks["temporary_directory"]) == (
            "busy", "busy", "busy"
        )

        class _BrokenConnection:
            def execute(self, *_args):
                raise sqlite3.OperationalError("synthetic")

        with monkeypatch.context() as mp:
            mp.setattr(store, "_connection", _BrokenConnection())
            assert store.ssh_requests_status(NOW) == "error"

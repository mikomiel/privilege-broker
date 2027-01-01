"""Integration tests for the passkey-gated operator console and history API."""

from __future__ import annotations

import html
import json
import re
import sqlite3
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from privilege_broker.core.migrations import migrate
from privilege_broker.pve.authorization import LeaseSigner, b64encode
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerPasskey, BrokerStore, create_broker_app, create_broker_app_from_env
from privilege_broker.ui.labels import PveDisplayLabels, UniFiDisplayLabels
from privilege_broker.unifi import API_PREFIX, UniFiPolicy

ORIGIN = "https://broker.example.test"
SITE = "a0000000-0000-4000-8000-000000000001"
SRC = "a0000000-0000-4000-8000-000000000002"
DST = "a0000000-0000-4000-8000-000000000003"
PROXY_TOKEN = "synthetic-operator-proxy-test-value"
PASSKEY_ID = b64encode(b"operator-test-passkey")
UNIFI_REQ = {"x-pve-broker-mtls-identity": "unifi-req", "x-pve-broker-mtls-source-ip": "192.0.2.10"}
UNIFI_OP = {"x-unifi-broker-operator": PROXY_TOKEN, "origin": ORIGIN}
PVE_REQ = {"x-pve-broker-mtls-identity": "pve-agent", "x-pve-broker-mtls-source-ip": "192.0.2.20"}


class _Verifier:
    def verify(self, credential, challenge, passkey):
        if credential.get("challenge") != b64encode(challenge):
            raise ValueError("challenge mismatch")
        return passkey.operator, passkey.sign_count + 1


class _PveExtractor:
    def extract(self, request):
        from privilege_broker.pve.authorization import VerifiedClient

        ident = request.headers.get("x-pve-broker-mtls-identity")
        ip = request.headers.get("x-pve-broker-mtls-source-ip")
        if ident == "pve-agent" and ip == "192.0.2.20":
            return VerifiedClient(identity=ident, source_ip=ip)
        raise PermissionError("not authorized")


def _ssh_pubkey() -> str:
    return LeaseSigner.generate().public_key_openssh()


def _make_app(tmp_path: Path, *, with_unifi: bool = True, with_passkey: bool = True, **options):
    db = tmp_path / "broker.sqlite3"
    store = BrokerStore(db)
    migrate(store)
    if with_passkey:
        store.add_passkey(BrokerPasskey(PASSKEY_ID, "operator-alice", b"pk-bytes", 1))
    unifi_policy = (
        UniFiPolicy(
            requesters={"unifi-req": "192.0.2.10"},
            executor="unifi-exec",
            executor_sources=["192.0.2.11"],
            targets=[{"site_id": SITE, "source_zone": SRC, "destination_zone": DST}],
            labels=UniFiDisplayLabels(sites={SITE: "Lab Site"}, zones={SRC: "Zone A", DST: "Zone B"}),
        )
        if with_unifi
        else None
    )
    app = create_broker_app(
        store=store,
        signer=LeaseSigner.generate(),
        extractor=_PveExtractor(),
        rp_id="broker.example.test",
        origin=ORIGIN,
        policy=Policy({"ct.reboot": frozenset({9001}), "ct.start": frozenset({9001})}, 7),
        verifier=_Verifier(),
        unifi_policy=unifi_policy,
        unifi_operator_token=PROXY_TOKEN,
        pve_labels=PveDisplayLabels(version=1, containers={9001: "app-example"}),
        **options,
    )
    client = TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 40000))
    return store, client


def _sign_in(client: TestClient) -> dict:
    opt = client.post("/v1/operator/session/options", headers={"origin": ORIGIN})
    assert opt.status_code == 200, opt.text
    # Milliseconds: the lifetime of a sign-in challenge.
    assert opt.json()["options"]["timeout"] == 120_000
    challenge_id = opt.json()["challenge_id"]
    challenge = opt.json()["options"]["challenge"]
    resp = client.post(
        "/v1/operator/session",
        headers={"origin": ORIGIN},
        json={"challenge_id": challenge_id, "credential": {"id": PASSKEY_ID, "challenge": challenge}},
    )
    assert resp.status_code == 200, resp.text
    return {"challenge_id": challenge_id, "challenge": challenge, "response": resp}


def _create_unifi_create(client: TestClient, *, name: str = "Allow Test", reason: str = "Rule <script>") -> str:
    body = {
        "operation": "create",
        "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
        "policy_id": None,
        "before": None,
        "after": {
            "name": name,
            "enabled": False,
            "source": {"zoneId": SRC},
            "destination": {"zoneId": DST},
        },
        "order": {"beforeSystemDefined": [], "afterSystemDefined": []},
        "reason": reason,
    }
    created = client.post(API_PREFIX, json=body, headers=UNIFI_REQ)
    assert created.status_code == 201, created.text
    return created.json()["request_id"]


def test_unauthenticated_root_leaks_nothing_and_api_returns_401(tmp_path: Path):
    store, client = _make_app(tmp_path)
    try:
        pve_id = client.post(
            "/v1/broker/requests",
            headers=PVE_REQ,
            json={
                "action": "ct.reboot",
                "ct_id": 9001,
                "reason": "SECRET-PVE-REASON",
                "requester": "demo",
                "ssh_public_key": _ssh_pubkey(),
            },
        ).json()["request_id"]
        unifi_id = _create_unifi_create(client, name="SECRET-RULE-NAME", reason="SECRET-UNIFI-REASON")

        page = client.get("/")
        assert page.status_code == 200
        assert page.headers["cache-control"] == "no-store"
        assert page.headers["referrer-policy"] == "no-referrer"
        assert page.text.count("</script>") == 1
        assert "__SESSION__" not in page.text
        for leaked in (pve_id, unifi_id, "SECRET-PVE-REASON", "SECRET-RULE-NAME", "SECRET-UNIFI-REASON"):
            assert leaked not in page.text

        assert client.get("/v1/operator/requests").status_code == 401
        assert client.post("/v1/operator/session/options").status_code == 403
        assert (
            client.post("/v1/operator/session/options", headers={"origin": "https://evil.example.test"}).status_code
            == 403
        )
        assert client.post("/v1/operator/logout").status_code == 403
    finally:
        store.close()


def test_session_cookie_flags_replay_refusal_and_logout(tmp_path: Path):
    store, client = _make_app(tmp_path)
    try:
        signed = _sign_in(client)
        resp = signed["response"]
        set_cookie = resp.headers["set-cookie"].lower()
        assert "__host-broker_session=" in set_cookie
        assert "httponly" in set_cookie
        assert "secure" in set_cookie
        assert "samesite=strict" in set_cookie

        # Passkey sign_count incremented and audit recorded.
        assert store.list_passkeys()[0].sign_count == 2
        events = [r["event"] for r in store.audit_events("operator-session")]
        assert "operator_session_created" in events

        # Replaying the exact same challenge fails closed with 409.
        replay = client.post(
            "/v1/operator/session",
            headers={"origin": ORIGIN},
            json={
                "challenge_id": signed["challenge_id"],
                "credential": {"id": PASSKEY_ID, "challenge": signed["challenge"]},
            },
        )
        assert replay.status_code == 409

        # Authenticated API works.
        assert client.get("/v1/operator/requests").status_code == 200

        # Logout revokes session server-side even if the old cookie is replayed.
        old_cookie = resp.cookies.get("__Host-broker_session")
        assert old_cookie is not None
        out = client.post("/v1/operator/logout", headers={"origin": ORIGIN})
        assert out.status_code == 200
        assert client.get("/v1/operator/requests").status_code == 401
        assert client.get("/v1/operator/requests", cookies={"__Host-broker_session": old_cookie}).status_code == 401
    finally:
        store.close()


def test_unified_history_filters_pagination_xss_and_honest_states(tmp_path: Path):
    store, client = _make_app(tmp_path)
    try:
        pve_id = client.post(
            "/v1/broker/requests",
            headers=PVE_REQ,
            json={
                "action": "ct.reboot",
                "ct_id": 9001,
                "reason": "Reboot </script><script>alert(1)</script>",
                "requester": "demo",
                "ssh_public_key": _ssh_pubkey(),
            },
        ).json()["request_id"]
        unifi_id = _create_unifi_create(
            client,
            name="Rule </script><img src=x>",
            reason="Test UniFi entry",
        )
        _sign_in(client)

        home = client.get("/")
        assert home.status_code == 200
        assert "</script><script>" not in home.text
        assert "<img src=x>" not in home.text
        assert home.text.count("</script>") == 1

        all_data = client.get("/v1/operator/requests").json()
        assert all_data["counts"] == {"all": 2, "pending": 2, "pve": 1, "unifi": 1}
        by_id = {item["request_id"]: item for item in all_data["items"]}
        assert by_id[pve_id]["provider"] == "pve"
        assert by_id[pve_id]["title"] == "CT 9001 (app-example)"
        assert by_id[pve_id]["execution_state"] is None
        assert by_id[pve_id]["certificate_fetched"] is False
        for item in by_id.values():
            assert (item["pickup_state"], item["pickup_deadline"]) == (None, None)
        assert by_id[unifi_id]["provider"] == "unifi"
        assert by_id[unifi_id]["execution_state"] == "not_executed"
        assert "Zone A" in by_id[unifi_id]["subtitle"]

        # Provider / search / status filters and pagination.
        assert client.get("/v1/operator/requests?provider=pve").json()["total"] == 1
        assert client.get("/v1/operator/requests?provider=unifi").json()["total"] == 1
        assert client.get("/v1/operator/requests?q=zone%20a").json()["total"] == 1
        assert client.get("/v1/operator/requests?status=denied").json()["total"] == 0
        paged = client.get("/v1/operator/requests?limit=1&offset=1").json()
        assert paged["total"] == 2
        assert len(paged["items"]) == 1

        # Invalid filters fail closed with 400.
        assert client.get("/v1/operator/requests?provider=other").status_code == 400
        assert client.get("/v1/operator/requests?status=bogus").status_code == 400
        assert client.get("/v1/operator/requests?limit=0").status_code == 400
        assert client.get("/v1/operator/requests?offset=-1").status_code == 400

        # Active operator session cookie NEVER authorizes approval without per-request passkey.
        bad_approve = client.post(
            f"/v1/broker/requests/{pve_id}/approval",
            headers={"origin": ORIGIN},
            json={"credential": {"id": PASSKEY_ID, "challenge": "not-valid"}},
        )
        assert bad_approve.status_code == 409
        bad_unifi_approve = client.post(
            f"{API_PREFIX}/{unifi_id}/approval",
            headers=UNIFI_OP,
            json={"credential": {"id": PASSKEY_ID, "challenge": "not-valid"}},
        )
        assert bad_unifi_approve.status_code == 409
    finally:
        store.close()


def test_expired_session_is_rejected_and_legacy_created_at_migrates(tmp_path: Path):
    db = tmp_path / "legacy.sqlite3"
    now = int(time.time())
    # Create a legacy broker_requests table without created_at.
    conn = sqlite3.connect(db)
    conn.executescript(
        """
        CREATE TABLE broker_requests (
          request_id TEXT PRIMARY KEY,
          action TEXT NOT NULL,
          ct_id INTEGER NOT NULL,
          reason TEXT NOT NULL,
          requester TEXT NOT NULL,
          self_reported_hostname TEXT NOT NULL,
          mtls_identity TEXT NOT NULL,
          observed_source_ip TEXT NOT NULL,
          ssh_public_key TEXT NOT NULL,
          ssh_fingerprint TEXT NOT NULL,
          request_nonce TEXT NOT NULL,
          canonical TEXT NOT NULL,
          digest TEXT NOT NULL,
          status TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          approved_by TEXT,
          lease_id TEXT,
          lease_json TEXT,
          certificate_fetched INTEGER DEFAULT 0
        );
        CREATE TABLE broker_audit_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          created_at INTEGER NOT NULL,
          request_id TEXT NOT NULL,
          event TEXT NOT NULL,
          summary TEXT NOT NULL
        );
        """
    )
    conn.execute(
        """
        INSERT INTO broker_requests VALUES (
          'legacy-1', 'ct.start', 9001, 'legacy test', 'demo', 'host',
          'pve-agent', '192.0.2.20', 'ssh-ed25519 AAAA', 'SHA256:x', 'nonce',
          '{}', 'digest', 'approved', ?, 'alice', 'lease', '{}', 1
        )
        """,
        (now + 300,),
    )
    conn.execute(
        "INSERT INTO broker_audit_events (created_at, request_id, event, summary) "
        "VALUES (?, 'legacy-1', 'request_created', 'ok')",
        (now - 42,),
    )
    conn.commit()
    conn.close()

    store = BrokerStore(db)
    migrate(store)
    try:
        row = store.connection.execute(
            "SELECT created_at FROM broker_requests WHERE request_id = 'legacy-1'"
        ).fetchone()
        assert row["created_at"] == now - 42
        store.add_passkey(BrokerPasskey(PASSKEY_ID, "alice", b"pk", 0))
        app = create_broker_app(
            store=store,
            signer=LeaseSigner.generate(),
            extractor=_PveExtractor(),
            rp_id="broker.example.test",
            origin=ORIGIN,
            policy=Policy({"ct.start": frozenset({9001})}, 7),
            verifier=_Verifier(),
        )
        client = TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 40000))
        _sign_in(client)
        # Expire session in SQLite directly.
        with store.transaction():
            store.connection.execute("UPDATE broker_operator_sessions SET expires_at = ?", (now - 1,))
        assert client.get("/v1/operator/requests").status_code == 401
    finally:
        store.close()


def test_env_factory_reads_labels_file_and_session_ttl(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    key_path = tmp_path / "lease.pem"
    key_path.write_bytes(LeaseSigner.generate().to_pem())
    key_path.chmod(0o600)
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({"version": 2, "grants": {"ct.reboot": [9001]}, "snapshot_retention_days": 7}))
    labels_path = tmp_path / "labels.json"
    labels_path.write_text(json.dumps({"version": 1, "containers": {"9001": "app-example"}}))
    monkeypatch.setenv("PVE_BROKER_DATABASE", str(tmp_path / "state.sqlite3"))
    monkeypatch.setenv("PVE_BROKER_LEASE_KEY_PATH", str(key_path))
    monkeypatch.setenv("PVE_BROKER_POLICY_FILE", str(policy_path))
    monkeypatch.setenv("PVE_BROKER_RP_ID", "broker.example.test")
    monkeypatch.setenv("PVE_BROKER_ORIGIN", ORIGIN)
    monkeypatch.setenv("PVE_BROKER_ENROLLMENT_KEY", "synthetic-enrollment-key")
    monkeypatch.setenv("PVE_BROKER_LABELS_FILE", str(labels_path))
    monkeypatch.setenv("PVE_BROKER_OPERATOR_SESSION_TTL_SECONDS", "600")
    monkeypatch.delenv("UNIFI_BROKER_POLICY_FILE", raising=False)

    app = create_broker_app_from_env()
    assert app.state.trust_client_address is False
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get("/").status_code == 200

    monkeypatch.setenv("PVE_BROKER_TRUST_CLIENT_ADDRESS_HEADER", "true")
    app = create_broker_app_from_env()
    assert app.state.trust_client_address is True
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get("/").status_code == 200

    monkeypatch.setenv("PVE_BROKER_OPERATOR_SESSION_TTL_SECONDS", "60")
    with pytest.raises(RuntimeError, match="PVE_BROKER_OPERATOR_SESSION_TTL_SECONDS"):
        create_broker_app_from_env()

    monkeypatch.setenv("PVE_BROKER_OPERATOR_SESSION_TTL_SECONDS", "600")
    labels_path.write_text(json.dumps({"version": 99, "containers": {}}))
    with pytest.raises(RuntimeError, match="PVE_BROKER_LABELS_FILE"):
        create_broker_app_from_env()


def test_history_raw_uuid_search_and_pve_label_search(tmp_path: Path):
    rule_id = "a0000000-0000-4000-8000-000000000004"
    rule_two = "a0000000-0000-4000-8000-000000000005"
    rule_three = "a0000000-0000-4000-8000-000000000006"
    list_id = "a0000000-0000-4000-8000-000000000008"
    db = tmp_path / "search.sqlite3"
    store = BrokerStore(db)
    migrate(store)
    store.add_passkey(BrokerPasskey(PASSKEY_ID, "operator-alice", b"pk-bytes", 1))
    unifi_policy = UniFiPolicy(
        requesters={"unifi-req": "192.0.2.10"},
        executor="unifi-exec",
        executor_sources=["192.0.2.11"],
        targets=[{"site_id": SITE, "source_zone": SRC, "destination_zone": DST}],
        allow_reorder=True,
        traffic_list_sites=[SITE],
        labels=UniFiDisplayLabels(sites={SITE: "Lab Site"}, zones={SRC: "Zone A", DST: "Zone B"}),
    )
    app = create_broker_app(
        store=store,
        signer=LeaseSigner.generate(),
        extractor=_PveExtractor(),
        rp_id="broker.example.test",
        origin=ORIGIN,
        policy=Policy({"ct.reboot": frozenset({9001})}, 7),
        verifier=_Verifier(),
        unifi_policy=unifi_policy,
        unifi_operator_token=PROXY_TOKEN,
        pve_labels=PveDisplayLabels(version=1, containers={9001: "app-example"}),
    )
    client = TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 40000))
    try:
        pve_id = client.post(
            "/v1/broker/requests",
            headers=PVE_REQ,
            json={
                "action": "ct.reboot",
                "ct_id": 9001,
                "reason": "Scheduled maintenance",
                "requester": "demo",
                "ssh_public_key": _ssh_pubkey(),
            },
        ).json()["request_id"]
        delete_id = client.post(
            API_PREFIX,
            headers=UNIFI_REQ,
            json={
                "operation": "delete",
                "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
                "policy_id": rule_id,
                "before": {
                    "id": rule_id,
                    "name": "Temp rule",
                    "enabled": False,
                    "source": {"zoneId": SRC},
                    "destination": {"zoneId": DST},
                    "metadata": {"origin": "USER_DEFINED"},
                },
                "after": None,
                "order": {"beforeSystemDefined": [rule_id], "afterSystemDefined": []},
                "reason": "Remove temp rule",
            },
        ).json()["request_id"]
        reorder_id = client.post(
            API_PREFIX,
            headers=UNIFI_REQ,
            json={
                "operation": "reorder",
                "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
                "order": {"beforeSystemDefined": [rule_two, rule_three, rule_id], "afterSystemDefined": []},
                "after_order": {"beforeSystemDefined": [rule_id, rule_two, rule_three], "afterSystemDefined": []},
                "reason": "Swap order",
            },
        ).json()["request_id"]
        tlist_id = client.post(
            API_PREFIX,
            headers=UNIFI_REQ,
            json={
                "operation": "traffic_list_delete",
                "site_id": SITE,
                "list_id": list_id,
                "before": {
                    "id": list_id,
                    "name": "Old ports",
                    "type": "PORTS",
                    "items": [{"type": "PORT_NUMBER", "value": 443}],
                },
                "after": None,
                "reason": "Drop old list",
            },
        ).json()["request_id"]

        _sign_in(client)
        assert {i["request_id"] for i in client.get(f"/v1/operator/requests?q={SITE}").json()["items"]} == {
            delete_id,
            reorder_id,
            tlist_id,
        }
        assert {i["request_id"] for i in client.get(f"/v1/operator/requests?q={SRC}").json()["items"]} == {
            delete_id,
            reorder_id,
        }
        assert {i["request_id"] for i in client.get(f"/v1/operator/requests?q={DST}").json()["items"]} == {
            delete_id,
            reorder_id,
        }
        assert {i["request_id"] for i in client.get(f"/v1/operator/requests?q={rule_id}").json()["items"]} == {
            delete_id,
            reorder_id,
        }
        assert {i["request_id"] for i in client.get(f"/v1/operator/requests?q={list_id}").json()["items"]} == {
            tlist_id,
        }
        assert {i["request_id"] for i in client.get("/v1/operator/requests?q=app-example").json()["items"]} == {
            pve_id,
        }
        matched = {i["request_id"] for i in client.get("/v1/operator/requests?q=9001").json()["items"]}
        assert pve_id in matched and all("9001" in rid for rid in matched - {pve_id})
        assert {i["request_id"] for i in client.get("/v1/operator/requests?q=pve").json()["items"]} == {
            pve_id,
        }
    finally:
        store.close()


@pytest.mark.parametrize("provider", ["pve", "all"])
def test_history_search_ignores_the_case_of_non_ascii_letters(tmp_path: Path, provider: str):
    store, client = _make_app(tmp_path)

    def _request(reason: str, requester: str = "demo") -> str:
        body = {"action": "ct.reboot", "ct_id": 9001, "reason": reason, "requester": requester}
        created = client.post("/v1/broker/requests", headers=PVE_REQ, json=body | {"ssh_public_key": _ssh_pubkey()})
        return created.json()["request_id"]

    def _search(query: str, **page) -> tuple[int, list[str]]:
        data = client.get("/v1/operator/requests", params={"q": query, "provider": provider} | page).json()
        return data["total"], [item["request_id"] for item in data["items"]]

    try:
        hits = [_request("Łatanie ŻÓŁTEGO Kernel", requester) for requester in ("agent-Świt", "demo", "demo")]
        _request("Scheduled maintenance")
        with store.transaction():
            store.connection.execute(
                "UPDATE broker_requests SET approved_by = 'operator-Źródło' WHERE request_id = ?", (hits[1],)
            )
        _sign_in(client)

        for query in ("Łatanie", "łatanie", "ŻÓŁTEGO", "atanie", "KERNEL", "kernel"):
            total, found = _search(query)
            assert (total, sorted(found)) == (3, sorted(hits)), query
        assert _search("nieistniejące") == (0, [])
        for query, hit in (("Świt", hits[0]), ("świt", hits[0]), ("Źródło", hits[1]), ("źródło", hits[1])):
            assert _search(query) == (1, [hit]), query

        first = _search("łatanie", limit=2)
        second = _search("łatanie", limit=2, offset=2)
        assert (first[0], second[0]) == (3, 3)
        assert (len(first[1]), len(second[1])) == (2, 1)
        assert sorted(first[1] + second[1]) == sorted(hits)
    finally:
        store.close()


def test_history_sql_pagination_bounds_row_decoding_and_uses_indexes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from privilege_broker.ui import operator as operator_mod

    pve_calls = 0
    unifi_calls = 0
    orig_pve = operator_mod.build_pve_history_item
    orig_unifi = operator_mod.build_unifi_history_item

    def _spy_pve(*args, **kwargs):
        nonlocal pve_calls
        pve_calls += 1
        return orig_pve(*args, **kwargs)

    def _spy_unifi(*args, **kwargs):
        nonlocal unifi_calls
        unifi_calls += 1
        return orig_unifi(*args, **kwargs)

    monkeypatch.setattr(operator_mod, "build_pve_history_item", _spy_pve)
    monkeypatch.setattr(operator_mod, "build_unifi_history_item", _spy_unifi)

    store, client = _make_app(tmp_path)
    try:
        now = int(time.time())
        with store.transaction():
            for idx in range(20):
                ts = now - 1000 + idx * 2
                store.connection.execute(
                    """
                    INSERT INTO broker_requests (
                      request_id, action, ct_id, reason, requester, self_reported_hostname,
                      mtls_identity, observed_source_ip, ssh_public_key, ssh_fingerprint,
                      request_nonce, canonical, digest, status, expires_at,
                      approved_by, lease_id, lease_json, certificate_fetched, created_at
                    ) VALUES (?, 'ct.start', 9001, ?, 'demo', 'host', 'pve-agent', '192.0.2.20',
                              'ssh-ed25519 AAAA', 'SHA256:x', ?, '{}', 'd', 'denied', ?,
                              NULL, NULL, NULL, 0, ?)
                    """,
                    (f"pve-{idx:02d}", f"pve reason {idx}", f"n-{idx}", ts + 300, ts),
                )
                prop = json.dumps(
                    {
                        "operation": "create",
                        "target": {"site_id": SITE, "source_zone": SRC, "destination_zone": DST},
                        "policy_id": None,
                        "before": None,
                        "after": {
                            "name": f"Rule {idx}",
                            "enabled": False,
                            "source": {"zoneId": SRC},
                            "destination": {"zoneId": DST},
                        },
                        "order": {"beforeSystemDefined": [], "afterSystemDefined": []},
                        "reason": f"unifi reason {idx}",
                    }
                )
                store.connection.execute(
                    """
                    INSERT INTO unifi_broker_requests (
                      request_id, proposal, digest, requester, source, status,
                      expires_at, challenge, challenge_expires, approved_by,
                      claimed_at, claimed_by, result, scope_key, created_at
                    ) VALUES (?, ?, 'd', 'unifi-req', '192.0.2.10', 'denied',
                              ?, NULL, NULL, NULL, NULL, NULL, NULL, NULL, ?)
                    """,
                    (f"unifi-{idx:02d}", prop, ts + 301, ts + 1),
                )

        _sign_in(client)

        pve_calls = unifi_calls = 0
        all_resp = client.get("/v1/operator/requests?limit=5&offset=5").json()
        assert all_resp["total"] == 40
        assert all_resp["counts"] == {"all": 40, "pending": 0, "pve": 20, "unifi": 20}
        assert len(all_resp["items"]) == 5
        assert pve_calls + unifi_calls <= 5

        pve_calls = unifi_calls = 0
        pve_resp = client.get("/v1/operator/requests?provider=pve&limit=5&offset=5").json()
        assert pve_resp["total"] == 20
        assert len(pve_resp["items"]) == 5
        assert pve_calls == 5 and unifi_calls == 0

        pve_calls = unifi_calls = 0
        unifi_resp = client.get("/v1/operator/requests?provider=unifi&limit=5&offset=5").json()
        assert unifi_resp["total"] == 20
        assert len(unifi_resp["items"]) == 5
        assert pve_calls == 0 and unifi_calls == 5

        # Verify query plans use created_at DESC indexes without temp B-tree sorting.
        pve_plan = " ".join(
            row[3]
            for row in store.connection.execute(
                "EXPLAIN QUERY PLAN SELECT request_id FROM broker_requests "
                "ORDER BY created_at DESC, request_id ASC LIMIT 5 OFFSET 5"
            ).fetchall()
        )
        assert "idx_broker_requests_created" in pve_plan
        assert "TEMP B-TREE" not in pve_plan.upper()

        unifi_plan = " ".join(
            row[3]
            for row in store.connection.execute(
                "EXPLAIN QUERY PLAN SELECT request_id FROM unifi_broker_requests "
                "ORDER BY created_at DESC, request_id ASC LIMIT 5 OFFSET 5"
            ).fetchall()
        )
        assert "idx_unifi_requests_created" in unifi_plan
        assert "TEMP B-TREE" not in unifi_plan.upper()
    finally:
        store.close()


@pytest.mark.parametrize("provider", ["pve", "unifi"])
def test_approval_page_and_status_response_agree_in_every_state(provider, tmp_path: Path, monkeypatch):
    """The page loads again when the two differ, so a lasting difference would make it load without end."""
    clock = [int(time.time())]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    store, client = _make_app(tmp_path)

    def create() -> str:
        if provider == "unifi":
            return f"{API_PREFIX}/{_create_unifi_create(client)}"
        body = {"action": "ct.start", "ct_id": 9001, "reason": "r", "requester": "demo"}
        body["ssh_public_key"] = _ssh_pubkey()
        created = client.post("/v1/broker/requests", headers=PVE_REQ, json=body)
        return f"/v1/broker/requests/{created.json()['request_id']}"

    def approve(url: str) -> None:
        challenge = client.get(f"{url}/approval/options", headers=UNIFI_OP).json()["challenge"]
        client_data = b64encode(json.dumps({"challenge": challenge}).encode())
        body = {"credential": {"id": PASSKEY_ID, "challenge": challenge, "response": {"clientDataJSON": client_data}}}
        assert client.post(f"{url}/approval", json=body, headers=UNIFI_OP).status_code == 200

    def state(url: str) -> tuple[str, str | None]:
        page = client.get(f"{url}/approval", headers=UNIFI_OP).text
        view = json.loads(html.unescape(re.search(r'data-view="([^"]*)"', page)[1]))
        status = client.get(f"{url}/status", headers=UNIFI_OP).json()
        assert {key: view[key] for key in status} == status
        return status["status"], status["pickup_state"]

    try:
        used, unused, denied, undecided = (create() for _ in range(4))
        assert state(used) == ("pending", None)
        approve(used)
        approve(unused)
        assert state(used) == ("approved", "waiting")
        pickup = {
            "pve": "UPDATE broker_requests SET certificate_fetched = 1 WHERE request_id = ?",
            "unifi": "UPDATE unifi_broker_requests SET claimed_at = 1 WHERE request_id = ?",
        }
        store.connection.execute(pickup[provider], (used.rsplit("/", 1)[1],))
        assert state(used) == ("approved", "picked_up")
        assert client.post(f"{denied}/denial", headers=UNIFI_OP).status_code == 200
        assert state(denied) == ("denied", None)
        clock[0] += 3600
        assert state(unused) == ("expired", "expired_unused")
        assert state(undecided) == ("expired", None)
    finally:
        store.close()


@pytest.mark.parametrize("provider", ["unifi", "all"])
def test_history_search_builds_items_outside_the_store_lock(provider, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from privilege_broker.ui import operator as operator_mod

    store, client = _make_app(tmp_path)
    lock_free: list[bool] = []

    def _try_lock():
        acquired = store.lock.acquire(timeout=0.2)
        lock_free.append(acquired)
        if acquired:
            store.lock.release()

    def _probe(build):
        def _spy(*args, **kwargs):
            other = threading.Thread(target=_try_lock)
            other.start()
            other.join()
            return build(*args, **kwargs)

        return _spy

    for name in ("build_pve_history_item", "build_unifi_history_item"):
        monkeypatch.setattr(operator_mod, name, _probe(getattr(operator_mod, name)))

    try:
        now = int(time.time())
        # Newest first: pve-0, unifi-0, pve-1, unifi-1, ... Row 2 of each provider does not match.
        with store.transaction():
            for idx in range(4):
                word = "other" if idx == 2 else "needle"
                status = "pending" if idx == 0 else "denied"
                unknown_at = now if idx == 3 else None
                store.connection.execute(
                    """
                    INSERT INTO broker_requests (
                      request_id, action, ct_id, reason, requester, self_reported_hostname,
                      mtls_identity, observed_source_ip, ssh_public_key, ssh_fingerprint,
                      request_nonce, canonical, digest, status, expires_at,
                      certificate_fetched, created_at, outcome_unknown_at
                    ) VALUES (?, 'ct.start', 9001, ?, 'demo', 'host', 'pve-agent', '192.0.2.20',
                              'ssh-ed25519 AAAA', 'SHA256:x', ?, '{}', 'd', ?, ?, 0, ?, ?)
                    """,
                    (f"pve-{idx}", word, f"n-{idx}", status, now + 300, now - idx * 10, unknown_at),
                )
                store.connection.execute(
                    """
                    INSERT INTO unifi_broker_requests (
                      request_id, proposal, digest, requester, source, status,
                      expires_at, created_at, outcome_unknown_at
                    ) VALUES (?, ?, 'd', 'unifi-req', '192.0.2.10', ?, ?, ?, ?)
                    """,
                    (
                        f"unifi-{idx}",
                        json.dumps({"operation": "create", "reason": word}),
                        status,
                        now + 300,
                        now - idx * 10 - 5,
                        unknown_at,
                    ),
                )
        _sign_in(client)
        expected = {
            "unifi": ["unifi-0", "unifi-1", "unifi-3"],
            "all": ["pve-0", "unifi-0", "pve-1", "unifi-1", "pve-3", "unifi-3"],
        }[provider]

        lock_free.clear()
        for offset in (0, 2):
            data = client.get(f"/v1/operator/requests?provider={provider}&q=NEEDLE&limit=2&offset={offset}").json()
            assert [item["request_id"] for item in data["items"]] == expected[offset : offset + 2]
            assert data["total"] == len(expected)
            assert data["counts"] == {"all": 8, "pending": 2, "pve": 4, "unifi": 4}
            assert [item["request_id"] for item in data["pending"]] == ["pve-0", "unifi-0"]
            assert [item["request_id"] for item in data["unknown_outcomes"]] == ["pve-3", "unifi-3"]
        assert lock_free and all(lock_free)
    finally:
        store.close()

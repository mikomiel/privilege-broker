"""A change of the admins is applied exactly as an active passkey confirmed it, or not at all."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest
from test_core_admins import REVOCATIONS, _add_admin, _events, _sign_in, _start, broker, enrolled  # noqa: F401
from test_pve_webauthn import ORIGIN, RP_ID
from webauthn import verify_authentication_response

from privilege_broker.core.admins import apply_change, normalized_name, propose_change, revision
from privilege_broker.core.canonical import b64decode, b64encode, canonical_json
from privilege_broker.core.ceremony import CeremonyError, Purpose, begin
from privilege_broker.core.codes import Code
from privilege_broker.core.passkeys import BrokerPasskey
from privilege_broker.pve.service import WebAuthnAssertionVerifier

VERIFIER = WebAuthnAssertionVerifier(RP_ID, ORIGIN)
STALE = "another identity change was applied"
MISSING = "challenge is expired or missing"


def _session(store, client, authenticator) -> SimpleNamespace:
    """Sign in and return what a route knows of the admin."""
    assert _sign_in(client, authenticator).status_code == 200
    row = store.connection.execute(
        "SELECT * FROM broker_operator_sessions WHERE credential_id = ?", (b64encode(authenticator.credential_id),)
    ).fetchone()
    return SimpleNamespace(id=row["session_id"], admin_id=row["admin_id"], authenticator=authenticator, count=1)


@pytest.fixture
def admins(enrolled):  # noqa: F811
    """Two signed-in admins, ``operator-demo`` and ``second-demo``."""
    store, client, authenticator = enrolled
    return store, *(_session(store, client, key) for key in (authenticator, _add_admin(store, "second-demo")))


def _propose(store, session, name="New name", kind="admin.rename", **params):
    return propose_change(store, session.id, kind, {"name": name, **params}, origin=ORIGIN)


def _confirm(session, proposal, **changes) -> dict:
    session.count += 1
    return session.authenticator.credential(b64encode(proposal.challenge), **{"count": session.count, **changes})


def _apply(store, session, proposal, credential=None, now=None) -> int:
    credential = credential or _confirm(session, proposal)
    return apply_change(store, session.id, proposal.change_id, credential, VERIFIER, now).revision


def _names(store) -> list[str]:
    return [row[0] for row in store.connection.execute("SELECT display_name FROM broker_admins ORDER BY 1")]


def _state(store) -> list[str]:
    """Return every row that a refused change must leave as it was."""
    audit = ("broker_audit_events", "broker_event_totals")
    ignored = (*audit, "broker_ceremonies", "broker_identity_pending", "sqlite_sequence")
    return [line for line in store.connection.iterdump() if not any(f'INTO "{name}"' in line for name in ignored)]


def _refused(store, session, proposal, detail, credential=None, code=Code.PASSKEY_REFUSED, now=None) -> None:
    before = _state(store)
    with pytest.raises(CeremonyError, match=detail) as refused:
        _apply(store, session, proposal, credential, now)
    assert refused.value.code is code
    assert _state(store) == before


# -- Applied changes -------------------------------------------------------


def test_admin_gets_a_new_name_and_keeps_the_identity(admins) -> None:
    store, first, second = admins
    proposal = _propose(store, first, "  Zoe\u0308 ")
    document = json.loads(proposal.document)
    assert proposal.document == canonical_json(document)
    assert document.pop("expires_at") > 0
    assert document == {
        "actor": first.admin_id,
        "change_id": proposal.change_id,
        "kind": "admin.rename",
        "origin": ORIGIN,
        "params": {"name": "Zoë"},
        "revision": 1,
        "schema": "privilege-broker/identity-change/v1",
        "session": first.id,
    }
    assert [key.admin_id for key in proposal.passkeys] == [first.admin_id]
    assert _names(store) == ["operator-demo", "second-demo"]

    assert _apply(store, first, proposal) == revision(store) == 2
    assert _names(store) == ["Zoë", "second-demo"]
    # An earlier release reads this copy.
    copies = store.connection.execute("SELECT operator FROM broker_passkeys ORDER BY 1").fetchall()
    assert [row[0] for row in copies] == ["Zoë", "second-demo"]
    digest = hashlib.sha256(proposal.document.encode()).hexdigest()
    reference = proposal.passkeys[0].reference[:16]
    assert _events(store, "admin_renamed") == [
        f"admin {first.admin_id}, passkey {reference}, target {first.admin_id}, digest {digest}"
    ]
    # The document is used once.
    _refused(store, first, proposal, MISSING)
    assert _apply(store, second, _propose(store, second, "operator-demo")) == 3


def test_passkey_gets_a_new_name(admins) -> None:
    store, first, second = admins
    own, other = (store.get_passkey(b64encode(one.authenticator.credential_id)).reference for one in (first, second))
    assert _apply(store, first, _propose(store, first, "Desk", "passkey.rename", passkey=own)) == 2
    names = store.connection.execute("SELECT name FROM broker_passkey_records ORDER BY 1").fetchall()
    assert [row[0] for row in names] == ["Desk", "Passkey 1"]
    for reference, detail in ((other, "belongs to another admin"), ("unknown", "passkey is not active")):
        with pytest.raises(CeremonyError, match=detail):
            _propose(store, first, "Desk 2", "passkey.rename", passkey=reference)
    store.add_passkey(BrokerPasskey("spare", "operator-demo", b"key", 0))
    spare = store.get_passkey("spare").reference
    with pytest.raises(CeremonyError, match="already in use"):
        _propose(store, first, "DESK", "passkey.rename", passkey=spare)


def _verify_evidence(store, sequence: int, digest: str = "") -> None:
    """Verify an event with only its row and the record. The rules are written again on purpose."""
    event = store.connection.execute("SELECT * FROM broker_identity_events WHERE sequence = ?", (sequence,)).fetchone()
    records = store.connection.execute("SELECT * FROM broker_passkey_records").fetchall()
    document = json.loads(event["document"])
    signed = {
        "deadline": document["expires_at"],
        "digest": digest or hashlib.sha256(event["document"].encode()).hexdigest(),
        "nonce": b64encode(event["nonce"]),
        "purpose": event["purpose"],
        "subject": document["change_id"],
    }
    text = json.dumps(signed, sort_keys=True, separators=(",", ":"))
    [record] = [r for r in records if hashlib.sha256(r["credential_id"].encode()).hexdigest() == event["passkey"]]
    evidence = {"authenticatorData": "authenticator_data", "clientDataJSON": "client_data", "signature": "signature"}
    verify_authentication_response(
        credential={
            "id": record["credential_id"],
            "rawId": record["credential_id"],
            "type": "public-key",
            "response": {name: b64encode(event[column]) for name, column in evidence.items()},
        },
        expected_challenge=hashlib.sha256(text.encode()).digest(),
        expected_rp_id=RP_ID,
        expected_origin=document["origin"],
        credential_public_key=record["public_key"],
        credential_current_sign_count=0,
        require_user_verification=True,
    )
    assert (event["digest"], event["purpose"]) == (digest or signed["digest"], "identity-change")
    assert event["actor"] == record["admin_id"] == document["actor"]


def test_stored_evidence_is_enough_to_verify_the_change_again(admins) -> None:
    store, first, _ = admins
    _apply(store, first, _propose(store, first))
    _verify_evidence(store, 2)
    with pytest.raises(Exception, match="challenge"):
        _verify_evidence(store, 2, "0" * 64)


# -- Refusals --------------------------------------------------------------


def test_assertion_for_one_change_cannot_apply_another(admins) -> None:
    store, first, second = admins
    earlier, other = _propose(store, first, "A"), _propose(store, second, "B")
    latest = _propose(store, first, "C")
    confirmed = _confirm(first, latest)
    # The challenge of the other change stays usable, and there is no audit event.
    _refused(store, second, other, MISSING, confirmed)
    _refused(store, first, earlier, MISSING, confirmed)
    assert _events(store, "passkey_ceremony_refused") == []
    _refused(store, first, earlier, "is not pending", code=Code.REQUEST_STATE_CONFLICT)
    assert _apply(store, first, latest, confirmed) == 2


def test_changed_document_is_refused(admins) -> None:
    store, first, _ = admins
    proposal = _propose(store, first)
    store.connection.execute("UPDATE broker_identity_pending SET document = replace(document, 'New name', 'Other')")
    _refused(store, first, proposal, "verification failed")


def test_challenge_of_another_purpose_is_refused(admins) -> None:
    store, first, _ = admins
    proposal = _propose(store, first)
    with store.transaction():
        _, challenge = begin(store, Purpose.PVE_APPROVAL, proposal.change_id, "d", now=0, expires_at=9999999999)
    approval = first.authenticator.credential(b64encode(challenge), count=5)
    _refused(store, first, proposal, MISSING, approval)


def test_failed_verification_uses_up_the_challenge(admins) -> None:
    store, first, _ = admins
    proposal = _propose(store, first)
    _refused(store, first, proposal, "verification failed", _confirm(first, proposal, uv=False))
    _refused(store, first, proposal, MISSING)
    assert _events(store, "passkey_ceremony_refused") == ["identity-change: passkey assertion verification failed"]


def test_passkey_or_session_of_another_admin_is_refused(admins) -> None:
    store, first, second = admins
    proposal = _propose(store, first)
    _refused(store, first, proposal, "does not belong to the admin of the session", _confirm(second, proposal))
    proposal = _propose(store, first)
    credential = _confirm(first, proposal)
    _refused(store, second, proposal, "is not pending", credential, Code.REQUEST_STATE_CONFLICT)


def test_change_after_another_change_is_refused(admins) -> None:
    store, first, second = admins
    stale, applied = _propose(store, first, "A"), _propose(store, second, "B")
    _apply(store, second, applied)
    _refused(store, first, stale, STALE, code=Code.REQUEST_STATE_CONFLICT)
    assert _apply(store, first, _propose(store, first, "A")) == 3


def test_expired_change_is_refused(admins) -> None:
    store, first, _ = admins
    proposal = _propose(store, first)
    deadline = json.loads(proposal.document)["expires_at"]
    _refused(store, first, proposal, MISSING, now=deadline + 1)
    assert _events(store, "passkey_ceremony_refused") == [f"identity-change: {MISSING}"]


@pytest.mark.parametrize("ended", [*REVOCATIONS.values(), "DELETE FROM broker_operator_sessions"])
def test_session_that_ended_after_the_proposal_is_refused(admins, ended) -> None:
    store, first, _ = admins
    proposal = _propose(store, first)
    store.connection.execute(ended)
    _refused(store, first, proposal, "session is not active", code=Code.AUTHENTICATION_REQUIRED)
    before = _state(store)
    with pytest.raises(CeremonyError, match="session is not active") as refused:
        _propose(store, first)
    assert refused.value.code is Code.AUTHENTICATION_REQUIRED
    assert _state(store) == before
    assert _events(store, "identity_proposal_refused") == ["admin unknown: operator session is not active"]


def test_name_is_checked_again_when_the_change_is_applied(admins) -> None:
    store, first, _ = admins
    proposal = _propose(store, first, "Demo")
    store.connection.execute("UPDATE broker_admins SET display_name = 'ＤＥＭＯ' WHERE display_name = 'second-demo'")
    _refused(store, first, proposal, "already in use", code=Code.REQUEST_STATE_CONFLICT)


@pytest.mark.parametrize("name", ["", "  ", "x" * 101, "a\nb", "a\u200bb", "a\u202eb", "a\u3164", "a\u00a0b", None, 1])
def test_name_that_breaks_the_rules_is_refused(admins, name) -> None:
    store, first, _ = admins
    with pytest.raises(CeremonyError) as refused:
        _propose(store, first, name)
    assert refused.value.code is Code.INVALID_REQUEST
    assert _events(store, "identity_proposal_refused") == [f"admin {first.admin_id}: {refused.value}"]
    assert store.connection.execute("SELECT COUNT(*) FROM broker_identity_pending").fetchone()[0] == 0


@pytest.mark.parametrize("name", ["second-demo", "Second-Demo", "ｓecond-demo", " second-demo"])
def test_name_of_another_active_admin_is_refused(admins, name) -> None:
    store, first, _ = admins
    with pytest.raises(CeremonyError, match="already in use"):
        _propose(store, first, name)
    store.connection.execute("UPDATE broker_admins SET removed_at = 1 WHERE display_name = 'second-demo'")
    assert _propose(store, first, name)


def test_longest_name_is_accepted() -> None:
    assert normalized_name("é" * 100) == "é" * 100


@pytest.mark.parametrize(
    ("kind", "params"),
    [("admin.unknown", {"name": "a"}), ("admin.rename", {}), ("admin.rename", {"name": "a", "admin_id": "b"})]
    + [("passkey.rename", {"name": "a"}), ("passkey.rename", {"name": "a", "passkey": 1})],
)
def test_change_with_another_form_is_refused(admins, kind, params) -> None:
    store, first, _ = admins
    with pytest.raises(CeremonyError, match="identity change is not valid"):
        propose_change(store, first.id, kind, params, origin=ORIGIN)


# -- One transaction -------------------------------------------------------


@pytest.mark.parametrize("table", ["broker_identity_events", "broker_audit_events"])
def test_change_without_its_event_or_audit_row_is_not_applied(admins, table) -> None:
    store, first, _ = admins
    proposal = _propose(store, first)
    condition = "NEW.event = 'admin_renamed'" if table == "broker_audit_events" else "1"
    store.connection.execute(
        f"CREATE TRIGGER fail BEFORE INSERT ON {table} WHEN {condition} "
        "BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END"
    )
    before = _state(store)
    with pytest.raises(sqlite3.IntegrityError, match="synthetic"):
        _apply(store, first, proposal)
    assert (_state(store), revision(store)) == (before, 1)
    assert _events(store, "passkey_ceremony_refused") == ["identity-change: the decision failed"]


def test_change_of_another_process_during_the_ceremony_is_seen(admins, tmp_path) -> None:
    store, first, second = admins
    mine, other = _propose(store, first, "Same"), _propose(store, second, "Same")
    credentials = _confirm(first, mine), _confirm(second, other)
    transactions = []
    with closing(_start(tmp_path / "broker.sqlite3")[0]) as process:

        def apply_the_other(statement: str) -> None:
            if statement == "BEGIN IMMEDIATE":
                transactions.append(statement)
                if len(transactions) == 2:
                    assert _apply(process, second, other, credentials[1]) == 2

        store.connection.set_trace_callback(apply_the_other)
        with pytest.raises(CeremonyError, match=STALE):
            _apply(store, first, mine, credentials[0])
        store.connection.set_trace_callback(None)
    assert _names(store) == ["Same", "operator-demo"]
    assert revision(store) == 2


def test_evidence_is_only_in_the_event(admins) -> None:
    store, first, _ = admins
    proposal = _propose(store, first)
    credential = _confirm(first, proposal)
    _apply(store, first, proposal, credential)
    summaries = " ".join(row[0] for row in store.connection.execute("SELECT summary FROM broker_audit_events"))
    for secret in (credential["id"], credential["response"]["signature"], first.id, b64encode(proposal.challenge)):
        assert secret not in summaries
    query = "SELECT signature FROM broker_identity_events ORDER BY sequence DESC"
    stored = store.connection.execute(query).fetchone()[0]
    assert stored == b64decode(credential["response"]["signature"])

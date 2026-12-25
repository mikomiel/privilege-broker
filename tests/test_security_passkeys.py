"""Added and revoked passkeys on the Security page: a new one needs a present one, and one always remains."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi.testclient import TestClient
from test_core_admins import _add_admin, _create, _events, _reference
from test_core_admins import _sign_in as _start_session
from test_core_algorithms import NUMBERS, Authenticator
from test_pve_webauthn import BOOTSTRAP, ORIGIN, SoftwareAuthenticator, begin_enrollment
from test_security_page import (  # noqa: F401
    CHANGES,
    COMPLETE,
    CONFIRM,
    OPTIONS,
    PAGE,
    STATE,
    STAY,
    Admin,
    _app,
    _code,
    _details,
    _kinds,
    _refused,
    _run,
    admins,
    needs_node,
    store,
)

from privilege_broker.core.canonical import b64encode, sha256
from privilege_broker.core.passkeys import BrokerPasskey
from privilege_broker.core.registrations import open_recovery
from privilege_broker.ui.admin import _ES384_ONLY

OFFER = ["ML-DSA-87", "ML-DSA-65", "ML-DSA-44", "ES384", "RS256"]
NO_CANDIDATE = "registration has no open candidate"
LAST = "the last passkey of an admin cannot be revoked"
UNSUPPORTED = "this authenticator cannot be used; use another authenticator"
SETTING = "PVE_BROKER_PASSKEY_LEGACY_ALGORITHMS"
LEFT_OVER = "If the authenticator stored a new passkey, delete it there."


def _begin(admin) -> dict:
    reply = admin.client.post(OPTIONS)
    assert (reply.status_code, reply.headers["cache-control"]) == (200, "no-store"), reply.text
    return reply.json()


def _complete(admin, opened: dict, key, **changes):
    credential = key.credential(opened["options"]["challenge"], registration=True, count=0, **changes)
    return admin.client.post(COMPLETE, json={"registration_id": opened["registration_id"], "credential": credential})


def _register(admin, key=None) -> str:
    """Store a candidate and return the ID of its registration."""
    opened = _begin(admin)
    assert _complete(admin, opened, key or Authenticator("ES384")).json() == {"status": "registered"}
    return opened["registration_id"]


def _add(admin, name: str, key=None) -> SoftwareAuthenticator:
    key = key or Authenticator("ES384")
    proposal = admin.propose("passkey.add", registration=_register(admin, key), name=name)
    assert admin.send(proposal.json()).status_code == 200, proposal.text
    return key


def _names(store, admin) -> list[str]:  # noqa: F811
    query = "SELECT name FROM broker_passkey_records WHERE admin_id = ? AND revoked_at IS NULL ORDER BY rowid"
    return [row[0] for row in store.connection.execute(query, (admin.id,))]


# -- Add a passkey ---------------------------------------------------------


@pytest.mark.parametrize("name", OFFER)
def test_added_passkey_gets_authority_only_with_the_confirmation(admins, name) -> None:  # noqa: F811
    store, first, second, transport = admins  # noqa: F811
    key, opened = Authenticator(name), _begin(first)
    options = opened["options"]
    assert options["timeout"] == 300_000
    assert [entry["alg"] for entry in options["pubKeyCredParams"]] == [NUMBERS[known] for known in OFFER]
    selection = options["authenticatorSelection"]
    assert (selection["userVerification"], selection["residentKey"]) == ("required", "preferred")
    assert {entry["id"] for entry in options["excludeCredentials"]} == {
        b64encode(admin.key.credential_id) for admin in (first, second)
    }
    done = _complete(first, opened, key)
    assert (done.json(), done.headers["cache-control"]) == ({"status": "registered"}, "no-store")
    registration = opened["registration_id"]
    proposal = first.propose("passkey.add", registration=registration, name=" Desk ").json()
    assert proposal["options"]["timeout"] == 300_000
    # Neither the candidate nor the proposal gives authority.
    assert _start_session(second.client, key).status_code == 409
    credential = key.credential(proposal["options"]["challenge"])
    _refused(admins, first, proposal, credential)
    assert len(store.list_passkeys()) == 2 and transport.sent == []

    proposal = first.propose("passkey.add", registration=registration, name=" Desk ").json()
    document = json.loads(store.connection.execute("SELECT document FROM broker_identity_pending").fetchone()[0])
    candidate = document["params"]["candidate"]
    row = store.connection.execute("SELECT credential_id, public_key FROM broker_registrations").fetchone()
    hashed = json.dumps(
        {"credential_id": row[0], "public_key": b64encode(row[1])}, separators=(",", ":")
    )
    assert document["params"] == {
        "algorithm": name, "candidate": sha256(hashed.encode()), "name": "Desk", "registration": registration
    }
    assert proposal["summary"]["title"] == "Add a passkey"
    assert _details(proposal) == {
        "Confirmed by": "first-demo",
        "Registration": registration[:8],
        "New name": "Desk",
        "Key fingerprint": candidate[:16],
        "Algorithm": name,
    }
    assert (_ES384_ONLY in proposal["summary"]["effect"]) is (name == "ES384")
    assert first.send(proposal).json() == {"revision": 1, "signed_out": False}

    assert (_kinds(store), _names(store, first)) == (["passkey.add"], ["Passkey 1", "Desk"])
    [event] = _events(store, "passkey_added")
    assert f"target {_reference(key)[:36]}" in event
    [notice] = transport.sent
    assert "Identity change: passkey.add" in notice and "Target: passkey Desk" in notice
    assert store.connection.execute("SELECT COUNT(*) FROM broker_registrations").fetchone()[0] == 0
    [shown] = [item for item in first.state()["passkeys"] if item["name"] == "Desk"]
    assert (shown["algorithm"], shown["own"], shown["admin"]) == (name, True, "first-demo")
    # It signs in and approves with the name of its admin.
    assert _start_session(second.client, key, count=2).status_code == 200
    _, url, _ = _create(second.client, "pve")
    approval = second.client.get(f"{url}/options").json()
    assert approval["timeout"] == 300_000
    challenge = approval["challenge"]
    approved = second.client.post(url, json={"credential": key.credential(challenge, count=3)})
    assert approved.json() == {"status": "approved"}
    # The candidate was used once.
    again = first.propose("passkey.add", registration=registration, name="Again")
    assert (_code(again), again.json()["detail"]) == ((409, "request_state_conflict"), NO_CANDIDATE)


@pytest.mark.parametrize("legacy", [False, True])
def test_setting_offers_the_older_algorithms_only_for_an_added_passkey(store, legacy) -> None:  # noqa: F811
    # The bootstrap enrollment is still open here.
    app = _app(
        store, admin_management_enabled=True, passkey_legacy_algorithms=legacy,
        enrollment_enabled=True, enrollment_key=BOOTSTRAP,
    )
    client = TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN})
    enrollment, _ = begin_enrollment(client)
    options = client.get(f"/v1/broker/enrollments/{enrollment}/options").json()
    always = [NUMBERS[name] for name in ("ML-DSA-87", "ML-DSA-65", "ML-DSA-44", "RS256", "ES256", "EdDSA")]
    assert [entry["alg"] for entry in options["pubKeyCredParams"]] == always

    admin = Admin(store, app, _add_admin(store, "first-demo"))
    with store.transaction():
        token = open_recovery(store, 2_000_000_000, admin_id=admin.id).token
    recovery = client.post("/v1/broker/registrations/options", json={"token": token}).json()
    assert [entry["alg"] for entry in recovery["pubKeyCredParams"]] == always

    for name in ("ES256", "EdDSA"):
        opened = _begin(admin)
        offered = [NUMBERS[known] for known in (OFFER + ["ES256", "EdDSA"] * legacy)]
        assert [entry["alg"] for entry in opened["options"]["pubKeyCredParams"]] == offered
        reply = _complete(admin, opened, Authenticator(name))
        if legacy:
            assert reply.json() == {"status": "registered"}
        else:
            assert (reply.status_code, reply.json()) == (409, {"detail": UNSUPPORTED, "code": "passkey_refused"})


@pytest.mark.parametrize("case", ["unknown", "not completed", "expired", "other session", "other admin", "recovery"])
def test_only_the_open_candidate_of_the_own_session_can_be_proposed(admins, case) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    registration = "unknown"
    if case == "not completed":
        registration = _begin(first)["registration_id"]
    elif case != "unknown":
        registration = _register(second if case == "other admin" else first)
    if case == "expired":
        store.connection.execute("UPDATE broker_registrations SET expires_at = 1")
    elif case == "recovery":
        store.connection.execute("UPDATE broker_registrations SET purpose = 'recovery'")
    elif case == "other session":
        assert _start_session(first.client, first.key, count=9).status_code == 200
    refused = first.propose("passkey.add", registration=registration, name="Desk")
    assert (_code(refused), refused.json()["detail"]) == ((409, "request_state_conflict"), NO_CANDIDATE)
    assert _kinds(store) == [] and len(store.list_passkeys()) == 2


@pytest.mark.parametrize("change", ["expired", "replaced", "public_key", "credential_id", "admin_id"])
def test_candidate_is_checked_again_when_the_change_is_applied(admins, change) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    proposal = first.propose("passkey.add", registration=_register(first), name="Desk").json()
    if change == "expired":
        store.connection.execute("UPDATE broker_registrations SET expires_at = 1")
    elif change == "replaced":
        _begin(first)
    else:
        value = {"public_key": b"other", "credential_id": "b3RoZXI", "admin_id": second.id}[change]
        store.connection.execute(f"UPDATE broker_registrations SET {change} = ?", (value,))
    assert _refused(admins, first, proposal, None, "request_state_conflict") == NO_CANDIDATE


def test_registration_needs_its_session_and_is_used_once(admins) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    opened, key = _begin(first), Authenticator("ES384")
    other = _complete(second, opened, key)
    assert (_code(other), other.json()["detail"]) == ((409, "request_state_conflict"), "registration is not open")
    known = _complete(first, opened, first.key)
    # The present passkey has an algorithm that is not offered, which is checked first.
    assert (_code(known), known.json()["detail"]) == ((409, "passkey_refused"), UNSUPPORTED)
    assert _complete(first, opened, key).json()["detail"] == "challenge is expired or missing"

    _add(first, "Desk", key)
    known = _complete(second, _begin(second), key)
    assert (_code(known), known.json()["detail"]) == ((409, "passkey_refused"), "passkey is already registered")
    opened = _begin(first)
    assert _complete(first, opened, Authenticator("ES384")).status_code == 200
    used = _complete(first, opened, Authenticator("ES384"))
    assert (_code(used), used.json()["detail"]) == ((409, "request_state_conflict"), "registration is already used")
    # An expired registration cannot be completed.
    opened = _begin(first)
    store.connection.execute("UPDATE broker_registrations SET expires_at = 1")
    late = _complete(first, opened, Authenticator("ES384"))
    assert (_code(late), late.json()["detail"]) == ((409, "request_state_conflict"), "registration is expired")


@pytest.mark.parametrize("origin", [None, "null", "https://other.example.test"])
def test_another_origin_cannot_register(admins, origin) -> None:  # noqa: F811
    store, first, *_ = admins  # noqa: F811
    opened = _begin(first)
    del first.client.headers["origin"]
    if origin is not None:
        first.client.headers["origin"] = origin
    changes = store.connection.total_changes
    for refused in (first.client.post(OPTIONS), _complete(first, opened, Authenticator("ES384"))):
        assert (_code(refused), refused.json()["detail"]) == (
            (403, "access_denied"), "valid origin header is required"
        )
    assert store.connection.total_changes == changes


def test_admin_has_at_most_ten_passkeys(admins) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    for number in range(8):
        store.add_passkey(BrokerPasskey(f"spare{number}", "first-demo", b"key", 0))
    late = first.propose("passkey.add", registration=_register(first), name="Late").json()
    store.add_passkey(BrokerPasskey("dGVudGg", "first-demo", b"key", 0))
    full = "an admin can have at most 10 passkeys"
    assert _refused(admins, first, late, None, "request_state_conflict") == full
    refused = first.client.post(OPTIONS)
    assert (_code(refused), refused.json()["detail"]) == ((409, "request_state_conflict"), full)
    # The limit is for each admin, and a revoked passkey does not count.
    _add(second, "Desk")
    tenth = store.get_passkey("dGVudGg").reference
    assert first.send(first.propose("passkey.revoke", passkey=tenth).json()).is_success
    _add(first, "Desk")


def test_name_is_unique_among_the_passkeys_of_one_admin(admins) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    registration = _register(first)
    for name, code, detail in (
        ("PASSKEY  1", "request_state_conflict", "name is already in use"),
        ("", "invalid_request", "name must contain 1 to 100 characters"),
        ("a\u202eb", "invalid_request", "name contains a hidden character"),
    ):
        refused = first.propose("passkey.add", registration=registration, name=name)
        assert (_code(refused), refused.json()["detail"]) == ((409, code), detail)
    # The same candidate can get another name.
    proposal = first.propose("passkey.add", registration=registration, name="Desk").json()
    store.connection.execute("UPDATE broker_passkey_records SET name = 'desk' WHERE admin_id = ?", (first.id,))
    assert _refused(admins, first, proposal, None, "request_state_conflict") == "name is already in use"
    _add(second, "Desk")


# -- Revoke a passkey ------------------------------------------------------


@pytest.mark.parametrize("target", ["spare", "session", "other"])
def test_revoked_passkey_loses_its_authority_and_its_sessions(admins, target) -> None:  # noqa: F811
    store, first, second, transport = admins  # noqa: F811
    spare = _add(second if target == "other" else first, "Desk", Authenticator("RS256"))
    gone = {"spare": spare, "session": first.key, "other": second.key}[target]
    proposal = first.propose("passkey.revoke", passkey=_reference(gone)).json()
    own = target == "session"
    assert proposal["summary"]["title"] == "Revoke a passkey"
    assert _details(proposal) == {
        "Confirmed by": "first-demo",
        "Passkey": "Desk" if target == "spare" else "Passkey 1",
        "Passkey reference": _reference(gone)[:16],
        "Admin": "second-demo" if target == "other" else "first-demo",
        "Algorithm": "RS256" if target == "spare" else "ES256",
    }
    effect = f"The passkey can never be used again, and its sessions end. {STAY}"
    assert proposal["summary"]["effect"] == ("This also ends your present session. " if own else "") + effect
    permitted = {b64encode(key.credential_id) for key in (first.key, *([spare] * (target != "other")))}
    listed = {entry["id"] for entry in proposal["options"]["allowCredentials"]}
    assert listed == permitted - {b64encode(gone.credential_id)}

    signer = spare if own else first.key
    applied = first.send(proposal, signer.credential(proposal["options"]["challenge"], count=20))
    assert applied.json() == {"revision": 2, "signed_out": own}
    assert first.client.get(STATE).status_code == (401 if own else 200)
    assert second.client.get(STATE).status_code == (401 if target == "other" else 200)
    assert _start_session(second.client, gone, count=30).status_code == 409
    assert _kinds(store) == ["passkey.add", "passkey.revoke"]
    assert len(transport.sent) == 2 and "Identity change: passkey.revoke" in transport.sent[1]


def test_passkey_cannot_confirm_its_own_revocation(admins) -> None:  # noqa: F811
    _, first, *_ = admins
    _add(first, "Desk")
    proposal = first.propose("passkey.revoke", passkey=first.reference).json()
    assert _refused(admins, first, proposal, None) == "another passkey must confirm this revocation"


def test_last_passkey_cannot_be_revoked(admins) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    for actor in (first, second):
        refused = actor.propose("passkey.revoke", passkey=first.reference)
        assert (_code(refused), refused.json()["detail"]) == ((409, "request_state_conflict"), LAST)
    spare = _add(first, "Desk")
    proposal = second.propose("passkey.revoke", passkey=first.reference).json()
    # The host revokes the other one meanwhile, without an event.
    store.connection.execute("DELETE FROM broker_passkeys WHERE credential_id = ?", (b64encode(spare.credential_id),))
    assert _refused(admins, second, proposal, None, "request_state_conflict") == LAST
    gone = first.propose("passkey.revoke", passkey=_reference(spare))
    assert (_code(gone), gone.json()["detail"]) == ((409, "request_state_conflict"), "passkey is not active")


def test_two_revocations_at_the_same_time_leave_one_passkey(admins) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    spare = _add(first, "Desk")
    proposals = [
        (admin, admin.propose("passkey.revoke", passkey=reference).json())
        for admin, reference in ((first, _reference(spare)), (second, first.reference))
    ]
    signed = [(admin, proposal, admin.sign(proposal["options"]["challenge"])) for admin, proposal in proposals]
    barrier = Barrier(2)

    def send(admin, proposal, credential):
        barrier.wait()
        return admin.send(proposal, credential)

    with ThreadPoolExecutor(2) as pool:
        replies = [future.result() for future in [pool.submit(send, *values) for values in signed]]
    assert sorted(reply.status_code for reply in replies)[0] == 200
    [refused] = [reply for reply in replies if reply.status_code != 200]
    # The session or the passkey of the first admin can be gone, or the revision is stale.
    assert refused.status_code in (401, 409)
    [left] = [key for key in store.list_passkeys() if key.admin_id == first.id]
    assert _kinds(store) == ["passkey.add", "passkey.revoke"]
    last = second.propose("passkey.revoke", passkey=left.reference)
    assert last.json()["detail"] == LAST


def test_page_tells_when_only_es384_is_left(admins) -> None:  # noqa: F811
    _, first, *_ = admins
    first_new = _add(first, "Desk")
    _add(first, "Other", Authenticator("RS256"))
    effect = first.propose("passkey.revoke", passkey=first.reference).json()["summary"]["effect"]
    assert _ES384_ONLY not in effect
    [other] = [key["reference"] for key in first.state()["passkeys"] if key["name"] == "Other"]
    assert first.send(first.propose("passkey.revoke", passkey=other).json()).is_success
    effect = first.propose("passkey.revoke", passkey=first.reference).json()["summary"]["effect"]
    assert effect.endswith(_ES384_ONLY)
    effect = first.propose("passkey.revoke", passkey=_reference(first_new)).json()["summary"]["effect"]
    assert _ES384_ONLY not in effect


def test_no_reply_contains_the_new_key(admins) -> None:  # noqa: F811
    store, first, *_ = admins  # noqa: F811
    key, opened = Authenticator("ES384"), _begin(first)
    replies = [_complete(first, opened, key)]
    row = store.connection.execute("SELECT public_key FROM broker_registrations").fetchone()
    replies.append(first.propose("passkey.add", registration=opened["registration_id"], name="Desk"))
    replies += [first.send(replies[1].json()), first.client.get(STATE)]
    audit = " ".join(summary for (summary,) in store.connection.execute("SELECT summary FROM broker_audit_events"))
    for secret in (b64encode(key.credential_id), b64encode(row[0]), row[0].hex()):
        assert not any(secret in text for text in (audit, *(reply.text for reply in replies)))


# -- The script of the page ------------------------------------------------


@needs_node
def test_page_adds_a_passkey_with_the_id_of_its_own_registration(admins) -> None:  # noqa: F811
    _, first, *_ = admins
    page, before, opened = first.client.get(PAGE).text, first.client.get(STATE), first.client.post(OPTIONS)
    registration, key = opened.json()["registration_id"], Authenticator("ES384")
    completed = _complete(first, opened.json(), key)
    in_use = first.propose("passkey.add", registration=registration, name="Passkey 1")
    proposed = first.propose("passkey.add", registration=registration, name="Desk")
    applied = first.send(proposed.json())
    (_, named, kept, confirm, end), calls = _run(
        page, before, opened, completed, in_use, proposed, applied, first.client.get(STATE),
        steps=[("click", "add"), ("type", "Passkey 1"), ("submit", "rename"), ("type", "Desk"), ("submit", "rename"),
               ("click", "confirm-button")],
    )
    assert (named["visible"], named["focus"]) == (["rename"], "new-name")
    assert "has no authority yet" in named["state"] and "Name of the new passkey" in named["text"]
    assert (kept["state"], kept["visible"]) == (
        "This change is not possible: name is already in use. Nothing changed.", ["rename"]
    )
    assert confirm["visible"] == ["confirm"] and "ES384" in confirm["text"]
    assert end["state"] == "The change is applied." and "Desk" in end["text"]
    assert [call[:2] for call in calls[:5]] == [
        ["GET", STATE], ["POST", OPTIONS], ["create", 32], ["POST", COMPLETE], ["POST", CHANGES]
    ]
    assert calls[2][2] == [32, 32]
    assert calls[3][2]["registration_id"] == registration
    assert calls[5][2] == {"kind": "passkey.add", "params": {"registration": registration, "name": "Desk"}}


@needs_node
def test_page_explains_a_new_passkey_that_failed(admins) -> None:  # noqa: F811
    _, first, *_ = admins
    page, before, opened = first.client.get(PAGE).text, first.client.get(STATE), first.client.post(OPTIONS)
    unsupported = _complete(first, opened.json(), SoftwareAuthenticator())
    missing = _complete(first, opened.json(), Authenticator("ES384"))
    registered = first.client.post(OPTIONS)
    completed = _complete(first, registered.json(), Authenticator("ES384"))
    add = ("click", "add")
    for replies, steps, texts in (
        *(
            (
                [opened],
                [("cancel passkey", name), add],
                [f"({name})", "cancelled, or the time ran out", "may not", SETTING],
            )
            for name in ("NotAllowedError", "AbortError")
        ),
        (
            [opened],
            [("cancel passkey", "NotSupportedError"), add],
            ["(NotSupportedError)", "supports none of the offered algorithms", SETTING],
        ),
        (
            [opened],
            [("cancel passkey", "InvalidStateError"), add],
            ["(InvalidStateError)", "This authenticator already has a passkey"],
        ),
        ([opened], [("cancel passkey", "<b>Error</b>"), add], ["(<b>Error</b>)", "may not", SETTING]),
        ([opened, unsupported], [add], [UNSUPPORTED, "may not support the permitted algorithms", SETTING, LEFT_OVER]),
        ([opened, missing], [add], ["new passkey: challenge is expired or missing.", LEFT_OVER]),
        ([opened, None], [add], ["The broker did not answer. Nothing changed.", LEFT_OVER]),
        ([None], [add], ["The broker did not answer. Nothing changed."]),
        ([registered, completed], [add, ("click", "rename-cancel")], ["Cancelled. Nothing changed.", LEFT_OVER]),
    ):
        last = _run(page, before, *replies, steps=steps)[0][-1]
        assert last["visible"] == ["lists", "reload"]
        assert all(text in last["state"] for text in texts), last["state"]
        assert (SETTING in last["state"], LEFT_OVER in last["state"]) == (SETTING in texts, LEFT_OVER in texts)
    first.client.cookies.clear()
    last = _run(page, before, first.client.post(OPTIONS), steps=[add])[0][-1]
    assert last["state"].startswith("Your session ended. Nothing changed.") and last["visible"] == []


@needs_node
def test_page_revokes_the_selected_passkey(admins) -> None:  # noqa: F811
    _, first, second, _ = admins
    page, before = first.client.get(PAGE).text, first.client.get(STATE)
    last = first.propose("passkey.revoke", passkey=second.reference)
    (start, end), calls = _run(page, before, last, steps=[("click", "Revoke: Passkey 1, second-demo")])
    assert calls[1:] == [["POST", CHANGES, {"kind": "passkey.revoke", "params": {"passkey": second.reference}}]]
    assert end["state"] == f"This change is not possible: {LAST}. Nothing changed."
    assert "To replace a passkey, add another one, sign in with it, and then revoke the old one." in page
    assert "Revoke: Passkey 1, first-demo" in start["labels"] and CONFIRM[0][1] in page

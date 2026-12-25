"""Invited and removed admins on the Security page: a link gives no authority, and one admin always remains."""

from __future__ import annotations

import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi.testclient import TestClient
from test_core_admin_changes import _state
from test_core_admins import _add_admin, _events
from test_core_admins import _sign_in as _start_session
from test_core_algorithms import NUMBERS, Authenticator
from test_pve_webauthn import ORIGIN, SoftwareAuthenticator
from test_registration_page import COMPLETE as LINK_COMPLETE
from test_registration_page import OPTIONS as LINK_OPTIONS
from test_registration_page import OTHER_AUTHENTICATOR, REFUSED, _begin, _grouped, _result
from test_registration_page import _run as _run_link
from test_security_page import (  # noqa: F401
    CHANGES,
    PAGE,
    STATE,
    STAY,
    Admin,
    _app,
    _code,
    _details,
    _kinds,
    _pending,
    _refused,
    _run,
    admins,
    needs_node,
    store,
)
from test_security_passkeys import NO_CANDIDATE, OFFER, SETTING, UNSUPPORTED

from privilege_broker.core.admins import MAX_ADMINS
from privilege_broker.core.canonical import b64encode, sha256
from privilege_broker.core.registrations import open_invitation, open_recovery
from privilege_broker.pve.admin_command import describe
from privilege_broker.ui.admin import _ES384_ONLY

WRONG_CODE = "comparison code does not match"
NOT_OPEN = "invitation is not open"
CONFLICT = (409, "request_state_conflict")


def _invite(admin, name="New demo") -> tuple[str, str]:
    """Return the ID and the token of a new invitation."""
    before = {row["invitation"] for row in admin.state()["invitations"]}
    applied = admin.send(admin.propose("invitation.create", name=name).json())
    assert applied.status_code == 200, applied.text
    [invitation] = {row["invitation"] for row in admin.state()["invitations"]} - before
    return invitation, applied.json()["link"].partition("#")[2]


def _register(admin, token: str, key=None):
    """Use the link in a browser without a session."""
    client = TestClient(admin.client.app, base_url=ORIGIN, headers={"Origin": ORIGIN})
    return client.post(LINK_COMPLETE, json=_begin(client, token, key or Authenticator("ES384")))


def _ready(admin, name="New demo", key=None) -> tuple[str, str]:
    """Return the ID and the comparison code of an invitation that waits for its confirmation."""
    invitation, token = _invite(admin, name)
    return invitation, _register(admin, token, key).json()["comparison_code"]


def _confirm(admin, invitation: str, code: str):
    return admin.propose("admin.add", invitation=invitation, code=code)


def _open(store) -> int:  # noqa: F811
    return store.connection.execute("SELECT COUNT(*) FROM broker_registrations").fetchone()[0]


def _together(*attempts) -> list:
    """Send each (admin, proposal) at the same time."""
    signed = [(admin, proposal, admin.sign(proposal["options"]["challenge"])) for admin, proposal in attempts]
    barrier = Barrier(len(signed))

    def send(admin, proposal, credential):
        barrier.wait()
        return admin.send(proposal, credential)

    with ThreadPoolExecutor(len(signed)) as pool:
        return [future.result() for future in [pool.submit(send, *values) for values in signed]]


# -- Invite and confirm ----------------------------------------------------


def test_invited_person_is_an_admin_only_after_the_confirmation(admins, caplog) -> None:  # noqa: F811
    caplog.set_level(logging.DEBUG)
    store, first, second, transport = admins  # noqa: F811
    proposal = first.propose("invitation.create", name="  New demo ").json()
    assert _details(proposal) == {
        "Confirmed by": "first-demo", "New admin": "New demo", "Permitted algorithms": ", ".join(OFFER)
    }
    assert _open(store) == 0
    applied = first.send(proposal)
    assert applied.headers["cache-control"] == "no-store"
    assert sorted(applied.json()) == ["link", "revision", "signed_out"]
    page, _, token = applied.json()["link"].partition("#")
    assert page == f"{ORIGIN}/v1/broker/register" and len(token) == 43
    assert first.send(proposal).status_code == 409
    [shown] = second.state()["invitations"]
    assert (shown["name"], shown["invited_by"], shown["registered"]) == ("New demo", "first-demo", False)
    assert abs(shown["expires_at"] - time.time() - 86400) < 60

    key, invitation = Authenticator("ES384"), shown["invitation"]
    options = second.client.post(LINK_OPTIONS, json={"token": token}).json()
    assert options["invitation"] is True
    assert [entry["alg"] for entry in options["pubKeyCredParams"]] == [NUMBERS[name] for name in OFFER]
    early = _confirm(first, invitation, "0" * 12)
    assert (_code(early), early.json()["detail"]) == (CONFLICT, NO_CANDIDATE)
    code = _register(first, token, key).json()["comparison_code"]
    assert second.state()["invitations"][0]["registered"] is True
    assert _start_session(second.client, key).status_code == 409

    # Any admin can confirm. The person can read the code in another form.
    proposal = _confirm(second, invitation, f"{code[:6]}-{code[6:]}".lower()).json()
    row = store.connection.execute("SELECT * FROM broker_registrations").fetchone()
    key_document = {"credential_id": row["credential_id"], "public_key": b64encode(row["public_key"])}
    fingerprint = sha256(json.dumps(key_document, separators=(",", ":")).encode())
    document = store.connection.execute("SELECT document FROM broker_identity_pending").fetchone()[0]
    assert json.loads(document)["params"] == {
        "algorithm": "ES384", "candidate": fingerprint, "invitation": invitation, "name": "New demo"
    }
    assert _details(proposal) == {
        "Confirmed by": "second-demo", "New admin": "New demo", "Invitation": invitation[:8],
        "Invited by": "first-demo", "Key fingerprint": fingerprint[:16], "Algorithm": "ES384",
    }
    # The new passkey cannot confirm itself.
    _refused(admins, second, proposal, key.credential(proposal["options"]["challenge"]))
    assert _start_session(second.client, key).status_code == 409
    assert second.send(_confirm(second, invitation, code).json()).json() == {"revision": 2, "signed_out": False}

    assert _open(store) == 0 and _kinds(store) == ["invitation.create", "admin.add"]
    state = second.state()
    assert state["invitations"] == [] and "New demo" not in {row["admin"] for row in state["sessions"]}
    by = {admin["name"]: admin["created_by"] for admin in state["admins"]}
    assert by == {"New demo": "admin first-demo", "first-demo": None, "second-demo": None}
    new = Admin(store, first.client.app, key)
    assert new.propose(name="Other").status_code == 200
    assert [notice.replace("\\", "").splitlines()[:3] for notice in transport.sent] == [
        ["🔑 Identity change: invitation.create", "Actor: admin first-demo", "Target: invitation New demo"],
        ["🔑 Identity change: admin.add", "Actor: admin second-demo", "Target: admin New demo"],
    ]
    # Neither the token nor the code is in the database, a notice, a later reply or the log.
    texts = ["\n".join(store.connection.iterdump()), *transport.sent, json.dumps(state), caplog.text]
    for secret in (token, code, code.lower(), f"{code[:6]}-{code[6:]}".lower()):
        assert not any(secret in text for text in texts)


def test_confirmation_accepts_the_code_in_the_groups_that_the_page_shows(admins) -> None:  # noqa: F811
    _, first, *_ = admins  # noqa: F811
    invitation, code = _ready(first)
    assert first.send(_confirm(first, invitation, _grouped(code)).json()).status_code == 200
    assert "New demo" in {admin["name"] for admin in first.state()["admins"]}


def test_intercepted_link_gives_no_authority(admins) -> None:  # noqa: F811
    store, first, *_ = admins  # noqa: F811
    invitation, token = _invite(first)
    stranger, person = Authenticator("ES384"), Authenticator("ES384")
    waiting = _begin(first.client, token, person)
    assert _register(first, token, stranger).status_code == 200
    # The invited person sees a used link and has no code. The admin has nothing to enter, or enters a guess.
    for path, body in ((LINK_COMPLETE, waiting), (LINK_OPTIONS, {"token": token})):
        assert _result(first.client.post(path, json=body)) == REFUSED
    assert _confirm(first, invitation, "").json()["detail"] == WRONG_CODE
    for key in (stranger, person):
        assert _start_session(first.client, key).status_code == 409
    assert _pending(store) == 0 and len(store.list_passkeys()) == 2


def test_wrong_code_is_refused_and_changes_nothing(admins, caplog) -> None:  # noqa: F811
    caplog.set_level(logging.DEBUG)
    store, first, second, transport = admins  # noqa: F811
    key = Authenticator("ES384")
    invitation, code = _ready(first, key=key)
    other = _ready(second, "Other demo")
    guess = code[:-1] + ("0" if code[-1] != "0" else "1")
    rows = store.connection.execute("SELECT * FROM broker_registrations").fetchall()
    before, passkeys = _state(store), store.list_passkeys()
    # The code of one invitation is wrong for another one.
    for typed in (guess, "", other[1]):
        refused = _confirm(first, invitation, typed)
        assert (_code(refused), refused.json()["detail"]) == ((409, "passkey_refused"), WRONG_CODE)
    assert store.connection.execute("SELECT * FROM broker_registrations").fetchall() == rows
    assert _state(store) == before and store.list_passkeys() == passkeys and _pending(store) == 0
    assert _start_session(second.client, key).status_code == 409
    assert _events(store, "identity_proposal_refused") == [f"admin {first.id}: {WRONG_CODE}"] * 3
    texts = ["\n".join(store.connection.iterdump()), caplog.text, *transport.sent]
    assert not any(typed in text for text in texts for typed in (guess, other[1]))
    assert first.send(_confirm(first, invitation, code).json()).status_code == 200
    assert _start_session(second.client, key).status_code == 200


@pytest.mark.parametrize("ended", ["cancelled", "expired", "creator removed"])
@pytest.mark.parametrize("registered", [False, True])
def test_invitation_that_ended_cannot_be_used_or_confirmed(admins, ended, registered) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    invitation, token = _invite(first)
    key = Authenticator("ES384")
    code = _register(first, token, key).json()["comparison_code"] if registered else "0" * 12
    waiting = _confirm(second, invitation, code)
    if ended == "expired":
        store.connection.execute("UPDATE broker_registrations SET expires_at = 1")
    elif ended == "cancelled":
        # Any admin can cancel it.
        proposal = second.propose("invitation.cancel", invitation=invitation).json()
        assert _details(proposal)["New admin"] == "New demo" and _details(proposal)["Invited by"] == "first-demo"
        assert second.send(proposal).status_code == 200
        assert second.state()["changes"][0]["target"] == "invitation New demo"
    else:
        proposal = second.propose("admin.remove", admin=first.id).json()
        assert _details(proposal)["Open invitations that end"] == "1"
        assert second.send(proposal).status_code == 200
    assert second.state()["invitations"] == []
    if registered:
        if ended == "expired":
            assert _refused(admins, second, waiting.json(), None, "request_state_conflict") == NO_CANDIDATE
        else:
            # The own proposal was replaced.
            assert second.send(waiting.json()).status_code == 409
    assert _result(second.client.post(LINK_OPTIONS, json={"token": token})) == REFUSED
    for refused, reason in (
        (_confirm(second, invitation, code), NO_CANDIDATE),
        (second.propose("invitation.cancel", invitation=invitation), NOT_OPEN),
    ):
        assert (_code(refused), refused.json()["detail"]) == (CONFLICT, reason)
    assert _start_session(second.client, key).status_code == 409


@pytest.mark.parametrize("change", ["public_key", "credential_id", "purpose", "name in use", "too many admins"])
def test_invitation_is_checked_again_when_the_confirmation_is_applied(admins, change) -> None:  # noqa: F811
    store, first, *_ = admins  # noqa: F811
    proposal = _confirm(first, *_ready(first)).json()
    reason = NO_CANDIDATE
    if change == "name in use":
        _add_admin(store, "NEW demo")
        reason = "name is already in use"
    elif change == "too many admins":
        for number in range(MAX_ADMINS - 2):
            _add_admin(store, f"demo {number}")
        reason = "too many admins are active"
        early = first.propose("invitation.create", name="Other")
        assert (_code(early), early.json()["detail"]) == (CONFLICT, reason)
    else:
        value = {"public_key": b"other", "credential_id": "b3RoZXI", "purpose": "recovery"}[change]
        store.connection.execute(f"UPDATE broker_registrations SET {change} = ?", (value,))
    assert _refused(admins, first, proposal, None, "request_state_conflict") == reason


def test_page_cannot_touch_a_recovery_or_choose_the_algorithms(admins) -> None:  # noqa: F811
    store, first, *_ = admins  # noqa: F811
    with store.transaction():
        recovery = open_recovery(store, int(time.time()), name="Host demo")
    assert "invitation" not in first.client.post(LINK_OPTIONS, json={"token": recovery.token}).json()
    code = _register(first, recovery.token, SoftwareAuthenticator()).json()["comparison_code"]
    for typed in (code, "0" * 12):
        assert _confirm(first, recovery.registration_id, typed).json()["detail"] == NO_CANDIDATE
    assert first.propose("invitation.cancel", invitation=recovery.registration_id).json()["detail"] == NOT_OPEN
    assert _open(store) == 1 and first.state()["invitations"] == []
    chosen = first.propose("invitation.create", name="New demo", algorithms="-7")
    assert _code(chosen) == (409, "invalid_request")


def test_setting_and_limits_of_an_invitation(store) -> None:  # noqa: F811
    app = _app(store, admin_management_enabled=True, passkey_legacy_algorithms=True)
    admin = Admin(store, app, _add_admin(store, "first-demo"))
    in_use = admin.propose("invitation.create", name="FIRST-demo")
    assert (_code(in_use), in_use.json()["detail"]) == (CONFLICT, "name is already in use")
    for number in range(4):
        with store.transaction():
            open_invitation(store, admin.id, f"demo {number}", [NUMBERS["ES384"]], int(time.time()))
    _, token = _invite(admin)
    options = admin.client.post(LINK_OPTIONS, json={"token": token}).json()
    assert [entry["alg"] for entry in options["pubKeyCredParams"]] == [
        NUMBERS[name] for name in (*OFFER, "ES256", "EdDSA")
    ]
    full = admin.propose("invitation.create", name="One more")
    assert (_code(full), full.json()["detail"]) == (CONFLICT, "too many invitations are open")


def test_two_confirmations_at_the_same_time_add_one_admin(admins) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    invitation, code = _ready(first)
    replies = _together(*((admin, _confirm(admin, invitation, code).json()) for admin in (first, second)))
    assert sorted(reply.status_code for reply in replies) == [200, 409]
    assert _kinds(store) == ["invitation.create", "admin.add"]
    assert len(first.state()["admins"]) == len(store.list_passkeys()) == 3


def test_host_command_lists_the_open_invitations(admins) -> None:  # noqa: F811
    store, first, *_ = admins  # noqa: F811
    first.send(first.propose("invitation.create", name="Later demo").json())
    invitation, code = _ready(first)
    text = "\n".join(describe(store))
    assert f"Invitation: {invitation}\n  Name: New demo\n  Invited by: first-demo\n" in text
    assert "  Status: waits for the confirmation of an admin\n" in text
    assert "  Status: waits for the invited person\n" in text and code not in text


# -- Remove ----------------------------------------------------------------


@pytest.mark.parametrize("own", [False, True])
def test_admin_removes_another_one_or_the_own_identity(admins, own) -> None:  # noqa: F811
    store, first, second, transport = admins  # noqa: F811
    gone, left = (first, second) if own else (second, first)
    assert _start_session(gone.client, gone.key, count=20).status_code == 200
    gone.count = 20
    proposal = first.propose("admin.remove", admin=gone.id).json()
    assert _details(proposal) == {
        "Confirmed by": "first-demo", "Admin": "first-demo" if own else "second-demo", "Passkeys that end": "1",
        "Sessions that end": "2", "Open invitations that end": "0",
    }
    effect = proposal["summary"]["effect"]
    assert effect.endswith(STAY) and effect.startswith("This also ends your present session. ") is own
    assert first.send(proposal).json() == {"revision": 1, "signed_out": own}
    assert gone.client.get(STATE).status_code == 401
    assert _start_session(gone.client, gone.key, count=30).status_code == 409
    assert [admin["name"] for admin in left.state()["admins"]] == ["second-demo" if own else "first-demo"]
    assert "Identity change: admin.remove" in transport.sent[0]
    # Now the only admin cannot go.
    last = left.propose("admin.remove", admin=left.id)
    assert (_code(last), last.json()["detail"]) == (CONFLICT, "the last admin with a passkey cannot be removed")
    assert _kinds(store) == ["admin.remove"]


def test_removal_tells_when_only_es384_is_left(admins) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    assert first.send(_confirm(first, *_ready(first)).json()).status_code == 200
    assert _ES384_ONLY not in first.propose("admin.remove", admin=second.id).json()["summary"]["effect"]
    assert first.send(first.propose("admin.remove", admin=second.id).json()).status_code == 200
    assert first.propose("admin.remove", admin=first.id).json()["summary"]["effect"].endswith(_ES384_ONLY)


def test_two_admins_who_remove_each_other_at_the_same_time(admins) -> None:  # noqa: F811
    store, first, second, _ = admins  # noqa: F811
    replies = _together(
        (first, first.propose("admin.remove", admin=second.id).json()),
        (second, second.propose("admin.remove", admin=first.id).json()),
    )
    statuses = sorted(reply.status_code for reply in replies)
    # The session or the passkey of the slower one is gone.
    assert statuses[0] == 200 and statuses[1] in (401, 409)
    assert len(store.list_passkeys()) == 1 and _kinds(store) == ["admin.remove"]


# -- The scripts of the pages, in Node.js ----------------------------------


@needs_node
def test_page_loads_the_invitations_again_when_the_person_returns(admins) -> None:  # noqa: F811
    _, first, *_ = admins  # noqa: F811
    page, (_, token) = first.client.get(PAGE).text, _invite(first)
    waiting = first.client.get(STATE)
    assert _register(first, token).status_code == 200
    registered = first.client.get(STATE)
    back = ("visibility", "visible")
    shown, calls = _run(
        page, waiting, registered, None,
        steps=[("visibility", "hidden"), back, back, ("wait", 5000), back],
    )
    assert ["Confirm: New demo" in step["labels"] for step in shown] == [False, False, True, True, True]
    # One load at the start, one for the first return, and after the pause one that gets no reply.
    assert calls == [["GET", STATE, None]] * 3
    assert {(step["state"], tuple(step["visible"])) for step in shown} == {("", ("lists", "reload"))}

    first.client.cookies.clear()
    ended = first.client.get(STATE)
    assert ended.status_code == 401
    last = _run(page, waiting, ended, steps=[back])[0][-1]
    assert last["state"].startswith("Your session ended.") and last["visible"] == []


@needs_node
def test_return_does_not_disturb_a_form_a_confirmation_or_a_link(admins) -> None:  # noqa: F811
    _, first, *_ = admins  # noqa: F811
    page, before = first.client.get(PAGE).text, first.client.get(STATE)
    ending = first.propose("session.end-all")
    proposed = first.propose("invitation.create", name="New demo")
    applied = first.send(proposed.json())
    back = ("visibility", "visible")
    invite = [("click", "invite"), ("submit", "rename"), ("click", "confirm-button")]
    for part, replies, steps in (
        ("rename", [before], [("click", "invite"), ("type", "New")]),
        ("confirm", [before, ending], [("click", "end-all")]),
        ("link", [before, proposed, applied], invite),
    ):
        shown, calls = _run(page, *replies, steps=[*steps, back])
        assert shown[-1]["visible"] == [part] and shown[-1] == shown[-2]
        assert [call[:2] for call in calls].count(["GET", STATE]) == 1
    _, calls = _run(page, before, ending, steps=[("click and return", "end-all")])
    assert [call[:2] for call in calls].count(["GET", STATE]) == 1

    # The person can act before the reply arrives. Its older list is then dropped.
    _, token = _invite(first, "Other demo")
    waiting = first.client.get(STATE)
    assert _register(first, token).status_code == 200
    registered = first.client.get(STATE)
    label = "Cancel invitation: Other demo"
    cancel = first.propose("invitation.cancel", invitation=first.state()["invitations"][-1]["invitation"])
    last = _run(page, waiting, registered, cancel, steps=[("return and click", label)])[0][-1]
    assert last["visible"] == ["confirm"] and "Confirm: Other demo" not in last["labels"]


@needs_node
def test_page_copies_the_link_or_keeps_it_to_select(admins) -> None:  # noqa: F811
    _, first, *_ = admins  # noqa: F811
    page, before = first.client.get(PAGE).text, first.client.get(STATE)
    proposed = first.propose("invitation.create", name="New demo")
    applied = first.send(proposed.json())
    link, waiting = applied.json()["link"], first.client.get(STATE)
    notes = {}
    for clipboard in ("works", "denied", "missing"):
        steps = [("clipboard", clipboard), ("click", "invite"), ("submit", "rename"), ("click", "confirm-button")]
        shown, calls = _run(
            page, before, proposed, applied, waiting, steps=[*steps, ("click", "link-copy"), ("click", "link-done")]
        )
        copied, done = shown[-2:]
        assert copied["visible"] == ["link"] and link in copied["text"]
        assert [call[1] for call in calls if call[0] == "copy"] == ([link] if clipboard == "works" else [])
        notes[clipboard] = copied["note"]
        assert done["note"] == "" and link not in done["text"]
    assert notes["denied"] == notes["missing"] != notes["works"] != ""


@needs_node
def test_page_shows_the_link_once_and_confirms_with_the_code(admins) -> None:  # noqa: F811
    _, first, second, _ = admins
    page, before = first.client.get(PAGE).text, first.client.get(STATE)
    proposed = first.propose("invitation.create", name="New demo")
    applied = first.send(proposed.json())
    link = applied.json()["link"]
    waiting = first.client.get(STATE)
    (start, form, _, shown, done), calls = _run(
        page, before, proposed, applied, waiting,
        steps=[("click", "invite"), ("type", "New demo"), ("submit", "rename"), ("click", "confirm-button"),
               ("click", "link-done")],
    )
    assert "None" in start["text"] and form["visible"] == ["rename"] and "Name of the new admin" in form["text"]
    assert calls[1][2] == {"kind": "invitation.create", "params": {"name": "New demo"}}
    assert (shown["visible"], shown["focus"]) == (["link"], "state")
    assert link in shown["text"] and "another channel" in shown["state"]
    assert done["visible"] == ["lists", "reload"] and link not in done["text"]
    assert "Confirm: New demo" not in done["labels"] and "Cancel invitation: New demo" in done["labels"]

    code = _register(first, link.partition("#")[2]).json()["comparison_code"]
    [invitation] = [row["invitation"] for row in first.state()["invitations"]]
    ready, confirm = first.client.get(STATE), _confirm(first, invitation, code)
    added = first.send(confirm.json())
    steps = [("click", "Confirm: New demo"), ("type", code), ("submit", "rename")]
    (_, form, summary, end), calls = _run(
        page, ready, confirm, added, first.client.get(STATE), steps=[*steps, ("click", "confirm-button")]
    )
    assert "Comparison code" in form["text"] and "for example in a call" in form["state"]
    assert calls[1][2] == {"kind": "admin.add", "params": {"invitation": invitation, "code": code}}
    assert not any(code in text for text in summary["text"])
    assert "Invited by: admin first-demo" in end["text"] and "Remove: New demo" in end["labels"]

    invitation, code = _ready(second, "Other demo")
    ready, refused = first.client.get(STATE), _confirm(first, invitation, "0" * 12)
    last = _run(page, ready, refused,
                steps=[("click", "Confirm: Other demo"), ("type", "0"), ("submit", "rename")])[0][-1]
    assert last["state"].startswith(f"This change is not possible: {WRONG_CODE}. Nothing changed. Check the code for")
    assert "cancel the invitation" in last["state"] and last["visible"] == ["rename"]


@needs_node
def test_link_page_tells_an_invited_person_whom_to_ask(admins) -> None:  # noqa: F811
    store, first, *_ = admins  # noqa: F811
    _, token = _invite(first)
    client = first.client
    options = client.post(LINK_OPTIONS, json={"token": token})
    failed = _run_link(client, options, create_fails=True)[0][-1][0]
    assert SETTING in failed and "ask the admin who invited you" in failed
    wrong = client.post(LINK_COMPLETE, json=_begin(client, token))
    assert wrong.json()["detail"] == UNSUPPORTED
    assert "ask the admin who invited you" in _run_link(client, options, wrong)[0][-1][0]
    text = _run_link(client, options, _register(first, token))[0][-1][0]
    assert "to the admin who invited you. Do not send it in the same way as the link." in text
    # A recovery keeps its text.
    with store.transaction():
        token = open_recovery(store, int(time.time()), name="Host demo").token
    options = client.post(LINK_OPTIONS, json={"token": token})
    assert _run_link(client, options, create_fails=True)[0][-1][0] == OTHER_AUTHENTICATOR
    assert "the person who runs the command on the broker host" in _run_link(
        client, options, _register(first, token, SoftwareAuthenticator())
    )[0][-1][0]

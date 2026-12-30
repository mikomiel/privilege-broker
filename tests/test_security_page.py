"""The Security page: a session can look and propose, and only a passkey of its admin applies a change."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from contextlib import closing
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient
from test_core_admin_changes import _names, _state
from test_core_admins import _add_admin, _create, _events, _reference
from test_core_admins import _sign_in as _start_session
from test_identity_notices import SECRET, Transport
from test_operator_ui import PVE_REQ, _PveExtractor
from test_pve_webauthn import BOOTSTRAP, ORIGIN, RP_ID, SoftwareAuthenticator

from privilege_broker.core.canonical import b64encode
from privilege_broker.core.migrations import migrate
from privilege_broker.core.passkeys import BrokerPasskey
from privilege_broker.core.request_body import MAX_REQUEST_BODY_BYTES
from privilege_broker.notifications import DiscordNotifier
from privilege_broker.pve.admin_command import describe
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore, create_broker_app

PAGE, STATE, CHANGES = "/security", "/v1/operator/security", "/v1/operator/changes"
APPLY = f"{CHANGES}/unknown/apply"
OPTIONS, COMPLETE = "/v1/operator/passkeys/options", "/v1/operator/passkeys/complete"
ROUTES = [
    ("GET", PAGE), ("GET", STATE), ("POST", CHANGES), ("POST", APPLY), ("POST", OPTIONS), ("POST", COMPLETE)
]
#: Valid for each POST route with a body only in its form.
BODIES = {
    CHANGES: {"kind": "session.end-all", "params": {}},
    APPLY: {"credential": {}},
    COMPLETE: {"registration_id": "unknown", "credential": {}},
}
NOT_SIGNED_IN = (401, {"detail": "operator authentication required", "code": "authentication_required"})
HOSTILE = "<img src=x onerror=alert(1)>\u202e\n\u200bAdmin: host"
SHOWN = "<img src=x onerror=alert(1)>⟦U+202E⟧⟦U+000A⟧⟦U+200B⟧Admin: host"


class Admin:
    """One admin with a browser and a session."""

    def __init__(self, store, app, key: SoftwareAuthenticator) -> None:
        self.client = TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN}, client=("127.0.0.1", 40000))
        self.key, self.count, self.reference = key, 1, _reference(key)
        assert _start_session(self.client, key).status_code == 200
        [current] = [session for session in self.state()["sessions"] if session["current"]]
        self.session = current["session_id"]
        self.id = store.get_passkey(b64encode(key.credential_id)).admin_id

    def state(self) -> dict:
        reply = self.client.get(STATE)
        assert reply.status_code == 200, reply.text
        return reply.json()

    def propose(self, kind: str = "admin.rename", **params):
        return self.client.post(CHANGES, json={"kind": kind, "params": params})

    def sign(self, challenge: str, **changes) -> dict:
        self.count += 1
        return self.key.credential(challenge, **{"count": self.count, **changes})

    def send(self, proposal: dict, credential: dict | None = None):
        if credential is None:
            credential = self.sign(proposal["options"]["challenge"])
        return self.client.post(f"{CHANGES}/{proposal['change_id']}/apply", json={"credential": credential})


def _app(store, transport=None, **options):
    return create_broker_app(
        store,
        LeaseSigner.generate(),
        extractor=_PveExtractor(),
        policy=Policy({"ct.reboot": frozenset({9001})}, 7),
        rp_id=RP_ID,
        origin=ORIGIN,
        notifier=transport and DiscordNotifier(SECRET, transport),
        **options,
    )


@pytest.fixture
def store(tmp_path):
    with closing(BrokerStore(tmp_path / "broker.sqlite3", BOOTSTRAP)) as store:
        migrate(store)
        yield store


@pytest.fixture
def admins(store):
    """The store, two signed-in admins and the sent notices."""
    transport = Transport()
    app = _app(store, transport, admin_management_enabled=True)
    return store, *(Admin(store, app, _add_admin(store, name)) for name in ("first-demo", "second-demo")), transport


def _result(reply) -> tuple[int, dict]:
    return reply.status_code, reply.json()


def _code(reply) -> tuple[int, str]:
    return reply.status_code, reply.json()["code"]


def _details(proposal: dict) -> dict[str, str]:
    return {line["label"]: line["value"] for line in proposal["summary"]["details"]}


def _kinds(store) -> list[str]:
    return [row[0] for row in store.connection.execute("SELECT kind FROM broker_identity_events ORDER BY sequence")]


def _pending(store) -> int:
    return store.connection.execute("SELECT COUNT(*) FROM broker_identity_pending").fetchone()[0]


# -- Access ----------------------------------------------------------------


def test_feature_that_is_off_looks_like_paths_that_do_not_exist(store) -> None:
    app = _app(store)
    client = TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN}, client=("127.0.0.1", 40000))
    assert _start_session(client, _add_admin(store, "demo")).status_code == 200
    for method, path in ROUTES:
        for headers in ({}, PVE_REQ, {"origin": "https://other.example.test"}):
            for body in (BODIES.get(path), {"not": "valid"}):
                reply, unknown = (
                    client.request(method, url, json=body, headers=headers) for url in (path, "/v1/operator/unknown")
                )
                assert _result(reply) == _result(unknown) == (404, {"detail": "Not Found", "code": "route_not_found"})
                assert reply.headers.keys() == unknown.headers.keys()
    assert PAGE not in client.get("/").text
    assert client.get("/v1/operator/requests").status_code == 200


def test_console_links_to_the_page_only_for_a_signed_in_admin(admins) -> None:
    client = admins[1].client
    assert '<a class="ghost-btn" href="/security">Security</a>' in client.get("/").text
    client.cookies.clear()
    assert PAGE not in client.get("/").text


def test_without_a_session_there_is_no_data_and_no_change(admins) -> None:
    store, first, second, _ = admins
    before = "\n".join(store.connection.iterdump())
    signed_in = first.client.get(PAGE).text
    for ended in ("cookie", "expired", "revoked"):
        if ended == "cookie":
            second.client.cookies.clear()
        elif ended == "expired":
            store.connection.execute("UPDATE broker_operator_sessions SET expires_at = 1")
        else:
            store.connection.execute("UPDATE broker_operator_sessions SET expires_at = 9999999999")
            store.connection.execute("DELETE FROM broker_passkeys")
            before = "\n".join(store.connection.iterdump())
        client = second.client if ended == "cookie" else first.client
        assert _result(client.get(STATE)) == NOT_SIGNED_IN
        for path in (*BODIES, OPTIONS):
            assert _result(client.post(path, json=BODIES.get(path))) == NOT_SIGNED_IN
        page = client.get(PAGE)
        assert page.status_code == 200 and "demo" not in page.text
        if ended != "expired":
            assert "\n".join(store.connection.iterdump()) == before
    # The page is static, except for its nonce.
    assert len(page.text) == len(signed_in) and "demo" not in signed_in


def test_agent_is_refused_before_everything_else(admins) -> None:
    store, first, *_ = admins
    changes = store.connection.total_changes
    for method, path in ROUTES:
        for body in (BODIES.get(path), {"not": "valid"}):
            refused = first.client.request(method, path, json=body, headers=PVE_REQ)
            assert _result(refused) == (
                403, {"detail": "an agent identity cannot use the operator routes", "code": "access_denied"}
            )
    assert store.connection.total_changes == changes


@pytest.mark.parametrize("second", [ORIGIN, "https://other.example.test"])
def test_a_repeated_origin_is_refused(admins, second) -> None:
    store, first, *_ = admins
    proposal = first.propose(name="New name").json()
    credential = first.sign(proposal["options"]["challenge"])
    changes = store.connection.total_changes
    headers = [("origin", ORIGIN), ("origin", second)]
    for path, body in (
        (CHANGES, {"kind": "admin.rename", "params": {"name": "Other"}}),
        (f"{CHANGES}/{proposal['change_id']}/apply", {"credential": credential}),
        ("/v1/operator/logout", None),
    ):
        refused = first.client.post(path, json=body, headers=headers)
        assert _result(refused) == (403, {"detail": "valid origin header is required", "code": "access_denied"})
    assert store.connection.total_changes == changes


@pytest.mark.parametrize("origin", [None, "null", "https://other.example.test", f"{ORIGIN}.example.test"])
def test_another_origin_cannot_propose_or_apply(admins, origin) -> None:
    store, first, *_ = admins
    proposal = first.propose(name="New name").json()
    credential = first.sign(proposal["options"]["challenge"])
    del first.client.headers["origin"]
    if origin is not None:
        first.client.headers["origin"] = origin
    changes = store.connection.total_changes
    for refused in (first.propose(name="Other"), first.send(proposal, credential)):
        assert _result(refused) == (403, {"detail": "valid origin header is required", "code": "access_denied"})
    assert store.connection.total_changes == changes
    first.client.headers["origin"] = ORIGIN
    assert first.send(proposal, credential).status_code == 200


@pytest.mark.parametrize(
    ("method", "path", "limit"), [(*r, n) for r, n in zip(ROUTES, (60, 58, 20, 5, 20, 10), strict=True)]
)
def test_each_route_has_its_own_limit(admins, method, path, limit) -> None:
    # Two sign-ins in the fixture already read the state.
    client = admins[1].client
    client.cookies.clear()
    statuses = [client.request(method, path, json=BODIES.get(path)).status_code for _ in range(limit + 1)]
    assert 429 not in statuses[:-1] and statuses[-1] == 429
    for other_method, other in ROUTES:
        if other != path:
            assert client.request(other_method, other, json=BODIES.get(other)).status_code != 429


def test_bodies_have_the_shared_limit_and_format(admins) -> None:
    first = admins[1]
    for path, body in BODIES.items():
        name = "params" if path == CHANGES else "credential"
        for wrong in ({}, body | {"secret-name": 1}, body | {name: ["secret-name"]}):
            refused = first.client.post(path, json=wrong)
            assert _code(refused) == (422, "invalid_request")
            assert "secret-name" not in refused.text
    first = admins[2]
    for path, body in BODIES.items():
        large = first.client.post(path, json=body | {"large": "A" * MAX_REQUEST_BODY_BYTES})
        assert _code(large) == (413, "body_too_large")


# -- Changes ---------------------------------------------------------------

STAY = "An approval that is already given stays valid until its deadline, or until an admin withdraws it."
OWN = f"This also ends your present session. {STAY}"


@pytest.mark.parametrize(
    ("kind", "params", "title", "details", "effect", "target"),
    [
        ("admin.rename", {"name": "  Zoe\u0308 "}, "Change your admin name", {"New name": "Zoë"},
         "Your identity, passkeys and earlier records stay the same.", "admin Zoë"),
        ("passkey.rename", {"name": "Desk", "passkey": "first.reference"}, "Rename a passkey",
         {"Passkey": "Passkey 1", "Passkey reference": "first.reference", "New name": "Desk"},
         "The passkey continues to work.", "passkey Desk"),
        ("session.end", {"session": "second.session"}, "End one session",
         {"Session": "second.session", "Admin": "second-demo", "Passkey": "Passkey 1", "Signed in": "time"},
         STAY, "session second.session"),
        ("session.end", {"session": "first.session"}, "End one session",
         {"Session": "first.session", "Admin": "first-demo", "Passkey": "Passkey 1", "Signed in": "time"},
         OWN, "session first.session"),
        ("admin.sign-out", {"admin": "second.id"}, "End all sessions of one admin", {"Admin": "second-demo"},
         STAY, "admin second-demo"),
        ("admin.sign-out", {"admin": "first.id"}, "End all sessions of one admin", {"Admin": "first-demo"},
         OWN, "admin first-demo"),
        ("session.end-all", {}, "End all sessions of all admins", {}, OWN, "all sessions"),
    ],
    ids=["admin", "passkey", "session", "own session", "sign-out", "own sign-out", "all"],
)
def test_change_goes_from_the_proposal_to_the_event_and_the_notice(
    admins, kind, params, title, details, effect, target
) -> None:
    store, first, second, transport = admins

    def fill(value: str, length: int | None = None) -> str:
        who, _, field = value.partition(".")
        return getattr({"first": first, "second": second}[who], field)[:length] if field else value

    def _session_time(session_id: str) -> str:
        row = store.connection.execute(
            "SELECT created_at FROM broker_operator_sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        assert row is not None
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(row[0]))

    params = {name: fill(value) for name, value in params.items()}
    details = {
        label: _session_time(params["session"]) if value == "time"
        else fill(value, 16 if label == "Passkey reference" else 8)
        for label, value in details.items()
    }
    before = _state(store)
    reply = first.propose(kind, **params)
    proposal = reply.json()
    assert (reply.status_code, reply.headers["cache-control"]) == (200, "no-store")
    assert proposal["summary"]["title"] == title
    assert _details(proposal) == {"Confirmed by": "first-demo", **details}
    assert proposal["summary"]["effect"] == effect
    document = store.connection.execute("SELECT document FROM broker_identity_pending").fetchone()[0]
    assert proposal["digest"] == hashlib.sha256(document.encode()).hexdigest()
    assert proposal["expires_at"] == json.loads(document)["expires_at"]
    options = proposal["options"]
    assert options["userVerification"] == "required"
    assert [key["id"] for key in options["allowCredentials"]] == [b64encode(first.key.credential_id)]
    # The proposal changes nothing.
    assert _state(store) == before and transport.sent == []

    applied = first.send(proposal)
    signed_out = effect == OWN
    assert _result(applied) == (200, {"revision": 1, "signed_out": signed_out})
    assert applied.headers["cache-control"] == "no-store"
    assert (first.client.get(STATE).status_code == 401) is signed_out
    assert ("set-cookie" in applied.headers) is signed_out
    ended = "second" in str(details) or kind == "session.end-all"
    assert (second.client.get(STATE).status_code == 401) is ended
    assert _kinds(store) == [kind]
    event = store.connection.execute("SELECT * FROM broker_identity_events").fetchone()
    assert (event["document"], event["actor"], event["notice"]) == (document, first.id, "sent")
    [notice] = transport.sent
    text = target.partition(" ")[0] + " " + fill(target.partition(" ")[2], 16)
    lines = notice.replace("\\", "").splitlines()
    assert lines[:3] == [f"🔑 Identity change: {kind}", "Actor: admin first-demo", f"Target: {text}"]


def test_session_end_proposal_uses_target_session_created_at(admins) -> None:
    store, first, second, _ = admins
    first_created_at = store.connection.execute(
        "SELECT created_at FROM broker_operator_sessions WHERE session_id = ?", (first.session,)
    ).fetchone()[0]
    target_created_at = first_created_at + 120
    store.connection.execute(
        "UPDATE broker_operator_sessions SET created_at = ? WHERE session_id = ?",
        (target_created_at, second.session),
    )
    proposal = first.propose("session.end", session=second.session).json()
    expected = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(target_created_at))
    assert _details(proposal)["Signed in"] == expected
    assert _details(proposal)["Signed in"] != time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(first_created_at))


@pytest.mark.parametrize("kind", ["admin.bootstrap", "admin.recover", "unknown", ""])
def test_kind_that_the_page_cannot_show_is_refused(admins, kind) -> None:
    store, first, *_ = admins
    changes = store.connection.total_changes
    refused = first.propose(kind)
    assert _result(refused) == (409, {"detail": "identity change is not valid", "code": "invalid_request"})
    assert store.connection.total_changes == changes


@pytest.mark.parametrize(
    ("kind", "params", "code"),
    [
        ("admin.rename", {}, "invalid_request"),
        ("admin.rename", {"name": 1}, "invalid_request"),
        ("admin.rename", {"name": "A", "admin": "other"}, "invalid_request"),
        ("admin.rename", {"name": HOSTILE}, "invalid_request"),
        ("admin.rename", {"name": "SECOND-demo"}, "request_state_conflict"),
        ("passkey.rename", {"name": "A", "passkey": "second"}, "access_denied"),
        ("session.end", {"session": "unknown"}, "request_state_conflict"),
    ],
)
def test_change_that_is_not_permitted_is_not_stored(admins, kind, params, code) -> None:
    store, first, second, _ = admins
    if params.get("passkey") == "second":
        params = params | {"passkey": second.reference}
    refused = first.propose(kind, **params)
    assert _code(refused) == (409, code)
    assert HOSTILE not in refused.json()["detail"]
    assert _pending(store) == 0


def test_summary_comes_from_the_stored_document_and_shows_a_hostile_name(admins) -> None:
    store, first, second, _ = admins
    # A name from an earlier release can break the present rules.
    store.connection.execute("UPDATE broker_admins SET display_name = ? WHERE admin_id = ?", (HOSTILE, second.id))
    store.connection.execute(
        "UPDATE broker_passkey_records SET name = ? WHERE admin_id IN (?, ?)", (HOSTILE, first.id, second.id)
    )
    assert _details(first.propose("admin.sign-out", admin=second.id).json())["Admin"] == SHOWN
    session = _details(first.propose("session.end", session=second.session).json())
    assert (session["Admin"], session["Passkey"]) == (SHOWN, SHOWN)
    renamed = first.propose("passkey.rename", passkey=first.reference, name=" <b>\u212b</b> ").json()
    details = _details(renamed)
    # The stored name is the normalised one, which is another character.
    assert (details["Passkey"], details["New name"]) == (SHOWN, "<b>\u00c5</b>")
    assert _details(second.propose("session.end-all").json()) == {"Confirmed by": SHOWN}
    state = first.state()
    assert SHOWN in [admin["name"] for admin in state["admins"]]
    assert {key["name"] for key in state["passkeys"]} == {SHOWN}
    assert {session["passkey"] for session in state["sessions"]} == {SHOWN}
    # Each place with the name of the admin shows the mark.
    first.send(first.propose("admin.sign-out", admin=second.id).json())
    assert _start_session(second.client, second.key, count=9).status_code == 200
    state = first.state()
    assert {session["admin"] for session in state["sessions"]} == {"first-demo", SHOWN}
    assert [key["admin"] for key in state["passkeys"]].count(SHOWN) == 1
    assert state["changes"][0]["target"] == f"admin {SHOWN}"


# -- Assertions ------------------------------------------------------------


def _refused(admins, admin, proposal, credential, code="passkey_refused", status=409) -> str:
    """Check that the attempt changes nothing, and return the reason."""
    store, *_, transport = admins
    before, sent = _state(store), len(transport.sent)
    reply = admin.send(proposal, credential)
    assert _code(reply) == (status, code)
    assert _state(store) == before and len(transport.sent) == sent
    return reply.json()["detail"]


def test_stolen_session_cannot_change_anything_without_a_passkey(admins) -> None:
    store, first, *_ = admins
    stranger, own_id = SoftwareAuthenticator(), {"id": b64encode(first.key.credential_id)}
    for changes, detail in (
        (None, "credential client data is invalid"),
        ({}, "credential is not registered"),
        (own_id, "passkey assertion verification failed"),
    ):
        proposal = first.propose("session.end-all").json()
        signed = {} if changes is None else stranger.credential(proposal["options"]["challenge"]) | changes
        assert _refused(admins, first, proposal, signed) == detail
    assert _kinds(store) == []


def test_wrong_assertion_uses_up_the_challenge(admins) -> None:
    store, first, *_ = admins
    proposal = first.propose(name="New name").json()
    challenge = proposal["options"]["challenge"]
    detail = _refused(admins, first, proposal, first.sign(challenge, uv=False))
    assert detail == "passkey assertion verification failed"
    assert _refused(admins, first, proposal, first.sign(challenge)) == "challenge is expired or missing"
    assert _events(store, "passkey_ceremony_refused") == [f"identity-change: {detail}"]


@pytest.mark.parametrize("source", ["change", "sign-in", "approval"])
def test_assertion_for_something_else_is_refused_and_stays_usable(admins, source) -> None:
    store, first, second, _ = admins
    proposal = first.propose(name="New name").json()
    if source == "change":
        other = second.propose(name="Other").json()
        credential = second.sign(other["options"]["challenge"])
    elif source == "sign-in":
        opened = first.client.post("/v1/operator/session/options").json()
        credential = first.sign(opened["options"]["challenge"])
    else:
        _, url, _ = _create(first.client, "pve")
        credential = first.sign(first.client.get(f"{url}/options").json()["challenge"])
    assert _refused(admins, first, proposal, credential) == "challenge is expired or missing"
    assert _events(store, "passkey_ceremony_refused") == []
    if source == "change":
        assert second.send(other, credential).status_code == 200
    elif source == "sign-in":
        body = {"challenge_id": opened["challenge_id"], "credential": credential}
        assert first.client.post("/v1/operator/session", json=body).status_code == 200
    else:
        assert first.client.post(url, json={"credential": credential}).json() == {"status": "approved"}


def test_change_confirmation_is_no_approval(admins) -> None:
    first = admins[1]
    _, url, _ = _create(first.client, "pve")
    first.client.get(f"{url}/options")
    credential = first.sign(first.propose(name="New name").json()["options"]["challenge"])
    assert _code(first.client.post(url, json={"credential": credential})) == (409, "passkey_refused")


def test_passkey_of_another_admin_is_refused(admins) -> None:
    _, first, second, _ = admins
    proposal = first.propose(name="New name").json()
    credential = second.sign(proposal["options"]["challenge"])
    assert _refused(admins, first, proposal, credential) == "passkey does not belong to the admin of the session"
    # The other admin cannot send it from another session either.
    proposal = first.propose(name="New name").json()
    credential = second.sign(proposal["options"]["challenge"])
    _refused(admins, second, proposal, credential, "request_state_conflict")


def test_change_is_stale_after_another_one(admins) -> None:
    store, first, second, _ = admins
    stale = first.propose(name="New name").json()
    assert second.send(second.propose(name="Other").json()).status_code == 200
    detail = _refused(admins, first, stale, None, "request_state_conflict")
    assert detail == "another identity change was applied"
    assert first.send(first.propose(name="New name").json()).json()["revision"] == 2
    assert _names(store) == ["New name", "Other"]


# -- Data ------------------------------------------------------------------


def test_state_shows_what_the_host_command_shows(admins) -> None:
    store, first, second, _ = admins
    spare = SoftwareAuthenticator(es384=True)
    store.add_passkey(BrokerPasskey(b64encode(spare.credential_id), "second-demo", b"damaged", 0), created_at=5)
    store.connection.execute("INSERT INTO broker_passkeys VALUES ('b3JwaGFu', 'old-demo', x'00', 0)")
    assert _start_session(first.client, first.key, count=9).status_code == 200
    state = first.state()
    assert [(admin["name"], admin["current"]) for admin in state["admins"]] == [
        ("first-demo", True), ("second-demo", False)
    ]
    keys = {key["reference"]: key for key in state["passkeys"]}
    own, damaged = keys[first.reference], keys[_reference(spare)]
    assert (own["name"], own["admin"], own["own"], own["active"]) == ("Passkey 1", "first-demo", True, True)
    assert (own["algorithm"], own["replacement_recommended"]) == ("ES256", True)
    assert (damaged["algorithm"], damaged["replacement_recommended"], damaged["created_at"]) == ("unknown", False, 5)
    [orphan] = [key for key in state["passkeys"] if not key["active"]]
    assert (orphan["name"], orphan["admin"], orphan["own"]) == (None, "old-demo", False)
    # The session from before this sign-in is in the list too.
    assert [session["admin"] for session in state["sessions"] if not session["current"]].count("first-demo") == 1
    assert [session["current"] for session in state["sessions"]].count(True) == 1

    lines = list(describe(store))
    for prefix, values in {
        "Admin": [admin["name"] for admin in state["admins"]],
        "Passkey": list(keys),
        "Session": [session["session_id"] for session in state["sessions"]],
    }.items():
        assert sorted(line for line in lines if line.startswith(f"{prefix}: ")) == sorted(
            f"{prefix}: {value}" for value in values
        )
    # A session after its deadline is no session, but its row stays until the next sign-in.
    store.connection.execute(
        "UPDATE broker_operator_sessions SET expires_at = 1 WHERE session_id = ?", (second.session,)
    )
    assert second.session not in [session["session_id"] for session in first.state()["sessions"]]


def test_state_shows_the_latest_changes_and_no_removed_admin(admins) -> None:
    store, first, second, transport = admins
    assert first.state()["changes"] == [] and first.state()["revision"] == 0
    transport.failures.append(OSError("synthetic"))
    assert first.send(first.propose("passkey.rename", passkey=first.reference, name="Desk").json()).status_code == 200
    [change] = first.state()["changes"]
    assert abs(change.pop("created_at") - time.time()) < 60
    assert change == {
        "kind": "passkey.rename", "actor": "admin first-demo", "target": "passkey Desk", "owner": "first-demo",
        "notice": "pending",
    }
    store.connection.executemany(
        "INSERT INTO broker_identity_events (created_at, kind, actor, target) VALUES (?, 'admin.remove', 'host', ?)",
        [(number, second.id) for number in range(20)],
    )
    store.connection.execute("UPDATE broker_admins SET removed_at = 1 WHERE admin_id = ?", (second.id,))
    state = first.state()
    assert state["revision"] == 21
    assert [change["created_at"] for change in state["changes"]] == list(range(19, -1, -1))
    assert (state["changes"][0]["actor"], state["changes"][0]["target"]) == ("host", "admin second-demo")
    assert [admin["name"] for admin in state["admins"]] == ["first-demo"]
    assert [session["admin"] for session in state["sessions"]] == ["first-demo"]


def test_no_reply_contains_a_secret(admins) -> None:
    store, first, second, _ = admins
    proposal = first.propose(name="New name")
    data = proposal.json()
    nonce = store.connection.execute("SELECT nonce FROM broker_ceremonies").fetchone()[0]
    document = store.connection.execute("SELECT document FROM broker_identity_pending").fetchone()[0]
    applied = first.send(data)
    replies = [proposal, applied, first.send(data), first.client.get(STATE), first.client.get(PAGE)]
    assert [reply.status_code for reply in replies] == [200, 200, 409, 200, 200]
    for reply in replies:
        assert reply.headers.get("cache-control") == ("no-store" if reply.status_code == 200 else None)
    # Only the options have the IDs of the passkeys that can confirm, and the challenge.
    options = json.dumps(data.pop("options"))
    texts = [json.dumps(data), *(reply.text for reply in replies[1:])]
    event = store.connection.execute("SELECT * FROM broker_identity_events").fetchone()
    secrets = [document, json.dumps(document), b64encode(nonce), nonce.hex()]
    for admin in (first, second):
        secrets += [admin.client.cookies["__Host-broker_session"], b64encode(admin.key.credential_id)]
    for table, columns in {
        "broker_operator_sessions": ("token_hash",),
        "broker_admins": ("user_handle",),
        "broker_passkey_records": ("public_key",),
        "broker_identity_events": ("nonce", "authenticator_data", "client_data", "signature"),
    }.items():
        for row in store.connection.execute(f"SELECT {', '.join(columns)} FROM {table}"):
            secrets += [form for value in row for form in ([value] if isinstance(value, str) else
                                                           [b64encode(value), value.hex()])]
    assert event["document"] == document and len(secrets) > 15
    for secret in secrets:
        assert not any(secret in text for text in texts)
    assert b64encode(second.key.credential_id) not in options


# -- The scripts of the pages, in Node.js ----------------------------------

# CI always runs these tests: a runner without Node.js must fail there.
needs_node = pytest.mark.skipif(
    shutil.which("node") is None and not os.environ.get("CI"), reason="Node.js is not installed"
)

_HARNESS = """
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
let focused = null;
class Node {
  constructor(tag, hidden = false) {
    Object.assign(this, {tag, hidden, children: [], own: '', attributes: {}, dataset: {}, value: ''});
    this.classList = {remove: () => {}};
  }
  set textContent(text) { this.own = String(text); this.children = []; }
  get textContent() { return this.own; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.own = ''; this.children = nodes; }
  setAttribute(name, value) { this.attributes[name] = value; }
  focus() { focused = this; }
  all() { return [this, ...this.children.flatMap(child => child.all())]; }
}
const elements = Object.fromEntries(Object.entries(input.ids).map(([id, hidden]) => [id, new Node(id, hidden)]));
let later = 0;
const clock = Date.now;
Date.now = () => clock() + later;
const document = {
  visibilityState: 'visible',
  addEventListener(name, listener) { this[`on${name}`] = listener; },
  getElementById: id => { if (!elements[id]) throw new Error(`no element ${id}`); return elements[id]; },
  createElement: tag => new Node(tag),
  body: {dataset: {session: input.session}}
};
const calls = [];
const fetch = async (url, request = {}) => {
  calls.push([request.method || 'GET', url, request.body ? JSON.parse(request.body) : null]);
  const reply = input.replies.shift();
  if (!reply) throw new TypeError('Failed to fetch');
  return new Response(reply.body, {status: reply.status});
};
const buffer = new Uint8Array([1]).buffer;
let cancel = false;
const navigator = {credentials: {create: async ({publicKey}) => {
  calls.push(['create', publicKey.user.id.length, publicKey.excludeCredentials.map(key => key.id.length)]);
  if (cancel) throw new DOMException('', cancel);
  return {id: 'AQ', rawId: buffer, type: 'public-key', response: {attestationObject: buffer, clientDataJSON: buffer}};
}, get: async ({publicKey}) => {
  calls.push(['passkey', publicKey.challenge.length, publicKey.allowCredentials.map(key => key.id.length)]);
  if (cancel) throw new DOMException('', 'NotAllowedError');
  return {id: 'AQ', rawId: buffer, type: 'public-key',
    response: {authenticatorData: buffer, clientDataJSON: buffer, signature: buffer, userHandle: null}};
}}};
const writeText = async text => { calls.push(['copy', text]); };
navigator.clipboard = {writeText};
const shown = [];
const parts = ['lists', 'rename', 'confirm', 'link', 'reload'].filter(id => elements[id]);
const nodes = () => Object.values(elements).flatMap(node => node.all());
const textsOf = id => elements[id] ? elements[id].all().map(node => node.own).filter(text => text) : [];
const show = () => shown.push({
  changes: textsOf('changes'),
  note: textsOf('link-note').join(),
  state: (elements.state || elements['signin-msg']).own,
  visible: parts.filter(id => !elements[id].hidden),
  text: nodes().map(node => node.own).filter(text => text),
  labels: nodes().map(node => node.attributes['aria-label']).filter(label => label),
  focus: focused && focused.tag
});
const settle = () => new Promise(resolve => setTimeout(resolve, 20));
const names = ['document', 'navigator', 'fetch'];
new Function(...names, input.script)(document, navigator, fetch);
(async () => {
  await settle();
  show();
  for (const [action, value] of input.steps) {
    if (action === 'type') { elements['new-name'].value = value; continue; }
    if (action === 'cancel passkey') { cancel = value; continue; }
    if (action === 'wait') { later += value; continue; }
    if (action === 'clipboard') {
      // Without the permission the call fails, and some browsers have no clipboard object.
      const denied = {writeText: async () => { throw new DOMException('', 'NotAllowedError'); }};
      navigator.clipboard = {works: {writeText}, denied, missing: undefined}[value];
      continue;
    }
    const event = {preventDefault: () => {}};
    const button = () => elements[value] || nodes().find(node => node.attributes['aria-label'] === value);
    if (action === 'submit') await elements[value].onsubmit(event);
    else if (action === 'visibility') {
      document.visibilityState = value;
      await document.onvisibilitychange();
    } else if (action === 'click and return') {
      // The return comes while the action still runs.
      const acting = button().onclick(event);
      await Promise.all([document.onvisibilitychange(), acting]);
    } else if (action === 'return and click') {
      // The click comes before the reply to the load that the return started.
      const loading = document.onvisibilitychange();
      await Promise.all([button().onclick(event), loading]);
    } else {
      // The second call is a double click.
      await Promise.all([button().onclick(event), button().onclick(event)]);
    }
    show();
  }
  console.log(JSON.stringify([shown, calls]));
})();
"""


class _Ids(HTMLParser):
    def __init__(self, page: str) -> None:
        super().__init__()
        self.ids: dict[str, bool] = {}
        self.session = ""
        self.feed(page)

    def handle_starttag(self, tag, attrs) -> None:
        values = dict(attrs)
        if "id" in values:
            self.ids[values["id"]] = "hidden" in values
        self.session = values.get("data-session") or self.session


def _run(page: str, *replies, steps=()) -> tuple[list[dict], list]:
    """Return what the page shows at the start and after each step, and the calls of its script."""
    script = page.partition("<script")[2].partition(">")[2].partition("</script>")[0]
    assert script
    parsed = _Ids(page)
    data = {
        "script": script,
        "ids": parsed.ids,
        "session": parsed.session,
        "replies": [reply and {"status": reply.status_code, "body": reply.text} for reply in replies],
        "steps": steps,
    }
    result = subprocess.run(
        ["node", "-e", _HARNESS], input=json.dumps(data), capture_output=True, text=True, timeout=30, check=True
    )
    shown, calls = json.loads(result.stdout)
    return shown, calls


CONFIRM = [("click", "end-all"), ("click", "confirm-button")]


@needs_node
def test_page_renames_an_admin_and_loads_the_new_list(admins) -> None:
    store, first, second, _ = admins
    before = first.client.get(STATE)
    proposed = first.propose(name="<b>New</b>")
    applied = first.send(proposed.json())
    (start, form, confirm, end), calls = _run(
        first.client.get(PAGE).text, before, proposed, applied, first.client.get(STATE),
        steps=[("click", "Rename: first-demo"), ("type", "<b>New</b>"), ("submit", "rename"),
               ("click", "confirm-button")],
    )
    assert (start["state"], start["visible"]) == ("", ["lists", "reload"])
    for text in ("first-demo (you)", "second-demo", "first-demo (this session)", "Algorithm: ES256",
                 "Replacement recommended. The passkey continues to work."):
        assert text in start["text"]
    # An admin renames only the own identity and passkeys.
    assert [label for label in start["labels"] if label.startswith("Rename")] == [
        "Rename: first-demo", "Rename: Passkey 1"
    ]
    assert (form["visible"], form["focus"]) == (["rename"], "new-name")
    assert (confirm["visible"], confirm["focus"]) == (["confirm"], "state")
    for text in ("Change your admin name", "New name", "<b>New</b>", "Confirmed by", proposed.json()["digest"]):
        assert text in confirm["text"]
    assert (end["state"], end["visible"], end["focus"]) == ("The change is applied.", ["lists", "reload"], "state")
    assert "<b>New</b> (you)" in end["text"]
    # The log keeps the name that the actor had at the time of the change.
    assert end["changes"][:3] == ["Change your admin name", "Actor: first-demo", "Target: <b>New</b>"]
    assert "Notice: sent" in end["changes"]
    assert [call[:2] for call in calls] == [
        ["GET", STATE], ["POST", CHANGES], ["passkey", 32],
        ["POST", f"{CHANGES}/{proposed.json()['change_id']}/apply"], ["GET", STATE],
    ]
    assert calls[1][2] == {"kind": "admin.rename", "params": {"name": "<b>New</b>"}}
    assert calls[2][2] == [32]
    assert list(calls[3][2]) == ["credential"]


@needs_node
def test_page_shows_each_change_with_the_title_of_its_summary(admins) -> None:
    store, first, second, _ = admins
    # An admin can take the name of the host actor, and then make a change under it.
    assert second.send(second.propose(name="host").json()).status_code == 200
    renamed = second.propose("passkey.rename", passkey=second.reference, name="Spare").json()
    assert second.send(renamed).status_code == 200
    proposal = first.propose("passkey.rename", passkey=first.reference, name="Desk").json()
    assert first.send(proposal).status_code == 200
    # The host recovery has no confirmation on the page, so the page has no title for it.
    store.connection.execute(
        "INSERT INTO broker_identity_events (created_at, kind, actor, target) VALUES (1, 'admin.recover', 'host', ?)",
        (first.id,),
    )
    (start,), _ = _run(first.client.get(PAGE).text, first.client.get(STATE))
    changes = start["changes"]
    assert [line for line in changes if not line.startswith(("Time: ", "Notice: ", "Owner "))] == [
        "admin.recover", "Source: host", "Target: first-demo",
        proposal["summary"]["title"], "Actor: first-demo", "Target: passkey Desk",
        renamed["summary"]["title"], "Actor: host", "Target: passkey Spare",
        "Change your admin name", "Actor: second-demo", "Target: host",
    ]


@needs_node
def test_page_sends_the_identifiers_of_the_selected_row(admins) -> None:
    _, first, second, _ = admins
    before, proposed = first.client.get(STATE), first.propose("session.end-all")
    for label, body in {
        "End all sessions: second-demo": {"kind": "admin.sign-out", "params": {"admin": second.id}},
        f"End session: second-demo, {second.session[:8]}": {
            "kind": "session.end", "params": {"session": second.session}
        },
        "end-all": {"kind": "session.end-all", "params": {}},
    }.items():
        shown, calls = _run(
            first.client.get(PAGE).text, before, proposed, steps=[("click", label), ("click", "confirm-cancel")]
        )
        assert calls[1:] == [["POST", CHANGES, body]]
        assert (shown[2]["state"], shown[2]["visible"]) == ("Cancelled. Nothing changed.", ["lists", "reload"])
    _, calls = _run(
        first.client.get(PAGE).text, before, proposed,
        steps=[("click", "Rename: Passkey 1"), ("type", "Desk"), ("submit", "rename")],
    )
    assert calls[1][2] == {"kind": "passkey.rename", "params": {"passkey": first.reference, "name": "Desk"}}


@needs_node
def test_page_shows_that_the_person_is_signed_out(admins) -> None:
    _, first, *_ = admins
    page, before, proposed = first.client.get(PAGE).text, first.client.get(STATE), first.propose("session.end-all")
    applied = first.send(proposed.json())
    ended = first.client.get(STATE)
    out = "You are not signed in. Sign in at the request console."
    expected = {
        f"{out}": ([ended], []),
        f"The change is applied. {out}": ([before, proposed, applied], CONFIRM),
        f"Your session ended. Nothing changed. {out}": ([before, ended], CONFIRM[:1]),
        # The lost reply was the one of this change.
        f"The broker did not answer. The change can be applied. Check the list before you try again. {out}": (
            [before, proposed, None, ended], CONFIRM
        ),
    }
    for text, (replies, steps) in expected.items():
        last = _run(page, *replies, steps=steps)[0][-1]
        assert (last["state"], last["visible"]) == (text, [])
        assert not any("demo" in line for line in last["text"])
    assert '<a href="/">' in page


@needs_node
def test_page_explains_each_failure(admins) -> None:
    _, first, second, _ = admins
    page, before = first.client.get(PAGE).text, first.client.get(STATE)
    stale = first.propose("session.end-all")
    assert second.send(second.propose(name="Other").json()).status_code == 200
    conflict = first.send(stale.json())
    refused = first.send(stale.json())
    now = first.client.get(STATE)
    in_use = first.propose(name="Other")
    for replies, text in {
        (conflict, now): "The change is not applied, because something else changed meanwhile: another identity "
        "change was applied. Look at the new list and start again.",
        (refused, now): "The broker refused the passkey: challenge is expired or missing. Nothing changed. "
        "Start the change again.",
        (None, now): "The broker did not answer. The change can be applied. Check the list before you try again.",
    }.items():
        last = _run(page, before, stale, *replies, steps=CONFIRM)[0][-1]
        assert (last["state"], last["visible"]) == (text, ["lists", "reload"])
        assert "admin Other" not in before.text and "Target: Other" in last["text"]
    # Without a new list, the page does not show the one from before.
    shown, _ = _run(page, before, stale, None, None, now, steps=[*CONFIRM, ("click", "reload")])
    assert shown[2]["visible"] == ["reload"]
    assert shown[2]["state"].endswith("The list could not be loaded. Load it again.")
    assert shown[3]["visible"] == ["lists", "reload"]
    # A cancelled passkey keeps the change, and another attempt works.
    shown, calls = _run(
        page, before, stale, conflict, now,
        steps=[("cancel passkey", True), *CONFIRM, ("cancel passkey", False), ("click", "confirm-button")],
    )
    assert (shown[2]["state"], shown[2]["visible"]) == (
        "The passkey confirmation was cancelled, or it failed. Nothing changed. You can try again.", ["confirm"]
    )
    assert [call[0] for call in calls] == ["GET", "POST", "passkey", "passkey", "POST", "GET"]
    # A refused proposal keeps the form, so the person can correct the name.
    last = _run(
        page, before, in_use, steps=[("click", "Rename: first-demo"), ("type", "Other"), ("submit", "rename")]
    )[0][-1]
    assert (last["state"], last["visible"]) == (
        "This change is not possible: name is already in use. Nothing changed.", ["rename"]
    )
    last = _run(page, before, None, steps=CONFIRM[:1])[0][-1]
    assert (last["state"], last["visible"]) == (
        "The broker did not answer. Nothing changed. Try again.", ["lists", "reload"]
    )


@needs_node
def test_console_without_a_passkey_names_the_way_in(store) -> None:
    client = TestClient(_app(store), base_url=ORIGIN)
    recover = (
        "No passkey is active, so nobody can sign in. The bootstrap enrollment is closed. A person must recover an "
        'admin with "privilege-broker-admin recover start --admin NAME" on the broker host.'
    )
    new = _run(client.get("/").text)[0][0]["state"]
    assert new == "No passkey is enrolled yet. Complete bootstrap enrollment first."
    # The host revoked the last passkey, and the bootstrap stays closed.
    store.connection.execute("INSERT INTO broker_bootstrap_state VALUES ('consumed', 1)")
    assert _run(client.get("/").text)[0][0]["state"] == recover
    # A stored passkey without an active admin cannot sign in either.
    _add_admin(store, "demo")
    assert _run(client.get("/").text)[0][0]["state"] != recover
    store.connection.execute("UPDATE broker_admins SET removed_at = 1")
    assert store.has_passkey()
    assert _run(client.get("/").text)[0][0]["state"] == recover

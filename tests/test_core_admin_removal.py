"""A revocation and a removal take effect at once, and never leave the broker without an admin."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

import pytest
from test_core_admin_changes import (
    _apply,
    _confirm,
    _refused,
    _session,
    _state,
    _verify_evidence,
    admins,  # noqa: F401
)
from test_core_admins import TABLES, _add_admin, _create, _events, _start, broker, enrolled  # noqa: F401
from test_operator_ui import PVE_REQ
from test_pve_webauthn import ORIGIN

from privilege_broker.core.admins import propose_change, revision
from privilege_broker.core.canonical import b64encode
from privilege_broker.core.ceremony import CeremonyError
from privilege_broker.core.codes import Code

LAST_PASSKEY = "the last passkey of an admin cannot be revoked"
LAST_ADMIN = "the last admin with a passkey cannot be removed"
NOT_ACTIVE = "session is not active"


def _propose(store, session, kind, /, **params):
    return propose_change(store, session.id, kind, params, origin=ORIGIN)


def _reference(store, authenticator) -> str:
    return store.get_passkey(b64encode(authenticator.credential_id)).reference


def _signed_in(store) -> list[str]:
    return [row[0] for row in store.connection.execute("SELECT session_id FROM broker_operator_sessions")]


def _active(store) -> set[str]:
    return {key.operator for key in store.list_passkeys()}


@pytest.fixture
def spare(admins):  # noqa: F811
    """A second passkey of the first admin."""
    return _add_admin(admins[0], "operator-demo")


# -- Revocation of a passkey -----------------------------------------------


def test_revoked_passkey_keeps_its_record_and_loses_its_sessions(admins, spare) -> None:  # noqa: F811
    store, first, second = admins
    _apply(store, first, _propose(store, first, "admin.rename", name="First"))
    reference = _reference(store, first.authenticator)
    open_change = _propose(store, first, "admin.rename", name="Later")
    assert _apply(store, second, _propose(store, second, "passkey.revoke", passkey=reference)) == 3

    credential_id = b64encode(first.authenticator.credential_id)
    assert store.get_passkey(credential_id) is None
    rows = store.connection.execute("SELECT credential_id FROM broker_passkeys").fetchall()
    assert credential_id not in {row[0] for row in rows}
    record = store.connection.execute(
        "SELECT * FROM broker_passkey_records WHERE credential_id = ?", (credential_id,)
    ).fetchone()
    assert (record["revoked_by"], record["revoked_at"] > 0) == (second.admin_id, True)
    # The evidence of the earlier change can still be verified.
    _verify_evidence(store, 2)
    _verify_evidence(store, 3)
    assert _signed_in(store) == [second.id]
    assert store.connection.execute("SELECT COUNT(*) FROM broker_identity_pending").fetchone()[0] == 0
    _refused(store, first, open_change, NOT_ACTIVE, code=Code.AUTHENTICATION_REQUIRED)
    with pytest.raises(CeremonyError, match=NOT_ACTIVE):
        _propose(store, first, "admin.rename", name="Later")
    assert len(_events(store, "passkey_revoked")) == 1
    with pytest.raises(CeremonyError, match="passkey is not active"):
        _propose(store, second, "passkey.revoke", passkey=reference)


def test_passkey_cannot_confirm_its_own_revocation(admins, spare) -> None:  # noqa: F811
    store, first, _ = admins
    own = _reference(store, first.authenticator)
    proposal = _propose(store, first, "passkey.revoke", passkey=own)
    # The options do not list it, and the broker also refuses it when it is sent.
    assert [key.reference for key in proposal.passkeys] == [_reference(store, spare)]
    _refused(store, first, proposal, "another passkey must confirm")

    proposal = _propose(store, first, "passkey.revoke", passkey=own)
    first.authenticator = spare
    assert _apply(store, first, proposal) == 2
    assert _signed_in(store) != [] and first.id not in _signed_in(store)


@pytest.mark.parametrize("actor", ["owner", "other"])
def test_last_passkey_of_an_admin_cannot_be_revoked(admins, actor) -> None:  # noqa: F811
    store, first, second = admins
    before, reference = _state(store), _reference(store, first.authenticator)
    with pytest.raises(CeremonyError, match=LAST_PASSKEY):
        _propose(store, first if actor == "owner" else second, "passkey.revoke", passkey=reference)
    assert _state(store) == before


def test_last_passkey_is_checked_again_when_the_change_is_applied(admins, spare) -> None:  # noqa: F811
    store, first, second = admins
    proposal = _propose(store, second, "passkey.revoke", passkey=_reference(store, first.authenticator))
    # The host command revokes the other one meanwhile, without an event.
    store.connection.execute("DELETE FROM broker_passkeys WHERE credential_id = ?", (b64encode(spare.credential_id),))
    _refused(store, second, proposal, LAST_PASSKEY, code=Code.REQUEST_STATE_CONFLICT)


def test_admin_without_a_passkey_does_not_stop_another_change(admins) -> None:  # noqa: F811
    store, first, second = admins
    store.connection.execute("DELETE FROM broker_passkeys WHERE operator = 'operator-demo'")
    assert _apply(store, second, _propose(store, second, "admin.rename", name="Second")) == 2
    # The only admin with a passkey cannot go, although another active admin remains.
    with pytest.raises(CeremonyError, match=LAST_ADMIN):
        _propose(store, second, "admin.remove", admin=second.admin_id)
    assert _apply(store, second, _propose(store, second, "admin.remove", admin=first.admin_id)) == 3


# -- Removal of an admin ---------------------------------------------------


@pytest.mark.parametrize("own", [False, True], ids=["another", "own"])
def test_removed_admin_loses_all_passkeys_and_sessions(admins, spare, own) -> None:  # noqa: F811
    store, first, second = admins
    # An earlier release opened this session. It does not name its passkey.
    store.connection.execute(
        "INSERT INTO broker_operator_sessions (token_hash, operator, created_at, expires_at) VALUES ('x', 'y', 1, 2)"
    )
    actor = first if own else second
    assert _apply(store, actor, _propose(store, actor, "admin.remove", admin=first.admin_id)) == 2
    assert _active(store) == {"second-demo"}
    assert _signed_in(store) == [second.id]
    records = store.connection.execute(
        "SELECT revoked_by FROM broker_passkey_records WHERE admin_id = ?", (first.admin_id,)
    ).fetchall()
    assert [row[0] for row in records] == [actor.admin_id] * 2
    rows = store.connection.execute("SELECT operator FROM broker_passkeys").fetchall()
    assert [row[0] for row in rows] == ["second-demo"]
    _verify_evidence(store, 2)
    for kind in ("admin.remove", "admin.sign-out"):
        with pytest.raises(CeremonyError, match="admin is not active"):
            _propose(store, second, kind, admin=first.admin_id)
    with pytest.raises(CeremonyError, match=LAST_ADMIN):
        _propose(store, second, "admin.remove", admin=second.admin_id)


def test_two_admins_that_remove_each_other_from_two_processes(admins, tmp_path) -> None:  # noqa: F811
    store, first, second = admins
    pairs = ((first, second), (second, first))
    proposals = [_propose(store, actor, "admin.remove", admin=target.admin_id) for actor, target in pairs]
    credentials = [_confirm(actor, proposal) for (actor, _), proposal in zip(pairs, proposals, strict=True)]
    start = Barrier(2)

    def remove(position: int) -> str:
        with closing(_start(tmp_path / "broker.sqlite3")[0]) as process:
            start.wait()
            try:
                _apply(process, pairs[position][0], proposals[position], credentials[position])
            except CeremonyError as exc:
                return str(exc)
            return "applied"

    with ThreadPoolExecutor(2) as pool:
        results = sorted(pool.map(remove, range(2)))
    assert results == ["applied", "operator session is not active"]
    assert (revision(store), len(_active(store)), len(_events(store, "admin_removed"))) == (2, 1, 1)


@pytest.mark.parametrize("provider", TABLES)
def test_approval_before_the_removal_stays_usable(admins, enrolled, provider) -> None:  # noqa: F811
    """This is the present behaviour: the broker can deny or cancel only a pending request."""
    store, first, second = admins
    client = enrolled[1]
    request_id, url, headers = _create(client, provider)
    challenge = client.get(f"{url}/options", headers=headers).json()["challenge"]
    first.count += 1
    credential = first.authenticator.credential(challenge, count=first.count)
    assert client.post(url, json={"credential": credential}, headers=headers).status_code == 200
    _apply(store, second, _propose(store, second, "admin.remove", admin=first.admin_id))
    row = store.connection.execute(
        f"SELECT status, approved_admin_id FROM {TABLES[provider]} WHERE request_id = ?", (request_id,)
    ).fetchone()
    assert tuple(row) == ("approved", first.admin_id)
    if provider == "pve":
        assert client.get(f"/v1/broker/requests/{request_id}/lease", headers=PVE_REQ).status_code == 200


# -- Sessions --------------------------------------------------------------


@pytest.mark.parametrize("kind", ["session.end", "admin.sign-out", "session.end-all"])
def test_ended_session_cannot_propose_or_apply(admins, enrolled, kind) -> None:  # noqa: F811
    store, first, second = admins
    again = _session(store, enrolled[1], _add_admin(store, "third-demo"))
    params = {"session.end": {"session": first.id}, "admin.sign-out": {"admin": first.admin_id}}.get(kind, {})
    open_change = _propose(store, first, "admin.rename", name="Later")
    _apply(store, second, _propose(store, second, kind, **params))
    assert set(_signed_in(store)) == (set() if kind == "session.end-all" else {second.id, again.id})
    _refused(store, first, open_change, NOT_ACTIVE, code=Code.AUTHENTICATION_REQUIRED)
    with pytest.raises(CeremonyError, match=NOT_ACTIVE):
        _propose(store, first, "admin.rename", name="Later")
    # The passkeys do not change.
    assert _active(store) == {"operator-demo", "second-demo", "third-demo"}
    query = "SELECT target, document FROM broker_identity_events ORDER BY sequence DESC"
    target = store.connection.execute(query).fetchone()
    assert target["target"] == next(iter(params.values()), "all")
    assert json.loads(target["document"])["params"] == params


def test_unknown_session_is_refused(admins) -> None:  # noqa: F811
    store, first, _ = admins
    with pytest.raises(CeremonyError, match="session does not exist"):
        _propose(store, first, "session.end", session="unknown")

"""The read lane: decision, reply caps, credential check and audit log."""

from __future__ import annotations

import errno
import json
import os
import stat
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from privilege_broker.core.text import visible_multiline_text, visible_text
from privilege_broker.pve import read_audit
from privilege_broker.pve.common import CT_READ_ACTIONS, Policy, load_policy
from privilege_broker.pve.read_audit import ReadAudit, ReadOutcome
from privilege_broker.pve.read_envelope import build_envelope
from privilege_broker.pve.read_policy import METADATA_ACTIONS, ReadError, ReadRequest, authorize_read

EXAMPLES = Path(__file__).parents[1] / "examples"
V3 = load_policy(EXAMPLES / "pve-policy-v3.json")
V2 = load_policy(EXAMPLES / "pve-policy.json")
NODE = "pve-a.example.test"
LOGS = ReadRequest("ct.logs", "ct", 7001)
APP_STATUS = ReadRequest("backup.app_status", "ct", 7001)
GUESTS = ReadRequest("guest.list", "node", NODE)


def _build(data, request=LOGS, policy=V3):
    return build_envelope(policy, request, node=NODE, observed_at=1798625110, data=data)


def _omitted(envelope):
    return envelope["truncated"], envelope["omitted_bytes"], envelope["omitted_lines"]


def _code(call, *args, **kwargs):
    with pytest.raises(ReadError) as caught:
        call(*args, **kwargs)
    assert str(caught.value) == caught.value.code
    return caught.value.code


@pytest.mark.parametrize("text", ["a\x1b[1mb\r", "a\u202eb\u2066", "a\u200b\ufeffb", "a\u00a0\u3164b", "⟦ż⟧"])
def test_multiline_text_differs_from_visible_text_only_for_line_feed_and_tab(text) -> None:
    assert visible_multiline_text(f"{text}\n\t{text}") == f"{visible_text(text)}\n\t{visible_text(text)}"
    assert visible_text("\n\t") == "⟦U+000A⟧⟦U+0009⟧"


# Decision


@pytest.mark.parametrize("policy", [V2, V3], ids=["v2", "v3"])
def test_metadata_needs_no_grant_but_a_permitted_target(policy) -> None:
    for action, kinds in METADATA_ACTIONS.items():
        for kind in ("node", "ct", "vm", "host_unit"):
            request = ReadRequest(action, kind, NODE if kind in ("node", "host_unit") else 7500)
            assert request.risk_tier == "R0"
            if kind in kinds:
                authorize_read(policy, request)
            else:
                assert _code(authorize_read, policy, request) == "PVE_READ_REFUSED"


def test_diagnostics_need_a_version_3_grant() -> None:
    requests = [ReadRequest(action, "ct", 7001) for action in sorted(CT_READ_ACTIONS)]
    requests.append(ReadRequest("host.logs", "host_unit", "pveproxy.service"))
    for request in requests:
        assert request.risk_tier == "R1"
        authorize_read(V3, request)
        assert _code(authorize_read, V2, request) == "PVE_READ_REFUSED"
        # Not possible from a file: the version decides, also if the object has grants.
        assert _code(authorize_read, replace(V3, version=2), request) == "PVE_READ_REFUSED"


@pytest.mark.parametrize(
    ("action", "kind", "target", "tier"),
    [
        ("ct.logs", "ct", 7002, "R1"),
        ("ct.logs", "vm", 7001, "R1"),
        ("ct.logs", "ct", "7001", "R1"),
        ("host.logs", "host_unit", "other.service", "R1"),
        ("host.logs", "host_unit", "sshd.service", "R1"),
        ("host.logs", "node", "pveproxy.service", "R1"),
        ("ct.logs", "ct", True, "R1"),
        ("ct.logs", "ct", 0, "R1"),
        ("guest.status", "ct", 7099, "R0"),
        ("guest.status", "vm", 8099, "R0"),
        ("guest.status", "ct", 0, "R0"),
        ("node.status", "node", "a/../b", "R0"),
        ("node.status", "node", f"{NODE}\n", "R0"),
        ("ct.environment", "ct", 7001, "R2"),
        ("ct.start", "ct", 7001, "R2"),
        ("ct.exec", "ct", 7001, "R3"),
        ("ct.pull", "ct", 7001, "R3"),
        ("access.read", "ct", 7001, "R3"),
    ],
)
def test_refusal_in_each_tier(action, kind, target, tier) -> None:
    request = ReadRequest(action, kind, target)
    assert request.risk_tier == tier
    assert _code(authorize_read, V3, request) == "PVE_READ_REFUSED"
    assert _code(_build, "text", request) == "PVE_READ_REFUSED"


def test_a_policy_object_cannot_grant_an_excluded_or_unknown_read() -> None:
    policy = Policy({}, 7, version=3, read_grants_ct={"ct.exec": frozenset({7001}), "ct.file": frozenset({7001})})
    for action in ("ct.exec", "ct.file"):
        assert _code(authorize_read, policy, ReadRequest(action, "ct", 7001)) == "PVE_READ_REFUSED"
    units = ("sshd.service", "SSHD.service", "sshd@1.service", "systemd-logind.service")
    policy = Policy({}, 7, version=3, host_units=frozenset({*units, "pveproxy.service"}))
    authorize_read(policy, ReadRequest("host.logs", "host_unit", "pveproxy.service"))
    for unit in units:
        assert _code(authorize_read, policy, ReadRequest("host.logs", "host_unit", unit)) == "PVE_READ_REFUSED"


def test_a_denied_target_looks_like_a_target_without_a_grant() -> None:
    denied = [ReadRequest(action, "ct", 7099) for action in sorted(CT_READ_ACTIONS)]
    errors = set()
    for request in [*denied, ReadRequest("ct.logs", "ct", 7002), ReadRequest("ct.logs", "ct", 7500)]:
        with pytest.raises(ReadError) as caught:
            authorize_read(V3, request)
        errors.add((type(caught.value), caught.value.args, *vars(caught.value).items()))
    assert len(errors) == 1


@pytest.mark.parametrize(
    ("request_", "member"),
    [
        (ReadRequest([], "ct", 7001), "action"),
        (ReadRequest(5, "ct", 7001), "action"),
        (ReadRequest("ct.logs", {"a": "x" * 5000}, 7001), "target_kind"),
        (ReadRequest("ct.logs", "ct", ["x" * 5000]), "target_id"),
        (ReadRequest("ct.logs", "ct", 7001.0), "target_id"),
        (ReadRequest("ct.logs", "ct", None), "target_id"),
        (ReadRequest("ct.logs", "ct", True), "target_id"),
        (ReadRequest("ct.logs", "ct", 10**5000), "target_id"),
    ],
)
def test_a_member_with_a_wrong_type_is_refused_and_recorded(tmp_path, request_, member) -> None:
    assert _code(authorize_read, V3, request_) == "PVE_READ_REFUSED"
    _record(tmp_path / "read.jsonl", request_, outcome=ReadOutcome.REFUSED)
    line = (tmp_path / "read.jsonl").read_text(encoding="ascii")
    assert len(line) < 300 and json.loads(line)[member] == ""


# Reply


def test_the_reply_has_exactly_the_members_of_the_contract() -> None:
    assert _build("one\n\ttwo\n") == {
        "schema": "pve-read.v1", "action": "ct.logs", "target_kind": "ct", "target_id": 7001,
        "node": NODE, "observed_at": 1798625110, "risk_tier": "R1", "truncated": False,
        "omitted_bytes": 0, "omitted_lines": 0, "untrusted_output": True, "data": {"text": "one\n\ttwo\n"},
    }  # fmt: skip


def test_line_cap() -> None:
    assert _omitted(_build("x\n" * 500)) == (False, 0, 0)
    envelope = _build("x\n" * 501)
    assert _omitted(envelope) == (True, 2, 1)
    assert envelope["data"]["text"] == "x\n" * 500


def test_character_cap_cuts_one_line_and_keeps_the_next() -> None:
    assert _omitted(_build("é" * 2000 + "\nnext")) == (False, 0, 0)
    envelope = _build("é" * 2001 + "\nnext")
    assert _omitted(envelope) == (True, 2, 0)
    assert envelope["data"]["text"] == "é" * 2000 + "\nnext"


@pytest.mark.parametrize(("request_", "limit"), [(LOGS, 65536), (APP_STATUS, 1024)], ids=["diagnostic", "app-status"])
def test_byte_cap_of_text(request_, limit) -> None:
    text = ("x" * 1023 + "\n") * (limit // 1024)
    assert _omitted(_build(text, request_)) == (False, 0, 0)
    assert _omitted(_build(text + "y", request_)) == (True, 1, 1)
    # The two bytes of the last character do not fit in the one byte that is left.
    envelope = _build(text[:-1] + "é\nend", request_)
    assert envelope["data"]["text"] == text[:-1]
    assert _omitted(envelope) == (True, 6, 1)


def test_a_marker_counts_with_its_visible_length_and_is_not_cut() -> None:
    marker = "⟦U+202E⟧"
    envelope = _build("x" * 1992 + "\u202e")
    assert (envelope["data"]["text"], _omitted(envelope)) == ("x" * 1992 + marker, (False, 0, 0))
    envelope = _build("x" * 1993 + "\u202e")
    assert (envelope["data"]["text"], _omitted(envelope)) == ("x" * 1993, (True, 3, 0))


def test_hidden_characters_and_too_many_lines_together() -> None:
    envelope = _build("\u202e\u200b\x1b[31m\ud800\r\n" * 750)
    assert envelope["data"]["text"] == "⟦U+202E⟧⟦U+200B⟧⟦U+001B⟧[31m⟦U+D800⟧⟦U+000D⟧\n" * 500
    assert _omitted(envelope) == (True, 250 * 16, 250)
    json.dumps(envelope, ensure_ascii=False).encode("utf-8")


def _inventory(size: int) -> dict:
    """Data with the exact size *size* in compact JSON."""
    rows = [["x" * 997] * (size // 1000 - 1)]
    used = len(json.dumps(rows, separators=(",", ":")))
    rows[0].append("y" * (size - used - len('{"v":}') - 3))
    data = {"v": rows}
    assert len(json.dumps(data, separators=(",", ":"))) == size
    return data


@pytest.mark.parametrize(
    ("request_", "limit"), [(GUESTS, 262144), (ReadRequest("ct.service_status", "ct", 7001), 65536)]
)
def test_structured_data_above_the_byte_cap_is_refused(request_, limit) -> None:
    assert _omitted(_build(_inventory(limit), request_)) == (False, 0, 0)
    assert _code(_build, _inventory(limit + 1), request_) == "PVE_READ_TRUNCATED"


def test_structured_text_is_one_visible_line_with_a_cap() -> None:
    data = {"a\u200b": ["b\n", ("c\u202e",), 1, None, True]}
    assert _build(data, GUESTS)["data"] == {"a⟦U+200B⟧": ["b⟦U+000A⟧", ["c⟦U+202E⟧"], 1, None, True]}
    _build({"name": "x" * 2000}, GUESTS)
    assert _code(_build, {"name": "x" * 2001}, GUESTS) == "PVE_READ_TRUNCATED"


def test_a_policy_makes_a_cap_smaller_but_never_larger() -> None:
    names = ("max_read_lines", "max_read_line_chars", "max_diagnostic_bytes", "max_inventory_bytes")
    small, large = (replace(V3, limits=dict.fromkeys(names, value)) for value in (3, 10**9))
    assert _build("abcd\n", policy=small)["data"]["text"] == "abc"
    assert _build("\n\n\n\n", policy=small)["omitted_lines"] == 1
    assert _code(_build, {"a": 1}, GUESTS, small) == "PVE_READ_TRUNCATED"
    assert _omitted(_build("x\n" * 501, policy=large)) == (True, 2, 1)
    assert _omitted(_build("x" * 2001, policy=large)) == (True, 1, 0)
    assert _omitted(_build("x" * 1025, APP_STATUS, large)) == (True, 1, 0)
    assert _code(_build, _inventory(262145), GUESTS, large) == "PVE_READ_TRUNCATED"


@pytest.mark.parametrize("name", ["max_read_lines", "max_read_line_chars", "max_diagnostic_bytes"])
def test_a_negative_limit_of_a_policy_object_does_not_remove_a_cap(name) -> None:
    negative, zero = (_build("ab\ncd\n", policy=replace(V3, limits={name: value})) for value in (-1, 0))
    assert negative == zero
    assert zero["truncated"] and not zero["data"]["text"].strip()


@pytest.mark.parametrize("kind", ["nan", "infinity", "bytes", "deep"])
def test_data_without_a_json_form_is_unavailable(kind) -> None:
    value = {"nan": float("nan"), "infinity": float("inf"), "bytes": b"x", "deep": []}[kind]
    for _ in range(100_000 if kind == "deep" else 0):
        value = [value]
    with pytest.raises(ReadError) as caught:
        _build({"v": value}, GUESTS)
    assert (caught.value.code, caught.value.__cause__) == ("PVE_READ_UNAVAILABLE", None)
    assert caught.value.__suppress_context__


# Credential check. The samples are joined here, so that no scanner finds a credential in this file.

_HEADER = "ey" + "J" + "a" * 20
_LONG_HEADER = "ey" + "J" + "a" * 1100
_JWT = ".".join((_HEADER, "ey" + "J" + "b" * 20, "c" * 20))


@pytest.mark.parametrize(
    ("blocked", "near_miss"),
    [
        ("-----BEGIN " + "PRIVATE KEY-----", "-----BEGIN " + "PUBLIC KEY-----"),
        ("-----BEGIN OPENSSH " + "PRIVATE KEY-----", "-----BEGIN CERTIFICATE-----"),
        ("sent Bearer " + "a1" * 8, "the bearer authentication failed"),
        (_JWT, _HEADER),
        # A header with white space after its brace, and then also such a payload.
        (".".join(("ey" + "A" + "a" * 20, "ey" + "J" + "b" * 20, "c" * 20)), "a.ey" + "J" + "b" * 20),
        (".".join(("ew" + "o" + "a" * 20, "ew" + "o" + "b" * 20, "c" * 20)), "www.framework-service.example"),
        (f"{_HEADER}.ey" + "J" + "b" * 1200 + "." + "c" * 43, f"{_HEADER}." + "b" * 1200),
        (f"{_LONG_HEADER}." + "b" * 20 + "." + "c" * 43, f"{_LONG_HEADER}." + "b" * 20),
        (f"{_HEADER}.ey" + "J" + "b" * 20, "a" * 20 + ".ey" + "J" + "b" * 20),
        ("ghp" + "_" + "a" * 20, "ghp" + "_" + "a" * 19),
        ("github" + "_pat_" + "a" * 20, "github" + "_pat_short"),
        ("glpat" + "-" + "a" * 16, "glpat" + "-short"),
        ("xoxb" + "-" + "1" * 10, "xoxb" + "-1"),
        ("AKIA" + "A" * 16, "AKIA" + "A" * 15),
        ("AIza" + "a" * 35, "AIza" + "a" * 34),
        ("npm" + "_" + "a" * 20, "npm" + "_install_finished_now"),
        ("hvs" + "." + "a" * 20, "hvs" + ".short"),
        ("sk" + "-ant-" + "a" * 16, "vm-7001-disk" + "-" + "a" * 24),
        ("sk" + "_live_" + "a" * 16, "sk" + "_live_short"),
        ("AGE-SECRET-KEY" + "-1" + "A" * 20, "AGE-SECRET-KEY" + "-1"),
        ("Author" + "ization: Basic eA==", "authorization failed: user unknown"),
        ("Set-Coo" + "kie: a=b", "cookie: "),
        ("APP_PASS" + "WORD=x", "APP_PASS" + "WORD_FILE=/run/x"),
        ('{"api_' + 'key": "x"}', '{"api_' + 'key"}'),
        ('{"pass' + 'word":"\\u0068unter2"}', '{"pass' + 'word","user":"\\u0068unter2"}'),
        ('{"pass' + 'word":"\\"hunter2"}', '{\\"pass' + 'word\\"}'),
        ("DB_PA" + "SS=hunter2", "DB_PA" + "SS_FILE=/run/x"),
        ("MYSQL_P" + "WD=hunter2", "P" + "WD=/srv OLDP" + "WD=/"),
        ("SECRET_KEY" + "_BASE=abcdef", "SECRET_KEY" + "_BASE_FILE=/run/x"),
        ("PVEAPITo" + "ken=a@pve!b=c", "max_tokens=500"),
        ("AWS_SECRET_ACCESS_" + "KEY = x", "the secret " + "key is missing"),
        ("PVEAuthCoo" + "kie=abc", "PVEAuthCoo" + "kie"),
        ("proxyAuthor" + "ization: abc", "proxyAuthor" + "ization failed"),
        ("postgres://app:" + "hunter2@db.example.test/x", "http://db.example.test:8080/@scope/x"),
        ("redis://:" + "hunter2@192.0.2.7", "ssh://app@192.0.2.7:22 a@b"),
        ("SSHP" + "ASS=x", "SSHP" + "ASS_FILE=/run/x"),
        ("APP_" + "KEY=x", "the app " + "key is missing"),
        ("Preshared" + "Key = x", "Preshared" + "KeyFile = /run/x"),
        ("preshared " + "key: x", "no preshared " + "key"),
        ("DB_PASS" + "WORD_1=x", "DB_PASS" + "WORD_1_FILE=/run/x"),
        ("pass" + "word2: x", "pass" + "word 2 of 3"),
        ("PASS" + "WORD+=x", "PASS" + "WORD+x"),
        ("$c['pass" + "word'] = 'x'", "$c['pass" + "word']"),
    ],
)
def test_each_class_of_credential_blocks_the_complete_reply(blocked, near_miss) -> None:
    for sample in (blocked, f"line\n{blocked}\nline", f"\x1b[31m{blocked}\x1b[0m", f"a\r{blocked}"):
        assert _code(_build, sample) == "PVE_READ_SENSITIVE_BLOCKED"
        assert _code(_build, {"rows": [{"v": sample}]}, GUESTS) == "PVE_READ_SENSITIVE_BLOCKED"
    assert _build(near_miss)["data"]["text"] == near_miss
    _build({"rows": [{"v": near_miss}]}, GUESTS)


def test_a_credential_that_is_hidden_cut_or_in_a_member_name_blocks_the_reply() -> None:
    name = "pass" + "word"
    samples = [
        "pass\u200bword=x",
        f"{name}\u00a0= x",
        f'{name}=" x"',
        f"{name}: ' x'",
        f'{{"{name}": " x"}}',
        json.dumps(json.dumps({name: " x"})),
        f'{name}=""x',
        f"{name}=''x",
        f"{name}=\\ x",
        f"{name}=$'x'",
        f'{name}="""x"""',
        f"{name}\x1b(B\x1b[m=x",
        "tag\x1b[31m" + "gh" + "p_" + "a1" * 12,
        "x\n" * 500 + f"{name}=x",
        "x" * 2000 + f" {name}=x",
        {name: "x"},
        {name: '"'},
        f'{name}="",x',
        f'{{"{name}":\n  "x"}}',
        {f"{name}\n": "x"},
        {name: {"value": "x"}},
        {name: [[{"value": "x"}]]},
        {"\u202e" + _JWT: None},
    ]
    for sample in samples:
        assert _code(_build, sample) == "PVE_READ_SENSITIVE_BLOCKED"
    for empty in (None, "", {}, []):
        _build({name: empty, "user": {"value": "x"}})
    _build(f"user\x1b(B\x1b[m=x\nEnter {name}:\nnext")
    _build({"v": f"Enter {name}:\nnext"})


@pytest.mark.parametrize("escape", [r"\n", r"\r\n", r"\t", r"\x20", r"\x1b[0m", r"\u0020", r"\\n"])
def test_an_escape_before_a_credential_does_not_hide_it(escape) -> None:
    headers = ("Author" + "ization: Basic eA==", "Coo" + "kie: a=b")
    for sample in ("gh" + "p_" + "a" * 20, "AKIA" + "A" * 16, _JWT, *headers):
        assert _code(_build, f"send: b'GET / HTTP/1.1{escape}{sample}'") == "PVE_READ_SENSITIVE_BLOCKED"
        assert _code(_build, {"v": f"a{escape}{sample}"}, GUESTS) == "PVE_READ_SENSITIVE_BLOCKED"
    text = f"a{escape}next"
    assert _build(text)["data"]["text"] == text


def test_the_credential_check_is_fast_for_hostile_text() -> None:
    start = time.process_time()
    units = (
        "eyJ", "eyJ.", "a.eyJ", "ewo.", "ewo",
        "sk-", "bearer ", "-----BEGIN ", "token ", '"token" ', "\\", "\x1b[", "\x1b(",
        "://", "://a:", "a:", "token1", "token]", r"\n", r"\x1b[",
    )
    for unit in units:
        _build(unit * (262144 // len(unit)))
    # A long name with many items, also below more lists. The name itself is above the character cap.
    for items in ([0] * 24000, [[[0]]] * 10000, [{"a": 0}] * 8000):
        assert _code(_build, {"k" * 16000: items}, GUESTS) == "PVE_READ_TRUNCATED"
    # The linear check needs a few seconds. A quadratic check needs more than a minute.
    assert time.process_time() - start < 30


# Audit log


def _record(path, request=LOGS, **changes):
    values = {
        "timestamp": 1798625110, "requester": "agent.example.test", "outcome": ReadOutcome.COMPLETED,
        "duration_ms": 12, **changes,
    }  # fmt: skip
    ReadAudit(path).record(request, **values)


def test_audit_records_have_exactly_the_fields_of_the_contract(tmp_path) -> None:
    path = tmp_path / "read.jsonl"
    _record(path, truncated=True, omitted_bytes=5)
    _record(path, ReadRequest("ct.exec\n", "ct\u202e", "x" * 5000), outcome=ReadOutcome.REFUSED)
    first, second = map(json.loads, path.read_text(encoding="ascii").splitlines())
    assert first == {
        "timestamp": 1798625110, "requester": "agent.example.test", "action": "ct.logs", "target_kind": "ct",
        "target_id": 7001, "risk_tier": "R1", "outcome": "completed", "truncated": True, "omitted_bytes": 5,
        "duration_ms": 12,
    }  # fmt: skip
    assert set(second) == set(first)
    assert (second["action"], second["target_kind"]) == ("ct.exec⟦U+000A⟧", "ct⟦U+202E⟧")
    assert (second["target_id"], second["outcome"]) == ("x" * 256, "refused")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_audit_refuses_a_file_that_is_not_private_and_regular(tmp_path, monkeypatch) -> None:
    # Another user can open such a file and hold its lock, so the refusal must not wait for the lock.
    monkeypatch.setattr(read_audit.fcntl, "flock", lambda *_: pytest.fail("a lock before the check of the file"))
    wide, link, pipe = tmp_path / "wide", tmp_path / "link", tmp_path / "pipe"
    wide.touch()
    wide.chmod(0o640)
    link.symlink_to(tmp_path / "target")
    os.mkfifo(pipe, 0o600)
    for path in (wide, link, pipe, tmp_path, tmp_path / "missing" / "read.jsonl"):
        assert _code(_record, path) == "PVE_READ_UNAVAILABLE"
    assert wide.read_bytes() == b"" and not (tmp_path / "target").exists()


@pytest.mark.parametrize("failure", ["write", "short", "fsync"])
def test_a_failed_write_refuses_the_read_and_does_not_damage_the_next_record(tmp_path, monkeypatch, failure) -> None:
    path = tmp_path / "read.jsonl"
    _record(path)
    write = os.write

    def fail(*args):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        if failure == "short":
            patch.setattr(read_audit.os, "write", lambda descriptor, line: write(descriptor, line[:10]))
        else:
            patch.setattr(read_audit.os, failure, fail)
        assert _code(_record, path) == "PVE_READ_UNAVAILABLE"
    _record(path, duration_ms=99)
    lines = path.read_text(encoding="ascii").splitlines()
    assert json.loads(lines[0])["duration_ms"] == 12 and json.loads(lines[-1])["duration_ms"] == 99
    assert len(lines) == (2 if failure == "write" else 3)


_OTHER_PROCESS = """
import os, sys
from pathlib import Path
from privilege_broker.pve import read_audit
from privilege_broker.pve.read_policy import ReadRequest

if sys.argv[2] == "short":
    write = os.write
    os.write = lambda descriptor, line: write(descriptor, line[:10])
print("ready", flush=True)
read_audit.ReadAudit(Path(sys.argv[1])).record(
    ReadRequest("ct.logs", "ct", 7001), timestamp=1, requester="other", duration_ms=1,
    outcome=read_audit.ReadOutcome.COMPLETED,
)
"""


@pytest.mark.parametrize("other", ["complete", "short"])
def test_two_processes_do_not_write_at_the_same_time(tmp_path, monkeypatch, other) -> None:
    path = tmp_path / "read.jsonl"
    _record(path)
    if other == "complete":
        # Both processes would repair this line, and the second repair would add an empty line.
        with path.open("ab") as file:
            file.write(b"damaged")
    pread, processes = os.pread, []

    def read_while_the_other_process_records(*args):
        last = pread(*args)
        process = subprocess.Popen(
            [sys.executable, "-c", _OTHER_PROCESS, str(path), other],
            cwd=Path(__file__).parents[1], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )  # fmt: skip
        processes.append(process)
        assert process.stdout.readline() == b"ready\n"
        # Without the lock, the other process completes here.
        with pytest.raises(subprocess.TimeoutExpired):
            process.wait(timeout=1)
        return last

    try:
        with monkeypatch.context() as patch:
            patch.setattr(read_audit.os, "pread", read_while_the_other_process_records)
            _record(path, duration_ms=99)
        assert processes[0].wait(timeout=20) == (other == "short")
    finally:
        for process in processes:
            process.kill()
            process.communicate()
    lines = path.read_text(encoding="ascii").splitlines()
    complete = [json.loads(line)["duration_ms"] for line in lines if line.endswith("}")]
    assert (complete, len(lines)) == (([12, 99, 1], 4) if other == "complete" else ([12, 99], 3))


def test_the_name_of_a_new_file_is_durable_before_its_first_record(tmp_path, monkeypatch) -> None:
    path = tmp_path / "read.jsonl"
    sync, results = os.fsync, [OSError(errno.EIO, "synthetic"), None]

    def sync_directory_once(descriptor: int) -> None:
        if stat.S_ISDIR(os.fstat(descriptor).st_mode) and (failure := results.pop(0)):
            raise failure
        sync(descriptor)

    monkeypatch.setattr(os, "fsync", sync_directory_once)
    assert _code(_record, path) == "PVE_READ_UNAVAILABLE"
    assert path.read_bytes() == b""
    # The next record tries again, and a later one does not need it.
    _record(path)
    _record(path)
    assert (results, len(path.read_text().splitlines())) == ([], 2)

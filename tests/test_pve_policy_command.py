"""The command ``privilege-broker-pve-policy`` compares two policy files."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from privilege_broker.pve.common import Policy
from privilege_broker.pve.policy_command import compare, main

ROOT = Path(__file__).parents[1]
HEAD = "compared files only; this does not prove what a node has loaded"
SAME = [HEAD, "mutation grants: same", "read grants: same"]


def _v3() -> dict:
    return json.loads((ROOT / "examples/pve-policy-v3.json").read_text(encoding="utf-8"))


def _file(tmp_path: Path, name: str, document: object) -> str:
    path = tmp_path / name
    path.write_text(document if isinstance(document, str) else json.dumps(document), encoding="utf-8")
    return str(path)


def _compare(tmp_path: Path, capsys, broker: object, dispatcher: object) -> tuple[int, list[str]]:
    status = main(["compare", _file(tmp_path, "a.json", broker), _file(tmp_path, "b.json", dispatcher)])
    output = capsys.readouterr()
    assert output.err == ""
    return status, output.out.splitlines()


def test_order_and_repeated_ids_do_not_matter_and_nothing_is_written(tmp_path: Path, capsys) -> None:
    other = {key: _v3()[key] for key in reversed(list(_v3()))}
    other["mutations"]["ct"]["ct.start"] = [7002, 7001, 7001]
    other["mutations"]["vm"] = dict(reversed(list(other["mutations"]["vm"].items())))
    other["reads"]["host_units"] = ["pvedaemon.service", "pveproxy.service", "pveproxy.service"]
    other["denied_targets"]["ct"] = [7099, 7099]
    assert _compare(tmp_path, capsys, _v3(), other) == (0, SAME)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["a.json", "b.json"]


def test_each_kind_of_difference_has_its_line(tmp_path: Path, capsys) -> None:
    other = _v3()
    other["mutations"]["ct"]["ct.start"] = [7001, 7010, 7003]
    del other["mutations"]["vm"]["vm.stop"]
    other["reads"]["ct"]["ct.logs"] = [7004]
    other["reads"]["host_units"] = ["pveproxy.service", "example.timer"]
    other["denied_targets"] = {"ct": [7099, 7098], "vm": []}
    other["limits"]["snapshot_retention_days"] = 14
    other["limits"]["max_read_lines"] = 100
    assert _compare(tmp_path, capsys, _v3(), other) == (
        1,
        [
            HEAD,
            "mutation grants: different",
            "mutation grant only in broker: ct.start 7002",
            "mutation grant only in broker: vm.stop 8001",
            "mutation grant only in dispatcher: ct.start 7003, 7010",
            "read grants: different",
            "read grant only in broker: ct.logs 7001",
            "read grant only in dispatcher: ct.logs 7004",
            "denied target only in broker: vm 8099",
            "denied target only in dispatcher: ct 7098",
            "host unit only in broker: pvedaemon.service",
            "host unit only in dispatcher: example.timer",
            "limit max_read_lines: broker 500, dispatcher 100",
            "limit snapshot_retention_days: broker 7, dispatcher 14",
        ],
    )


def test_version_2_and_3_with_the_same_grants_differ_in_version_and_limits(tmp_path: Path, capsys) -> None:
    new = _v3()
    old = {"version": 2, "grants": new["mutations"]["ct"], "snapshot_retention_days": 7}
    new["mutations"]["vm"] = {}
    new["reads"] = {"ct": {}, "vm": {}, "host_units": []}
    new["denied_targets"] = {"ct": [], "vm": []}
    limits = [
        f"limit {key}: broker not set, dispatcher {value}"
        for key, value in sorted(new["limits"].items())
        if key != "snapshot_retention_days"
    ]
    assert len(limits) == 6
    expected = [HEAD, "schema version: broker 2, dispatcher 3", "mutation grants: same", "read grants: same", *limits]
    assert _compare(tmp_path, capsys, old, new) == (1, expected)


def test_the_same_action_and_id_for_another_guest_kind_is_a_difference() -> None:
    # load_policy refuses each VM read action at this time, so the objects are built directly.
    grant = {"backup.verify": frozenset({8001})}
    broker = Policy({}, 7, 3, read_grants_vm=grant)
    dispatcher = Policy({}, 7, 3, read_grants_ct=grant)
    assert compare(broker, dispatcher) == (
        [
            "mutation grants: same",
            "read grants: different",
            "read grant only in broker: backup.verify 8001",
            "read grant only in dispatcher: backup.verify 8001",
        ],
        True,
    )


@pytest.mark.parametrize("side", ["broker", "dispatcher"])
@pytest.mark.parametrize(
    "document",
    [None, "{", '{"version": 2, "version": 2}', {"version": 4}, {"version": 2, "grants": {}}, "[" * 100_000],
    ids=["missing", "not-json", "duplicate-name", "version", "keys", "nested"],
)
def test_a_file_that_cannot_be_used_names_its_side(tmp_path: Path, capsys, side: str, document: object) -> None:
    good = _file(tmp_path, "good.json", _v3())
    bad = str(tmp_path / "bad.json") if document is None else _file(tmp_path, "bad.json", document)
    assert main(["compare", *([bad, good] if side == "broker" else [good, bad])]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err.startswith(f"privilege-broker-pve-policy: {side}: ")
    assert str(tmp_path) not in output.err


@pytest.mark.parametrize("arguments", [[], ["compare"], ["compare", "one.json"]])
def test_wrong_use_ends_with_status_2(arguments: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(arguments)
    assert caught.value.code == 2


@pytest.mark.parametrize("arguments", [["--help"], ["compare", "--help"]])
def test_help_names_the_limit_and_the_status_of_a_version_difference(arguments: list[str], capsys) -> None:
    with pytest.raises(SystemExit) as caught:
        main(arguments)
    text = " ".join(capsys.readouterr().out.split())
    assert caught.value.code == 0
    assert "does not prove what a node has loaded" in text
    assert "A different schema version is a difference" in text
    assert "examine each other line (denied targets, host units, limits)" in text

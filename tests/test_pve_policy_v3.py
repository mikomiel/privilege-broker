"""Policy v3 schema, canonical revision, permanent exclusions, and v2 parity."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from privilege_broker.core.codes import Code
from privilege_broker.pve import authorization, service
from privilege_broker.pve.common import (
    CT_READ_ACTIONS,
    EXCLUDED_ACTIONS,
    TYPED_ACTIONS,
    VM_MUTATION_ACTIONS,
    VM_READ_ACTIONS,
    Policy,
    PolicyError,
    is_excluded_action,
    load_policy,
)

ROOT = Path(__file__).parents[1]


def _v3_doc() -> dict:
    return json.loads((ROOT / "examples/pve-policy-v3.json").read_text(encoding="utf-8"))


def _load(tmp_path: Path, doc: dict) -> Policy:
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return load_policy(path)


def test_excluded_actions_canonical_export_and_disjoint() -> None:
    assert authorization.EXCLUDED_ACTIONS is EXCLUDED_ACTIONS
    expected = {
        "ct.exec", "ct.enter", "ct.push", "ct.pull", "vm.guest_exec",
        "ct.destroy", "ct.purge", "vm.destroy", "vm.purge", "security.revoke", "security.reconfigure",
        "iam.create", "iam.update", "iam.delete", "acl.modify", "token.create", "token.revoke",
    }
    assert expected <= EXCLUDED_ACTIONS
    for action in TYPED_ACTIONS | VM_MUTATION_ACTIONS | CT_READ_ACTIONS | VM_READ_ACTIONS:
        assert not is_excluded_action(action)
    for action in ("iam.custom", "acl.grant", "token.mint", "access.modify"):
        assert is_excluded_action(action)
        refusal = service._policy_refusal(action, 7001, Policy({}, 7))
        assert refusal is not None and refusal.code == Code.POLICY_REFUSED and "excluded" in str(refusal)


def test_common_module_imports_without_server_or_signing() -> None:
    code = (
        "import sys, privilege_broker.pve.common; "
        "bad = [m for m in ('fastapi','pydantic','slowapi','uvicorn','webauthn',"
        "'cryptography','privilege_broker.core.signing') if m in sys.modules]; "
        "assert not bad, bad"
    )
    proc = subprocess.run([sys.executable, "-c", code], check=False, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_v2_example_keeps_parity_and_zero_implicit_reads() -> None:
    policy = load_policy(ROOT / "examples/pve-policy.json")
    assert (policy.version, policy.vm_grants, policy.read_grants_ct, policy.read_grants_vm) == (2, {}, {}, {})
    assert (policy.host_units, policy.denied_ct, policy.denied_vm) == (frozenset(), frozenset(), frozenset())
    assert policy.allows("ct.reboot", 7001) and policy.allows_mutation("ct", "ct.start", 7001)
    assert not policy.allows_mutation("vm", "vm.start", 8001) and not policy.allows_mutation("node", "ct.start", 7001)
    assert not policy.allows_read("ct", "ct.logs", 7001) and not policy.allows_read("vm", "vm.logs", 8001)
    assert not policy.allows_host_unit("pveproxy.service") and len(policy.policy_revision) == 64


def test_v3_example_loads_and_revision_is_deterministic(tmp_path: Path) -> None:
    policy = load_policy(ROOT / "examples/pve-policy-v3.json")
    assert policy.version == 3 and policy.snapshot_retention_days == 7 and policy.limits["max_read_lines"] == 500
    assert policy.allows("ct.start", 7001) and policy.allows_mutation("vm", "vm.reboot", 8001)
    assert policy.allows_read("ct", "ct.logs", 7001) and policy.allows_host_unit("pveproxy.service")
    assert policy.is_denied("ct", 7099) and policy.is_denied("vm", 8099) and policy.is_denied("node", 1)
    assert len(policy.policy_revision) == 64 and policy.policy_revision != "3"

    base = _v3_doc()
    reordered = {k: base[k] for k in ("limits", "reads", "mutations", "denied_targets", "version")}
    reordered["mutations"]["ct"]["ct.start"] = [7002, 7001, 7001]
    reordered["reads"]["host_units"] = ["pvedaemon.service", "pveproxy.service"]
    assert _load(tmp_path, reordered).policy_revision == policy.policy_revision

    tightened = _v3_doc()
    tightened["limits"]["max_read_lines"] = 250
    assert _load(tmp_path, tightened).policy_revision != policy.policy_revision

    omitted, with_empty = _v3_doc(), _v3_doc()
    del omitted["mutations"]["ct"]["ct.stop"]
    with_empty["mutations"]["ct"]["ct.stop"] = []
    assert _load(tmp_path, omitted).policy_revision == _load(tmp_path, with_empty).policy_revision

    # Direct Policy construction still enforces denied_targets and exclusions.
    unsafe = Policy(
        {"ct.start": frozenset({7099}), "ct.exec": frozenset({7001})}, 7,
        read_grants_ct={"ct.logs": frozenset({7099})}, denied_ct=frozenset({7099}),
    )
    assert not unsafe.allows("ct.start", 7099) and not unsafe.allows("ct.exec", 7001)
    assert not unsafe.allows_read("ct", "ct.logs", 7099)


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d.update({"extra": True}), lambda d: d.pop("reads"),
        lambda d: d.update({"version": 4}), lambda d: d.update({"version": True}),
        lambda d: d["denied_targets"].update({"node": []}), lambda d: d["denied_targets"]["ct"].append(True),
        lambda d: d["denied_targets"]["vm"].append(0), lambda d: d["denied_targets"]["ct"].append(7001),
        lambda d: d["denied_targets"]["vm"].append(8001), lambda d: d["mutations"].update({"extra": {}}),
        lambda d: d["mutations"]["ct"].update({"vm.start": [7001]}),
        lambda d: d["mutations"]["vm"].update({"ct.start": [8001]}),
        lambda d: d["mutations"]["ct"].update({"ct.exec": [7001]}),
        lambda d: d["mutations"]["vm"].update({"vm.guest_exec": [8001]}),
        lambda d: d["mutations"]["ct"].update({"iam.grant": [7001]}),
        lambda d: d["mutations"]["ct"].update({"access.modify": [7001]}),
        lambda d: d["mutations"]["ct"].update({"ct.start": [7001.0]}),
        lambda d: d["mutations"]["ct"].update({"ct.start": ["7001"]}),
        lambda d: d["reads"].update({"extra": []}), lambda d: d["reads"]["ct"].update({"host.logs": [7001]}),
        lambda d: d["reads"]["ct"].update({"ct.exec": [7001]}),
        lambda d: d["reads"]["ct"].update({"ct.unknown": [7001]}),
        lambda d: d["reads"]["vm"].update({"vm.logs": [8001]}),
        lambda d: d["reads"].update({"host_units": "pveproxy.service"}),
        lambda d: d["limits"].update({"extra": 1}), lambda d: d["limits"].pop("max_read_lines"),
        lambda d: d["limits"].update({"snapshot_retention_days": False}),
        lambda d: d["limits"].update({"snapshot_retention_days": 0}),
        lambda d: d["limits"].update({"max_read_lines": 501}),
        lambda d: d["limits"].update({"max_read_line_chars": 2001}),
        lambda d: d["limits"].update({"max_diagnostic_bytes": 65537}),
        lambda d: d["limits"].update({"max_inventory_bytes": 262145}),
        lambda d: d["limits"].update({"read_timeout_seconds": 31}),
        lambda d: d["limits"].update({"backup_verify_timeout_seconds": 241}),
        lambda d: d["limits"].update({"max_read_lines": True}),
        lambda d: d["limits"].update({"read_timeout_seconds": 0}),
    ],
)
def test_v3_malformed_policies_fail_closed(tmp_path: Path, mutator) -> None:
    doc = copy.deepcopy(_v3_doc())
    mutator(doc)
    with pytest.raises(PolicyError):
        _load(tmp_path, doc)


def test_v3_denied_read_only_overlap_and_duplicate_keys_fail_closed(tmp_path: Path) -> None:
    doc = _v3_doc()
    doc["mutations"]["ct"] = {}
    doc["denied_targets"]["ct"] = [7001]
    with pytest.raises(PolicyError, match="reads.ct"):
        _load(tmp_path, doc)
    dup = tmp_path / "dup.json"
    dup.write_text('{"version": 2, "version": 3, "grants": {}, "snapshot_retention_days": 7}', encoding="utf-8")
    with pytest.raises(PolicyError, match="unreadable"):
        load_policy(dup)


@pytest.mark.parametrize(
    "unit",
    [
        "pve*.service", "../pveproxy.service", "dir/pveproxy.service", "pveproxy.mount", "pveproxy.service\n",
        "-pveproxy.service", ".hidden.service", "a..b.service", 123, "sshd.service", "SSHD.service",
        "ssh.service", "ssh.socket", "sshd.socket", "sshd@0.service", "systemd-logind.service",
        "auditd.service", "polkit.service",
    ],
)
def test_v3_invalid_or_denied_host_units_fail_closed(tmp_path: Path, unit: object) -> None:
    doc = _v3_doc()
    doc["reads"]["host_units"] = [unit]
    with pytest.raises(PolicyError):
        _load(tmp_path, doc)

"""The sample node files must agree with each other and with the product."""

import io
import re
import shlex
import subprocess
import sys
from pathlib import Path

from privilege_broker.pve.authorization import POLICY_DISPATCHER, POLICY_PRINCIPAL
from privilege_broker.pve.common import load_policy
from privilege_broker.pve.dispatcher import ClaimStore, main

NODE = Path(__file__).parents[1] / "examples/node"
SNAPSHOT = "broker-[0-9a-f]{12}"


def _commands(action: str, ct_id: int) -> set[str]:
    if action == "ct.snapshot":
        return {f"^snapshot {ct_id} {SNAPSHOT}$"}
    if action == "ct.snapshot_prune":
        return {f"listsnapshot {ct_id}", f"^delsnapshot {ct_id} {SNAPSHOT}$"}
    return {f"{action.removeprefix('ct.')} {ct_id}"}


def test_sudo_rules_equal_the_policy_grants() -> None:
    policy = load_policy(NODE / "policy.json")
    expected = {
        command for action, ct_ids in policy.grants.items() for ct_id in ct_ids for command in _commands(action, ct_id)
    }
    prefix = f"{POLICY_PRINCIPAL} ALL=(root) NOPASSWD: /usr/sbin/pct "
    # Only "#" with a space is certainly a comment: "#0 ALL=..." is a rule for a
    # user ID, and "#include" reads another file.
    lines = [
        line
        for line in (NODE / "sudoers").read_text().splitlines()
        if line and line != "#" and not line.startswith("# ")
    ]
    assert lines[0] == f"Defaults:{POLICY_PRINCIPAL} !requiretty"
    rules = lines[1:]
    assert all(rule.startswith(prefix) for rule in rules)
    assert sorted(rule.removeprefix(prefix) for rule in rules) == sorted(expected)


def test_ssh_configuration_uses_the_certificate_values() -> None:
    config = (NODE / "sshd_config").read_text()
    assert f"\nForceCommand {POLICY_DISPATCHER}\n" in config
    assert re.search(rf"^AllowUsers {POLICY_PRINCIPAL}@\S+$", config, re.MULTILINE)


def test_wrapper_passes_only_fixed_options(capsys) -> None:
    script = (NODE / "pve-typed-dispatcher").read_text()
    assert "$" not in script
    argv = shlex.split(script.replace("\\\n", ""), comments=True)
    assert argv[:3] == ["exec", "/usr/bin/env", "-i"]
    options = argv[argv.index("/usr/local/lib/privilege-broker/bin/privilege-broker-dispatcher") + 1 :]
    assert options == [
        *("--policy", "/etc/privilege-broker/policy.json"),
        *("--lease-public-key", "/etc/privilege-broker/lease.pub"),
        *("--claim-db", "/var/lib/privilege-broker-dispatcher/claims.sqlite3"),
        *("--lxc-conf-dir", "/etc/pve/lxc"),
    ]
    # The dispatcher accepts the options and refuses the empty request.
    assert main(options, stdin=io.StringIO("{}")) != 0
    assert '"error"' in capsys.readouterr().out


def test_guide_waits_longer_than_the_login_grace_time() -> None:
    root = NODE.parents[1]
    grace = re.findall(r"^LoginGraceTime (\d+)$", (NODE / "sshd_config").read_text(), re.MULTILINE)
    waits = re.findall(r"^sleep (\d+)$", (root / "docs/node-installation.md").read_text(), re.MULTILINE)
    checked = re.findall(r"^WAIT_SECONDS = (\d+)$", (root / "tests/node/check.py").read_text(), re.MULTILINE)
    assert len(grace) == len(waits) == 1
    assert int(waits[0]) > int(grace[0]) > 0
    # The container check must prove the wait that the guide gives.
    assert checked == waits


def test_guide_command_reads_the_claim_database(tmp_path: Path) -> None:
    guide = (NODE.parents[1] / "docs/node-installation.md").read_text()
    (script,) = re.findall(r"python3 -I -c '\n(.*?)\n +' \"\$db\"", guide, re.DOTALL)
    script = "\n".join(line.strip() for line in script.splitlines())
    path = tmp_path / "claims.sqlite3"
    # The store stays open, so the claims can be only in the "-wal" file.
    with ClaimStore(path) as store:
        store.claim("a-lease", "ct.start", 7001, 1_000_000)
        store.claim("a-lease", "ct.start", 7001, 1_000_001)
        store.claim("b-lease", "ct.start", 7001, 1_000_002)
        result = subprocess.run(
            [sys.executable, "-I", "-c", script, str(path)], capture_output=True, text=True, check=True
        )
    assert result.stdout == "(2, 1000002)\n"

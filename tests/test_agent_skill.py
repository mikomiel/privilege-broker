"""The agent skill names the same tools, actions and states as the programs."""

import json
import re
from pathlib import Path

from privilege_broker.pve.common import TYPED_ACTIONS

ROOT = Path(__file__).parents[1]
SKILL = (ROOT / "skills/pve-approval/SKILL.md").read_text(encoding="utf-8")


def test_the_skill_has_a_name_and_a_description() -> None:
    header = re.match(r"---\nname: pve-approval\ndescription: (.+)\n---\n", SKILL)
    assert header
    assert len(header[1]) <= 1024


def test_the_skill_covers_every_action_state_and_tool() -> None:
    rows = "\n".join(line.split("|")[1] for line in SKILL.splitlines() if line.lstrip().startswith("|"))
    named = set(re.findall(r"`([^`]+)`", rows))
    server = (ROOT / "mcp-server/cmd/privilege-broker-mcp/frame.go").read_text(encoding="utf-8")
    states = re.search(r"states += \[\]string{(.+)}", server)
    assert states
    # pending has its own section, because it is not a result.
    assert named | {"pending"} == set(TYPED_ACTIONS) | set(re.findall(r'"(\w+)"', states[1]))
    assert "`pending`" in SKILL.split("\n## 3. Wait\n")[1].split("\n## ")[0]


def test_the_skill_calls_each_tool_with_its_arguments() -> None:
    server = (ROOT / "mcp-server/cmd/privilege-broker-mcp/server.go").read_text(encoding="utf-8")
    schemas = {name: json.loads(text) for name, text in re.findall(r"const (\w+)Schema = `([^`]+)`", server)}
    assert schemas.keys() == {"request", "status", "list"}
    calls = {f"pve_mutation_{name}({', '.join(schema['properties'])})" for name, schema in schemas.items()}
    assert set(re.findall(r"`(pve_\w+\(.*?\))`", SKILL)) == calls
    assert set(re.findall(r'Name: +"(pve_\w+)"', server)) == {call.split("(")[0] for call in calls}

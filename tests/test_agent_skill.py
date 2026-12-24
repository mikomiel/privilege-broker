"""The agent skill names the same tools, actions and states as the programs."""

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
    server = (ROOT / "mcp-server/frame.go").read_text(encoding="utf-8")
    states = re.search(r"states += \[\]string{(.+)}", server)
    assert states
    # pending has its own section, because it is not a result.
    assert named == set(TYPED_ACTIONS) | set(re.findall(r'"(\w+)"', states[1])) - {"pending"}

    tools = re.findall(r'Name: +"(pve_\w+)"', (ROOT / "mcp-server/server.go").read_text(encoding="utf-8"))
    assert len(tools) == 2
    assert all(f"`{tool}(" in SKILL for tool in tools)

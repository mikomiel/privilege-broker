"""The base package must work without the packages of the ``server`` extra."""

import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).parents[1]
SERVER = ("fastapi", "pydantic", "slowapi", "starlette", "uvicorn", "webauthn")
# A None entry makes the import system report the package as missing.
BLOCK = f"import sys; sys.modules.update(dict.fromkeys({SERVER!r})); "


def _python(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-c", BLOCK + code], capture_output=True, text=True, timeout=30, cwd=ROOT)


def test_base_package_has_only_cryptography() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert [requirement.split("==")[0] for requirement in project["dependencies"]] == ["cryptography"]


def test_node_and_agent_modules_need_no_server_package() -> None:
    result = _python("from privilege_broker.pve import bridge, client, dispatcher, worker, worker_command")
    assert result.returncode == 0, result.stderr


def test_service_without_the_extra_names_the_extra_and_the_guide() -> None:
    result = _python("import privilege_broker.pve.service")
    assert result.returncode == 1
    last = result.stderr.strip().splitlines()[-1]
    assert last.startswith("ModuleNotFoundError: the approval service needs the server extra")
    assert "docs/configuration.md" in last
    # The project does not publish to a package index, so no message may install by name.
    assert "pip install" not in last

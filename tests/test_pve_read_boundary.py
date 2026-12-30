"""No read module reaches code that signs, approves or executes, directly or through another module."""

from __future__ import annotations

import ast
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

import privilege_broker

PACKAGE = Path(privilege_broker.__file__).parent
FORBIDDEN_MODULES = {
    "privilege_broker.core.signing",
    "privilege_broker.core.ceremony",
    "privilege_broker.pve.service",
    "privilege_broker.pve.dispatcher",
    "privilege_broker.pve.worker",
    "privilege_broker.pve._ssh_capture",
    "webauthn",
}
FORBIDDEN_NAMES = {
    "LeaseSigner", "LeaseFactory", "CaCertificateSigner", "CertificateCommandBuilder", "ClaimStore",
    "execution_state",
    "importlib", "__import__",  # A static check cannot follow a dynamic import.
}  # fmt: skip


def _file(package: Path, module: str) -> Path | None:
    path = package.parent.joinpath(*module.split("."))
    return next((file for file in (path / "__init__.py", path.with_suffix(".py")) if file.is_file()), None)


def _uses(path: Path, module: str) -> tuple[set[str], set[str]]:
    """Return the modules that a file can import, and each name and each word of a text in it."""
    modules, names = set(), set()
    parent = module if path.name == "__init__.py" else module.rpartition(".")[0]
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = importlib.util.resolve_name("." * node.level + (node.module or ""), parent)
            modules.update({base, *(f"{base}.{alias.name}" for alias in node.names)})
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            names.update(re.findall(r"\w+", node.value))
        elif isinstance(node, (ast.arg, ast.keyword)) and node.arg:
            names.add(node.arg)
    # An import of a.b.c also runs a and a.b.
    for name in list(modules):
        parts = name.split(".")
        modules.update(".".join(parts[:end]) for end in range(1, len(parts)))
    return modules, names | {part for name in modules for part in name.split(".")}


def _violations(package: Path) -> set[str]:
    pending = [f"{package.name}.pve.{path.stem}" for path in (package / "pve").glob("read_*.py")]
    assert pending
    seen, found = set(), set()
    while pending:
        module = pending.pop()
        if module in seen:
            continue
        seen.add(module)
        if module in FORBIDDEN_MODULES:
            found.add(module)
            continue
        path = _file(package, module)
        if path is not None and module.split(".")[0] == package.name:
            modules, names = _uses(path, module)
            pending.extend(modules)
            found.update(names & FORBIDDEN_NAMES)
    return found


def test_read_modules_reach_no_mutation_authority() -> None:
    assert len(list((PACKAGE / "pve").glob("read_*.py"))) >= 3
    assert _violations(PACKAGE) == set()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("from ..core.signing import SigningKey", "privilege_broker.core.signing"),
        ("from ..core import ceremony", "privilege_broker.core.ceremony"),
        ("from . import service", "privilege_broker.pve.service"),
        ("def late():\n    import privilege_broker.pve.dispatcher", "privilege_broker.pve.dispatcher"),
        ("from webauthn.helpers import structs", "webauthn"),
        ("from .authorization import LeaseSigner", "LeaseSigner"),
        ("from . import authorization\nauthorization.LeaseFactory", "LeaseFactory"),
        ("row = {}\nrow['execution_state']", "execution_state"),
        ("SQL = \"UPDATE requests SET execution_state = 'x'\"", "execution_state"),
        ("dict(execution_state=1)", "execution_state"),
        ("def late(execution_state): pass", "execution_state"),
        ("SQL = 'SELECT execution_states'\ndict(**{})", None),
        ("import importlib", "importlib"),
        ("from ..core import canonical\nfrom . import common", None),
    ],
)
@pytest.mark.parametrize("through", ["direct", "module", "package"])
def test_the_check_finds_each_violation(tmp_path, source, expected, through) -> None:
    package = tmp_path / "privilege_broker"
    (package / "pve").mkdir(parents=True)
    place = {"direct": "read_x.py", "module": "helper.py", "package": "__init__.py"}[through]
    files = {"read_x.py": "from . import helper", "helper.py": "", "__init__.py": "", place: source}
    for name, text in files.items():
        (package / "pve" / name).write_text(text)
    assert _violations(package) == ({expected} if expected else set())


def test_the_process_does_not_load_the_store_of_the_broker() -> None:
    code = "import sys, privilege_broker.pve.read_command; print(*sys.modules)"
    loaded = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.split()
    assert "privilege_broker.pve.read_service" in loaded
    assert not (FORBIDDEN_MODULES | {"privilege_broker.core.store"}) & set(loaded)

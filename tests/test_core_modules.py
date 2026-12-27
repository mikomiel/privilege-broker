"""The core has no provider code, and the former import paths stay valid."""

from __future__ import annotations

import ast
import importlib
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

import privilege_broker.core
from privilege_broker.core.audit import append_event, list_events
from privilege_broker.core.migrations import migrate
from privilege_broker.core.passkeys import BrokerPasskey
from privilege_broker.core.signing import SigningKey, verify_signature
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.service import BrokerStore

CORE = Path(privilege_broker.core.__file__).parent
PACKAGE = "privilege_broker"

MOVED = {
    "core.identity": {
        "pve.authorization": (
            "MtlsIdentityExtractor",
            "RejectingExtractor",
            "TrustedProxyMtlsExtractor",
            "VerifiedClient",
        ),
        "pve.service": (
            "MtlsIdentityExtractor",
            "RejectingExtractor",
            "TrustedProxyMtlsExtractor",
            "VerifiedClient",
        ),
    },
    "core.canonical": {
        "pve.authorization": ("b64decode", "b64encode", "canonical_json", "sha256"),
        "pve.common": ("b64decode", "b64encode", "canonical_json", "sha256"),
        "pve.service": ("b64decode", "b64encode"),
    },
    "core.text": {
        "text": ("visible_text",),
    },
    "core.passkeys": {
        "pve.service": ("BrokerPasskey", "RegistrationResult", "RegistrationVerifier"),
    },
}


def _imported_modules(source: str, package: str) -> set[str]:
    """Return the absolute name of every module that *source* imports from this package."""
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = importlib.util.resolve_name("." * node.level + (node.module or ""), package)
            found.update(f"{base}.{alias.name}" for alias in node.names)
    return {name for name in found if name.split(".")[0] == PACKAGE}


def test_import_check_finds_relative_and_absolute_imports() -> None:
    source = "from ..pve import service\nfrom .. import unifi\nimport privilege_broker.ui.labels\nimport json\n"
    assert _imported_modules(source, f"{PACKAGE}.core") == {
        "privilege_broker.pve.service",
        "privilege_broker.unifi",
        "privilege_broker.ui.labels",
    }


@pytest.mark.parametrize("path", sorted(CORE.rglob("*.py")), ids=lambda path: path.stem)
def test_core_imports_only_core(path: Path) -> None:
    outside = {
        name
        for name in _imported_modules(path.read_text(encoding="utf-8"), f"{PACKAGE}.core")
        if not name.startswith(f"{PACKAGE}.core.")
    }
    assert not outside


@pytest.mark.parametrize(
    ("new", "old", "name"),
    [(new, old, name) for new, olds in MOVED.items() for old, names in olds.items() for name in names],
)
def test_former_name_is_the_same_object(new: str, old: str, name: str) -> None:
    moved = getattr(importlib.import_module(f"{PACKAGE}.{new}"), name)
    assert getattr(importlib.import_module(f"{PACKAGE}.{old}"), name) is moved
    assert moved.__module__ == f"{PACKAGE}.{new}"


def test_shared_helpers_load_without_the_web_framework() -> None:
    # The worker, the bridge and the dispatcher run on hosts without the service.
    script = (
        "import sys, privilege_broker.core.version, privilege_broker.core.canonical, privilege_broker.core.codes,"
        "privilege_broker.core.identity, privilege_broker.core.signing;"
        "print(sorted({'fastapi', 'pydantic', 'slowapi', 'webauthn'} & set(sys.modules)))"
    )
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)
    assert result.stdout.strip() == "[]"


def test_signing_key_signs_bytes_that_its_public_key_verifies(tmp_path) -> None:
    key = SigningKey.generate()
    signature = key.sign(b"document")
    public_key = key.private_key.public_key()
    assert verify_signature(public_key, signature, b"document")
    assert not verify_signature(public_key, signature, b"other")
    assert not verify_signature(SigningKey.generate().private_key.public_key(), signature, b"document")

    path = tmp_path / "lease.pem"
    path.write_bytes(key.to_pem())
    loaded = LeaseSigner.from_pem_file(str(path))
    assert type(loaded) is LeaseSigner
    assert loaded.public_key_openssh() == key.public_key_openssh()


@pytest.mark.parametrize("name", ["unifi.py", "ui/operator.py"])
def test_other_modules_use_only_public_store_names(name: str) -> None:
    source = (CORE.parent / name).read_text(encoding="utf-8")
    assert "store.transaction()" in source
    assert not re.findall(r"\bstore\._\w+", source)


@pytest.fixture()
def store(tmp_path):
    store = BrokerStore(tmp_path / "broker.sqlite")
    migrate(store)
    store.add_passkey(BrokerPasskey("demo", "operator", b"key", 1))
    yield store
    store.close()


def test_transaction_commits_the_event_with_the_change(store) -> None:
    with store.transaction():
        store.set_sign_count("demo", 2)
        append_event(store, "request", "first", "x" * 600, 1)
        append_event(store, "request", "second", "done", 2)
    assert store.get_passkey("demo").sign_count == 2
    assert list_events(store, "request") == [
        {"created_at": 1, "event": "first", "summary": "x" * 500},
        {"created_at": 2, "event": "second", "summary": "done"},
    ]


def test_refusal_rolls_back_the_change_and_its_event(store) -> None:
    with pytest.raises(ValueError, match="refused"), store.transaction():
        store.set_sign_count("demo", 2)
        append_event(store, "request", "first", "never stored", 1)
        raise ValueError("refused")
    assert not store.connection.in_transaction
    assert store.get_passkey("demo").sign_count == 1
    assert list_events(store, "request") == []


def test_unknown_passkey_is_none(store) -> None:
    assert store.get_passkey("other") is None

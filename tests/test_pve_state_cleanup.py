"""Tests for the cleanup of unused private keys and temporary files of the worker."""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from privilege_broker.pve import _state, worker
from privilege_broker.pve._state import LEFTOVER_AGE, remove_leftovers, write_state_json
from privilege_broker.pve.worker import WorkerConfig

NOW = 1_800_000_000
LOG = logging.getLogger("test")
KEY = "keys/" + "a" * 32 + ".key"
OTHER_KEY = "keys/" + "b" * 32 + ".key"
REQUEST = "00000000-0000-4000-8000-000000000001"
SECRET = "synthetic-key-content"


@pytest.fixture
def state(tmp_path: Path) -> Path:
    for name in worker.STATE_DIRECTORIES:
        (tmp_path / name).mkdir()
    return tmp_path


def _file(path: Path, content: str = SECRET, *, age: float = LEFTOVER_AGE, now: float = NOW) -> Path:
    path.write_text(content)
    os.utime(path, (now, now - age))
    return path


def _input(state: Path, **fields: object) -> Path:
    return _file(state / "input" / f"{REQUEST}.json", json.dumps(fields))


def test_an_old_unused_key_is_deleted_and_a_named_key_stays(state: Path) -> None:
    unused, named = _file(state / KEY), _file(state / OTHER_KEY)
    _input(state, key_id="b" * 32)
    remove_leftovers(state, NOW, LOG)
    assert not unused.exists()
    assert named.exists()


@pytest.mark.parametrize("age", [LEFTOVER_AGE - 1, 0, -10 * LEFTOVER_AGE])
def test_a_young_file_stays(state: Path, age: int) -> None:
    files = [_file(state / KEY, age=age), _file(state / f"input/.{REQUEST}.json.abcd_123.tmp", age=age)]
    remove_leftovers(state, NOW, LOG)
    assert all(path.exists() for path in files)


@pytest.mark.parametrize("folder", ["input", "results", "reports"])
def test_an_interrupted_write_leaves_a_file_that_is_deleted(state: Path, monkeypatch, folder: str) -> None:
    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", lambda *args: None)
        patch.setattr(Path, "unlink", lambda *args, **kwargs: None)
        write_state_json(state / folder / f"{REQUEST}.json", {})
    (left,) = (state / folder).iterdir()
    os.utime(left, (NOW, NOW - LEFTOVER_AGE))
    remove_leftovers(state, NOW, LOG)
    assert not left.exists()


@pytest.mark.parametrize("content", ["{", "[]", "{}", '{"key_id": 1}', '{"key_id": "../x"}', "\udcff", None, "link"])
def test_an_unclear_input_stops_the_cleanup(state: Path, caplog, content: str | None) -> None:
    files = [_file(state / KEY), _file(state / f"results/.{REQUEST}.json.abcd_123.tmp")]
    path = state / "input" / f"{REQUEST}.json"
    if content is None:
        path.mkdir()
    elif content == "link":
        path.symlink_to(_file(state / "elsewhere", json.dumps({"key_id": "b" * 32})))
    else:
        path.write_bytes(content.encode("utf-8", "surrogateescape"))
    remove_leftovers(state, NOW, LOG)
    assert all(file.exists() for file in files)
    assert len(caplog.records) == 1


def test_links_and_foreign_names_stay(state: Path) -> None:
    outside = _file(state / "outside")
    link = state / KEY
    link.symlink_to(outside)
    os.utime(link, (NOW, NOW - LEFTOVER_AGE), follow_symlinks=False)
    (state / OTHER_KEY).mkdir()
    os.utime(state / OTHER_KEY, (NOW, NOW - LEFTOVER_AGE))
    names = ["keys/" + "A" * 32 + ".key", KEY + ".bak", KEY[:-4] + "-cert.pub", "keys/id_ed25519", "keys/x.key"]
    names += [f"results/{REQUEST}.json", f"results/.{REQUEST}.json.tmp", "reports/.other.json.abcd_123.tmp"]
    files = [_file(state / name) for name in names]
    remove_leftovers(state, NOW, LOG)
    assert link.is_symlink() and (state / OTHER_KEY).is_dir()
    assert all(path.exists() for path in [outside, *files])


def test_a_linked_directory_is_not_entered(state: Path, tmp_path_factory, caplog) -> None:
    outside = tmp_path_factory.mktemp("outside")
    key = _file(outside / Path(KEY).name)
    (state / "keys").rmdir()
    (state / "keys").symlink_to(outside)
    remove_leftovers(state, NOW, LOG)
    assert key.exists()
    assert len(caplog.records) == 1


def test_an_input_that_appears_after_the_list_of_keys_is_read(state: Path, monkeypatch) -> None:
    key = _file(state / KEY)
    is_old = _state._is_old_file

    def publish(*args):
        _input(state, key_id="a" * 32)
        return is_old(*args)

    monkeypatch.setattr(_state, "_is_old_file", publish)
    remove_leftovers(state, NOW, LOG)
    assert key.exists()


def test_the_worker_continues_after_a_failed_deletion_and_cleans_once_per_day(state, monkeypatch, caplog) -> None:
    key, other = _file(state / KEY, now=time.time()), _file(state / OTHER_KEY, now=time.time())
    config = WorkerConfig(state, ("ops@node-a",), 22, "/known", poll_interval=0.001)
    unlink, rounds, polls = os.unlink, [], []

    def fail(path, *args, **kwargs):
        if path == key.name:
            raise PermissionError("synthetic")
        unlink(path, *args, **kwargs)

    def cleanup(*args):
        rounds.append(len(polls))
        remove_leftovers(*args)

    monkeypatch.setattr(os, "unlink", fail)
    monkeypatch.setattr(worker, "remove_leftovers", cleanup)
    monkeypatch.setattr(worker, "process_pending_once", lambda *args, **kwargs: polls.append(1))
    broker = SimpleNamespace(request=lambda *args, **kwargs: {})
    worker.run(broker, config, stopping=lambda: len(polls) >= 3)

    assert key.exists() and not other.exists()
    assert rounds == [1] and len(polls) == 3
    (warning,) = [record.getMessage() for record in caplog.records if record.levelno == logging.WARNING]
    assert KEY in warning and "PermissionError" in warning
    assert SECRET not in caplog.text

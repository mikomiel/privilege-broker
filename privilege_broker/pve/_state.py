"""Private state files shared by the bridge and worker."""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

#: Seconds before a file that nothing uses is a leftover, and between two rounds.
LEFTOVER_AGE = 86400
_KEY_ID = r"[0-9a-f]{32}"
_KEY_FILE = re.compile(rf"{_KEY_ID}\.key")
#: The names that ``write_state_json`` gives to the temporary file of a request.
_TEMPORARY_FILE = re.compile(r"\.[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.json\.[a-z0-9_]{8}\.tmp")
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def is_key_id(value: object) -> bool:
    """Tell whether *value* is a key ID; only a key ID may become part of a path."""
    return isinstance(value, str) and re.fullmatch(_KEY_ID, value) is not None


def request_files(directory: Path, log: logging.Logger) -> list[Path]:
    """Return the JSON files of requests in order.

    The name goes into a URL and the log, so skip and name any other file.
    """
    if not directory.is_dir():
        return []
    files = []
    for path in sorted(directory.iterdir()):
        if path.suffix != ".json":
            continue
        if re.fullmatch(r"[A-Za-z0-9-]+", path.stem):
            files.append(path)
        else:
            log.warning("%s: %a is not the name of a request; skipped", directory.name, path.name)
    return files


def write_state_json(path: Path, data: dict[str, Any]) -> None:
    """Publish complete, private JSON in an existing state directory.

    A failed write leaves any prior destination intact and removes only the
    temporary file created by this call. The caller owns directory creation.
    """
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False
        ) as pending:
            temporary_path = Path(pending.name)
            json.dump(data, pending)
            pending.flush()
            os.fsync(pending.fileno())
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def remove_leftovers(state_dir: Path, now: float, log: logging.Logger) -> None:
    """Delete old private keys that no input names, and old temporary files.

    The bridge creates a key and, normally within 30 seconds, the input that
    names it. The age limit protects a key in this period. The inputs are read
    after the list of keys, so an input that appears later cannot name an old
    key. In any doubt about the inputs, this call deletes nothing.
    """
    folders: dict[str, int] = {}
    try:
        try:
            for folder in ("keys", "input", "results", "reports"):
                folders[folder] = os.open(state_dir / folder, _DIRECTORY)
            leftovers = [
                (folder, name)
                for folder, descriptor in folders.items()
                for name in os.listdir(descriptor)
                if (_KEY_FILE if folder == "keys" else _TEMPORARY_FILE).fullmatch(name)
                and _is_old_file(descriptor, name, now)
            ]
            named = _named_keys(folders["input"]) if leftovers else set()
        except (OSError, ValueError, RecursionError) as exc:
            reason = type(exc).__name__
            log.warning("old keys and temporary files stay: a directory or an input cannot be used (%s)", reason)
            return
        removed, failures = 0, []
        for folder, name in leftovers:
            if folder == "keys" and name in named:
                continue
            try:
                os.unlink(name, dir_fd=folders[folder])
                removed += 1
            except OSError as exc:
                failures.append(f"{folder}/{name} ({type(exc).__name__})")
        if removed:
            log.info("%d old unused keys and temporary files deleted", removed)
        if failures:
            log.warning("%d old unused files cannot be deleted; the first is %s", len(failures), failures[0])
    finally:
        for descriptor in folders.values():
            os.close(descriptor)


def _is_old_file(directory: int, name: str, now: float) -> bool:
    try:
        found = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        # The bridge deletes its own files after a failure.
        return False
    return stat.S_ISREG(found.st_mode) and now - found.st_mtime >= LEFTOVER_AGE


def _named_keys(inputs: int) -> set[str]:
    """Return the key files that the inputs name, or raise when one input is unclear."""
    named = set()
    for name in os.listdir(inputs):
        if _TEMPORARY_FILE.fullmatch(name):
            continue
        with open(os.open(name, _READ, dir_fd=inputs), encoding="utf-8") as file:
            data = json.load(file)
        key_id = data.get("key_id") if isinstance(data, dict) else None
        if not is_key_id(key_id):
            raise ValueError("an input names no key")
        named.add(f"{key_id}.key")
    return named

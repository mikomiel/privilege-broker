"""Tests of a path for a ``--check`` command: nothing here creates, opens or changes a file."""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path


def existing_directory(path: Path) -> bool:
    """Return false for a free name; raise for anything else that is not a directory."""
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        if not os.path.islink(path):
            return False
        mode = 0  # a link that leads nowhere is in the way of mkdir
    if not stat.S_ISDIR(mode):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST))
    return True


def require_access(path: str | Path, mode: int) -> None:
    if not os.access(path, mode, effective_ids=True):
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))


def require_creatable(directory: Path) -> None:
    """Refuse a missing directory that this account cannot create with its parents."""
    parent = directory.parent
    while not existing_directory(parent):
        parent = parent.parent
    require_access(parent, os.W_OK | os.X_OK)

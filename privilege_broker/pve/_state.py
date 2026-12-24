"""Private state files shared by the bridge and worker."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any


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

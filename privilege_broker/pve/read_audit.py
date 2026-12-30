"""The audit log of the read lane: one JSON line for each read, in its own file, without read data."""

from __future__ import annotations

import fcntl
import os
import stat
from enum import StrEnum
from pathlib import Path

from ..core.canonical import canonical_json
from ..core.text import visible_text
from .read_policy import ReadCode, ReadError, ReadRequest

_MAX_NAME_CHARS = 256
_FLAGS = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class ReadOutcome(StrEnum):
    COMPLETED = "completed"
    REFUSED = "refused"
    UNAVAILABLE = "unavailable"
    TRUNCATED = "truncated"  # Structured data above a cap: the caller got no data.
    SENSITIVE_BLOCKED = "sensitive_blocked"


def _name(value: int | str) -> int | str:
    # A refused request can contain any text in these members.
    return visible_text(value)[:_MAX_NAME_CHARS] if isinstance(value, str) else value


class ReadAudit:
    """Append records to one private file. The directory must exist."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def record(
        self,
        request: ReadRequest,
        *,
        timestamp: int,
        requester: str,
        outcome: ReadOutcome,
        duration_ms: int,
        truncated: bool = False,
        omitted_bytes: int = 0,
    ) -> None:
        """Write one durable record. Call this before the reply leaves the service.

        If the record is not durable, this raises ``PVE_READ_UNAVAILABLE`` and the caller must not
        return the data. The file can then contain a record of a read that returned nothing.
        """
        line = canonical_json(
            {
                "timestamp": timestamp,
                "requester": _name(requester),
                "action": _name(request.action),
                "target_kind": _name(request.target_kind),
                "target_id": _name(request.target_id),
                "risk_tier": request.risk_tier.value,
                "outcome": outcome.value,
                "truncated": truncated,
                "omitted_bytes": omitted_bytes,
                "duration_ms": duration_ms,
            }
        )
        try:
            self._append(line.encode("ascii") + b"\n")
        except OSError:
            raise ReadError(ReadCode.UNAVAILABLE) from None

    def _append(self, line: bytes) -> None:
        descriptor = os.open(self._path, _FLAGS, 0o600)
        try:
            state = os.fstat(descriptor)
            if (
                not stat.S_ISREG(state.st_mode)
                or stat.S_IMODE(state.st_mode) != 0o600
                or state.st_uid != os.geteuid()
            ):
                raise OSError("the read audit log must be a private regular file with mode 0600")
            # After the check, so that no other user can hold the lock. The size and the last byte must stay
            # true until the write. The close releases the lock.
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            size = os.fstat(descriptor).st_size
            if not size:
                # Before the write: after a failure, the file stays empty and the next record tries again.
                self._sync_directory()
            elif os.pread(descriptor, 1, size - 1) != b"\n":
                line = b"\n" + line  # An earlier write stopped in a line. Do not join this record to it.
            if os.write(descriptor, line) != len(line):
                raise OSError("the read audit record is incomplete")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _sync_directory(self) -> None:
        """Make the name of a new file durable."""
        directory = os.open(self._path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

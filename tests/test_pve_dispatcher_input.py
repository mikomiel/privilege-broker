"""The dispatcher refuses a device as request input before it reads."""

import os
import pty
import threading
from pathlib import Path

import pytest

from privilege_broker.pve.dispatcher import read_request

REFUSAL = "request input must not be a device"


def test_an_open_terminal_is_refused_without_waiting() -> None:
    controller, terminal = pty.openpty()
    refusals: list[str] = []

    def read() -> None:
        try:
            read_request(source, timeout=0.1)
        except ValueError as exc:
            refusals.append(str(exc))

    try:
        with os.fdopen(terminal, encoding="utf-8") as source:
            # A daemon thread: a read that waits must fail the test, not stop the run.
            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            reader.join(5)
            finished = not reader.is_alive()
            # Release a waiting read before the terminal closes.
            os.write(controller, b"\n\x04")
            reader.join(5)
    finally:
        os.close(controller)
    assert finished
    assert refusals == [REFUSAL]


def test_a_regular_file_is_decoded_like_a_pipe(tmp_path: Path) -> None:
    path = tmp_path / "request.json"
    path.write_bytes(b'{"reason": "\xff"}')
    # Python opens stdin with this handler in the C locale.
    with path.open(encoding="utf-8", errors="surrogateescape") as source:
        assert read_request(source) == '{"reason": "\ufffd"}'
    with path.open(encoding="utf-8", errors="surrogateescape") as source, pytest.raises(UnicodeDecodeError):
        read_request(source, errors="strict")
    # The limit counts bytes, as it does for a pipe.
    path.write_text("\u017c" * 6, encoding="utf-8")
    with path.open(encoding="utf-8") as source, pytest.raises(ValueError, match="too large"):
        read_request(source, limit=10)

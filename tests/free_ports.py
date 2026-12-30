"""Loopback ports for a program that a test starts later.

A port that the kernel chose is free again when the probe closes. With parallel
test workers, the kernel can then give it to another test before the program
listens. So these ports are below the usual range of the kernel, and each worker
has its own block.
"""

import itertools
import os
import socket

_BLOCK = 400
_WORKER = int(os.environ.get("PYTEST_XDIST_WORKER", "gw0").removeprefix("gw"))
_FIRST = 20000 + _BLOCK * (_WORKER % 30)
# The next call continues after the last port, so a program that just ended does not matter.
_candidates = itertools.cycle(range(_FIRST, _FIRST + _BLOCK))


def free_ports(count: int) -> tuple[int, ...]:
    """Return different ports of this worker on which nothing listens."""
    ports: list[int] = []
    for port in itertools.islice(_candidates, _BLOCK):
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
        ports.append(port)
        if len(ports) == count:
            return tuple(ports)
    raise RuntimeError(f"this test worker has no {count} free ports in {_FIRST}-{_FIRST + _BLOCK - 1}")

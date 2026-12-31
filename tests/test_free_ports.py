import os
import socket
import subprocess
import sys
from pathlib import Path

import free_ports


def _ports_of_worker(name: str) -> set[int]:
    program = "import free_ports; print(*free_ports.free_ports(20))"
    environment = os.environ | {"PYTEST_XDIST_WORKER": name, "PYTHONPATH": str(Path(__file__).parent)}
    done = subprocess.run([sys.executable, "-c", program], env=environment, capture_output=True, text=True, check=True)
    return set(map(int, done.stdout.split()))


def test_two_workers_never_get_the_same_port() -> None:
    first, second = _ports_of_worker("gw0"), _ports_of_worker("gw1")
    assert len(first) == len(second) == 20
    assert first.isdisjoint(second)
    # The kernel gives ports from 32768 on a usual Linux host to other tests.
    assert max(first | second) < 32768


def test_a_port_in_use_is_skipped_and_no_port_repeats(monkeypatch) -> None:
    used, free, last = free_ports.free_ports(3)
    with socket.create_server(("127.0.0.1", used)):
        monkeypatch.setattr(free_ports, "_candidates", iter([used, free, last]))
        assert free_ports.free_ports(2) == (free, last)

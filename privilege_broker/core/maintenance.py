"""Regular work on the database that belongs to no call.

No authority depends on it: each decision checks its own deadline.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager

INTERVAL_SECONDS = 60.0
#: A lock is not fair. Without a pause, the next step could take it before a waiting call.
PAUSE_SECONDS = 0.05

_LOG = logging.getLogger("privilege_broker.maintenance")

#: Does one short step at the given time and returns True when more work is left. The
#: job opens its own transaction of at most 100 rows, so that it holds no lock
#: between two steps, or during work that needs no database.
Job = Callable[[int], bool]


class Maintenance:
    """Run all jobs one after the other, at the start and then after each interval."""

    def __init__(self, jobs: Sequence[Job]) -> None:
        self._jobs = tuple(jobs)
        self._stop = threading.Event()
        #: Both values start again with the process. 0 means no success yet.
        self.last_success = 0
        self.failures = 0

    @contextmanager
    def running(self) -> Iterator[None]:
        """Work in a thread. At the end, wait for the present step.

        A job with more work then stops. If the present step was the last one of its
        job, the next job can still do one step.
        """
        self._stop.clear()
        thread = threading.Thread(target=self._repeat, name="maintenance", daemon=True)
        thread.start()
        try:
            yield
        finally:
            self._stop.set()
            thread.join()

    def _repeat(self) -> None:
        while not self._stop.is_set():
            self.run()
            self._stop.wait(INTERVAL_SECONDS)

    def run(self) -> None:
        """Run each job to its end. A failed job stops neither the others nor the service."""
        failed = False
        for job in self._jobs:
            try:
                while job(int(time.time())):
                    if self._stop.wait(PAUSE_SECONDS):
                        return
            except Exception as exc:  # noqa: BLE001 - the next run tries again
                _LOG.warning("maintenance failed: %s; the next run tries again", type(exc).__name__)
                failed = True
        if failed:
            self.failures += 1
        else:
            self.last_success = int(time.time())

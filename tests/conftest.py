"""Rules for every test."""

from contextlib import suppress

import pytest


@pytest.fixture(autouse=True)
def _no_release_lookup(monkeypatch) -> None:
    """No test asks GitHub for a release. ``test_updater_notice`` turns the notice on, with its own replies."""
    with suppress(ImportError):  # The updater needs fcntl.
        from privilege_broker import updater

        def refuse(*, github_token=None):
            raise OSError("a test must not use the network")

        monkeypatch.setattr(updater, "_open_release", refuse)
        monkeypatch.setattr(updater, "_release_notice", lambda known, pin, container, *, github_token=None: None)

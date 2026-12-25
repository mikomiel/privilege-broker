"""Static checks that keep the packaged HTML templates ready for a strict CSP."""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path

import pytest

import privilege_broker

_ROOT = Path(privilege_broker.__file__).parent
_TEMPLATES = sorted(_ROOT.rglob("templates/*.html"))
_NONCE = "__CSP_NONCE__"


class _CspAudit(HTMLParser):
    """Collect markup that a policy without 'unsafe-inline' blocks."""

    def __init__(self) -> None:
        super().__init__()
        self.violations: list[str] = []
        self.nonced: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name == "style" or name.startswith("on"):
                self.violations.append(f"<{tag} {name}>")
            if (value or "").strip().lower().startswith("javascript:"):
                self.violations.append(f"<{tag} {name}=javascript:>")
        if tag in ("script", "style"):
            if dict(attrs).get("nonce") == _NONCE:
                self.nonced.append(tag)
            else:
                self.violations.append(f"<{tag}> without nonce")


def _audit(markup: str) -> _CspAudit:
    audit = _CspAudit()
    audit.feed(markup)
    audit.close()
    return audit


def test_every_packaged_page_is_checked():
    names = [path.name for path in _TEMPLATES]
    assert names == ["enrollment.html", "registration.html", "approval.html", "index.html", "security.html"]


@pytest.mark.parametrize("path", _TEMPLATES, ids=lambda path: path.name)
def test_template_works_with_a_nonce_policy(path: Path):
    markup = path.read_text(encoding="utf-8")
    audit = _audit(markup)
    assert audit.violations == []
    assert "script" in audit.nonced
    # The token must appear only as a nonce, so that one replacement cannot leak it elsewhere.
    assert markup.count(_NONCE) == len(audit.nonced)
    for blocked in ("eval(", "new Function", "innerHTML", "outerHTML", "insertAdjacentHTML", "cssText"):
        assert blocked not in markup


@pytest.mark.parametrize(
    "markup",
    [
        '<p style="color:red">x</p>',
        '<button onclick="run()">x</button>',
        '<a href=" javascript:run()">x</a>',
        "<script>run()</script>",
        "<style>p{}</style>",
        '<script nonce="fixed">run()</script>',
    ],
)
def test_audit_detects_blocked_markup(markup: str):
    assert _audit(markup).violations

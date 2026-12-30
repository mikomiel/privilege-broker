"""The ``pve-read.v1`` reply: hard caps, visible hidden characters and the check for credentials."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

from ..core.text import visible_multiline_text, visible_text
from .common import _LIMIT_CEILINGS, Policy
from .read_policy import ReadCode, ReadError, ReadRequest, RiskTier, authorize_read

_APP_STATUS_BYTES = 1024
_ROW = re.compile(r"[^\n]*\n|[^\n]+")
_MARKER = re.compile(r"⟦U\+[0-9A-F]{4,6}⟧")
_TERMINAL_SEQUENCE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[ -/]+[0-~])")
_ESCAPE = re.compile(r"\\(?:([nrt])|x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4}))")
_MAX_LIST_NAME_CHARS = 64

# A second line of defence only. The typed actions and the grants of the policy are the primary control.
# The check covers known forms of token, a login in a URL, and the name of a secret with a value directly after it.
# It does not cover a secret without its name, a command-line option such as "--name value", a pair of members
# with the name and the value, or most plural names.
# Each repetition has a limit or a fixed start, so that hostile text cannot make the check slow.
# A JWT segment has no limit. The first pattern starts only at the start of a segment, and the lookahead finds
# the end of the segments one time. The other two are for a header or a payload with white space after the
# brace, and they start only at the start of a segment.
_CREDENTIALS = re.compile(
    r"""
    -----BEGIN\ [A-Z0-9 ]{0,40}PRIVATE\ KEY
    | (?i:bearer)[\ \t:=]+ (?: (?=[A-Za-z._~+/-]*[0-9])[\w.~+/=-]{8} | [\w.~+/=-]{20} )
    | (?<![\w-])(?=[\w-]+\.(?:eyJ|[\w-]*\.))[\w-]*?eyJ[\w-]{8}
    | (?<=[\w-]\.)eyJ[\w-]{8,}\.[\w-]
    | (?<![\w-])e(?:yA|w[0ok])[\w-]{8,}\.[\w-]+\.[\w-]
    | ://[^\s/:]{0,256}:[^\s/]{1,1024}@
    | (?<![A-Za-z0-9]) (?:
        gh[oprsu]_[A-Za-z0-9]{20} | github_pat_\w{20} | glpat-[\w-]{16} | xox[abeprs]-[\w-]{10}
        | A[KS]IA[A-Z0-9]{16} | AIza[\w-]{35} | npm_[A-Za-z0-9]{20} | hvs\.[\w-]{20}
        | sk-(?:ant|proj)-[\w-]{16} | sk-[A-Za-z0-9]{20} | [rs]k_live_[A-Za-z0-9]{16}
        | AGE-SECRET-KEY-1[A-Z0-9]{20}
      )
    | (?i: authorization | cookie
        | password | passwd | sshpass | _pass | _pwd | passphrase | secret | token | credentials?
        | (?:api|app|access|private|secret|encryption|signing)[_-]?key(?:_base)? | pre[ _-]?shared[ _-]?key
      # Any text after the name on the same line is a value, also a pair of quotes. After a quoted name and
      # a colon, the value can be on a later line. This blocks some harmless text, but it has no list of forms
      # that a new way to write a value could pass.
      ) (?:[_-]?[0-9]{1,8})? (?: \\*["']? [ \t]*(?:[:=]|\+=|\][ \t]*=)[ \t]*\S | \\*["'] [ \t]*:\s*\S )
    """,
    re.VERBOSE,
)


def _size(text: str) -> int:
    # Undecodable input can contain lone surrogates.
    return len(text.encode("utf-8", "surrogatepass"))


def _limit(policy: Policy, name: str) -> int:
    ceiling = _LIMIT_CEILINGS[name]
    # Code can build a policy with a negative limit, which would count from the end of a list or a text.
    return max(0, min(ceiling, policy.limits.get(name, ceiling)))


def _cap_text(text: str, max_lines: int, max_chars: int, max_bytes: int) -> tuple[str, int, int]:
    """Return the visible start of *text*, and the source bytes and complete lines that it omits.

    The caps apply to the visible text, because a marker is longer than its character.
    A cut is always between two source characters, never in a marker.
    """
    rows = _ROW.findall(text)
    shown: list[str] = []
    size = source_bytes = shown_rows = 0

    def result() -> tuple[str, int, int]:
        return "".join(shown), _size(text) - source_bytes, len(rows) - shown_rows

    for row in rows[:max_lines]:
        width = 0
        pairs = []
        for char in row.removesuffix("\n")[:max_chars]:
            piece = visible_multiline_text(char)
            width += len(piece)
            if width > max_chars:
                break
            pairs.append((char, piece))
        if row.endswith("\n"):
            pairs.append(("\n", "\n"))
        for position, (char, piece) in enumerate(pairs):
            size += _size(piece)
            if size > max_bytes:
                return result()
            shown.append(piece)
            source_bytes += _size(char)
            shown_rows += position == 0
    return result()


def _visible_data(value: Any, max_chars: int) -> Any:
    if isinstance(value, dict):
        return {_visible_data(name, max_chars): _visible_data(item, max_chars) for name, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_visible_data(item, max_chars) for item in value]
    if not isinstance(value, str):
        return value
    text = visible_text(value)
    if len(text) > max_chars:
        raise ReadError(ReadCode.TRUNCATED)
    return text


def _members(value: Any, name: str) -> Iterator[str]:
    """Give the data as lines ``name=value``, so that one check covers log text and structured data.

    Each member that is not empty also gives ``name=x``. The name alone then decides, also for a value
    that is an object, a list or a quote. JSON text is not used here: its escapes and its closing quotes
    make a harmless text such as ``Enter password:`` look like an assignment.
    """
    if isinstance(value, dict):
        for key, item in value.items():
            # A line feed or a tab in a name must not separate it from its value.
            name = re.sub(r"[\n\t]", "", str(key))
            yield name if item in (None, "", {}, [], ()) else f"{name}=x"
            yield from _members(item, name)
    elif isinstance(value, (list, tuple)):
        # The complete name is already in a line of its own. To repeat a long name for each item would be slow.
        for item in value:
            yield from _members(item, name[-_MAX_LIST_NAME_CHARS:])
    elif value is not None:
        yield f"{name}={value}"


def _decode_escape(match: re.Match[str]) -> str:
    letter, *codes = match.groups()
    return {"n": "\n", "r": "\r", "t": "\t"}[letter] if letter else chr(int(codes[0] or codes[1], 16))


def _has_credentials(data: Any) -> bool:
    source = "\n".join(_members(data, "data"))
    # A program can write a control character as an escape. Its last letter must not hide the start of a token.
    views = {source, _ESCAPE.sub(_decode_escape, source)}
    # A hidden character or a colour sequence must not split a credential or join it to other text.
    return any(
        _CREDENTIALS.search(_MARKER.sub(filler, visible_multiline_text(text)))
        for filler in ("", " ")
        for text in views | {_TERMINAL_SEQUENCE.sub(filler, view) for view in views}
    )


def build_envelope(
    policy: Policy, request: ReadRequest, *, node: str, observed_at: int, data: str | dict[str, Any]
) -> dict[str, Any]:
    """Return the reply for *data*, or raise ``ReadError`` and return no part of it.

    Text is cut at the caps. Structured data has no safe cut, so data above a cap is refused with
    ``PVE_READ_TRUNCATED``. The credential check reads the data before the cut: a cut must not hide
    the part that identifies a credential. The caller must limit how much it collects.
    Data that has no JSON form, such as NaN or bytes, or that has too many levels is refused with
    ``PVE_READ_UNAVAILABLE``.
    """
    authorize_read(policy, request)
    max_chars = _limit(policy, "max_read_line_chars")
    is_metadata = request.risk_tier is RiskTier.R0
    max_bytes = _limit(policy, "max_inventory_bytes" if is_metadata else "max_diagnostic_bytes")
    if request.action == "backup.app_status":
        max_bytes = min(max_bytes, _APP_STATUS_BYTES)
    omitted_bytes = omitted_lines = 0
    try:
        if _has_credentials({"node": node, "data": data}):
            raise ReadError(ReadCode.SENSITIVE_BLOCKED)
        if isinstance(data, str):
            max_lines = _limit(policy, "max_read_lines")
            text, omitted_bytes, omitted_lines = _cap_text(data, max_lines, max_chars, max_bytes)
            shown: Any = {"text": text}
        else:
            shown = _visible_data(data, max_chars)
            if _size(json.dumps(shown, ensure_ascii=False, allow_nan=False, separators=(",", ":"))) > max_bytes:
                raise ReadError(ReadCode.TRUNCATED)
    except (RecursionError, TypeError, ValueError):
        raise ReadError(ReadCode.UNAVAILABLE) from None
    return {
        "schema": "pve-read.v1",
        "action": request.action,
        "target_kind": request.target_kind,
        "target_id": request.target_id,
        "node": visible_text(node),
        "observed_at": observed_at,
        "risk_tier": request.risk_tier.value,
        "truncated": omitted_bytes > 0,
        "omitted_bytes": omitted_bytes,
        "omitted_lines": omitted_lines,
        "untrusted_output": True,
        "data": shown,
    }

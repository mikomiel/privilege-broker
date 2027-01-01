"""Text conversion for every place that shows requester text to an approver."""

from __future__ import annotations

import re
import unicodedata

# Characters that render as nothing or as a blank although their category is a letter, mark or symbol.
_BLANK = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]"
)
_BLANK_CATEGORIES = frozenset({"Cc", "Cf", "Cn", "Co", "Cs", "Zl", "Zp", "Zs"})
#: The start of a code point ``⟦U+...⟧`` that a cut left at the end of a visible text.
CUT_CODE_POINT = re.compile("⟦[^⟧]*$")


def visible_text(text: str) -> str:
    """Replace each character without a visible glyph with its code point, for example ``⟦U+200B⟧``.

    The marker brackets are replaced too, so that plain text cannot imitate a marker.
    """
    if text.isascii() and text.isprintable():
        return text
    return "".join(
        f"⟦U+{ord(char):04X}⟧"
        if char in "⟦⟧" or _BLANK.match(char) or (char != " " and unicodedata.category(char) in _BLANK_CATEGORIES)
        else char
        for char in text
    )


def visible_multiline_text(text: str) -> str:
    """Apply ``visible_text``, but keep each line feed and each tab. For log text only."""
    return "".join(part if part in ("\n", "\t") else visible_text(part) for part in re.split("([\n\t])", text))

"""Recognize values that explicitly declare themselves to be placeholders."""

import re

_BRACKETED = re.compile(
    r"(?:<[A-Za-z][A-Za-z0-9_.-]*>|\[REDACTED\]|\*{3}REDACTED\*{3})",
    re.IGNORECASE,
)
_UPPERCASE_MARKER = re.compile(
    r"(?:"
    r"YOUR_[A-Z0-9]+(?:_[A-Z0-9]+)*_(?:HERE|VALUE)"
    r"|(?:REPLACE|INSERT)_[A-Z0-9]+(?:_[A-Z0-9]+)*_(?:HERE|VALUE)"
    r"|REPLACE_ME"
    r"|CHANGE_ME"
    r")"
)
_EXACT_MARKERS = frozenset({"changeme", "redacted"})


def is_explicit_placeholder(value: str) -> bool:
    """Return true only for a complete value with an explicit marker shape.

    Ordinary values containing words such as ``token`` or ``example`` are not
    placeholders. Keeping this strict prevents real credentials from being
    allowed merely because they use documentation-like words.
    """

    if not value or value != value.strip():
        return False
    return bool(
        _BRACKETED.fullmatch(value)
        or _UPPERCASE_MARKER.fullmatch(value)
        or value.casefold() in _EXACT_MARKERS
    )

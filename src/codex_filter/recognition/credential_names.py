"""Shared credential-role evidence used by local and cross-file analysis."""

import re

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NAME_PART = re.compile(r"[A-Za-z0-9]+")
_DIRECT_WORDS = frozenset(
    {"auth", "authorization", "credential", "passwd", "password", "secret"}
)
_KEY_PREFIXES = frozenset({"access", "api", "client", "private", "signing"})
_METADATA_WORDS = frozenset(
    {"count", "example", "hint", "label", "length", "name", "sample", "status"}
)


def is_credential_name(name: str | None) -> bool:
    """Recognize explicit credential roles while excluding metadata labels."""

    if not name:
        return False
    words = [
        part.casefold() for part in _NAME_PART.findall(_CAMEL_BOUNDARY.sub("_", name))
    ]
    if not words or any(word in _METADATA_WORDS for word in words):
        return False
    if any(word in _DIRECT_WORDS for word in words) or "token" in words:
        return True
    return "key" in words and any(prefix in words for prefix in _KEY_PREFIXES)

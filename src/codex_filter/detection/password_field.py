"""Find password values assigned to clearly named fields."""

import re

from codex_filter.models import ContentFragment, Finding
from codex_filter.recognition.placeholders import is_explicit_placeholder

_ASSIGNMENT_START = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_-]{0,79})"
    r"[ \t]*=(?!=)[ \t]*"
)
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEPARATORS = re.compile(r"[^A-Za-z0-9]+")
_PASSWORD_NAMES = frozenset({"password", "passwd"})


class PasswordFieldDetector:
    """Detect assigned password values using field names as evidence."""

    name = "password_field_v1"

    def detect(self, fragment: ContentFragment) -> list[Finding]:
        if not fragment.text:
            return []

        field_name = _last_pointer_token(fragment.json_pointer)
        if _is_password_field(field_name) and not _is_placeholder(fragment.text):
            return [
                _finding(fragment, 0, len(fragment.text), evidence="json_field_name")
            ]

        findings: list[Finding] = []
        for match in _ASSIGNMENT_START.finditer(fragment.text):
            if not _is_password_field(match.group("name")):
                continue

            span = _value_span(fragment.text, match.end())
            if span is None:
                continue

            start, end = span
            if _is_placeholder(fragment.text[start:end]):
                continue
            findings.append(
                _finding(fragment, start, end, evidence="assignment_field_name")
            )

        return findings


def _is_password_field(name: str) -> bool:
    separated = _CAMEL_BOUNDARY.sub("_", name)
    parts = _SEPARATORS.sub("_", separated).strip("_").casefold().split("_")
    return bool(parts) and parts[-1] in _PASSWORD_NAMES


def _last_pointer_token(pointer: str) -> str:
    if not pointer:
        return ""
    return pointer.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~")


def _value_span(text: str, start: int) -> tuple[int, int] | None:
    if start >= len(text) or text[start] in "\r\n;":
        return None

    if text[start] in "\"'":
        quote = text[start]
        value_start = start + 1
        index = value_start
        while index < len(text) and text[index] not in "\r\n":
            if text[index] == "\\" and index + 1 < len(text):
                index += 2
                continue
            if text[index] == quote:
                return (value_start, index) if index > value_start else None
            index += 1
        return (value_start, index) if index > value_start else None

    end = start
    while end < len(text) and not text[end].isspace() and text[end] != ";":
        end += 1
    return (start, end) if end > start else None


def _is_placeholder(value: str) -> bool:
    return is_explicit_placeholder(value)


def _finding(
    fragment: ContentFragment, start: int, end: int, *, evidence: str
) -> Finding:
    return Finding(
        category="password",
        detector=PasswordFieldDetector.name,
        confidence=0.9,
        json_pointer=fragment.json_pointer,
        start=start,
        end=end,
        evidence=(evidence,),
    )

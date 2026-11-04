"""Locate values worth inspecting without deciding whether they are sensitive."""

import re
from dataclasses import dataclass

from codex_filter.models import ContentFragment

_ASSIGNMENT = re.compile(
    r"(?<![\w$])(?P<name>[A-Za-z_$][\w$]*)[ \t]*=(?!=)[ \t]*"
)
_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")
_QUOTE_CHARS = frozenset("\"'`")
_BARE_END = frozenset(" \t\r\n;,)}]")


@dataclass(frozen=True, slots=True)
class CandidateValue:
    """A possible sensitive value, addressed in its original JSON string."""

    json_pointer: str
    start: int
    end: int
    variable_name: str | None = None

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise ValueError("candidate must have a non-empty span")


def collect_candidates(fragments: list[ContentFragment]) -> list[CandidateValue]:
    """Collect assignment values and literals; retain plain string leaves too.

    This is a broad input collector for a future local classifier, not a
    security detector. Its output must never be used to decide that a request
    is safe or that all possible secrets have been found.
    """

    candidates: list[CandidateValue] = []
    for fragment in fragments:
        text = fragment.text
        by_span: dict[tuple[int, int], CandidateValue] = {}
        quoted_spans = _quoted_values(text)
        assignment_spans: list[tuple[int, int]] = []

        for match in _ASSIGNMENT.finditer(text):
            if _inside_any(match.start(), quoted_spans) or _inside_any(
                match.start(), assignment_spans
            ):
                continue
            span = _assignment_value_span(text, match.end())
            if span is not None:
                assignment_spans.append(span)
                by_span[span] = CandidateValue(
                    fragment.json_pointer, *span, variable_name=match.group("name")
                )

        for start, end in quoted_spans:
            by_span.setdefault(
                (start, end), CandidateValue(fragment.json_pointer, start, end)
            )

        if not by_span and text.strip():
            start = len(text) - len(text.lstrip())
            end = len(text.rstrip())
            by_span[(start, end)] = CandidateValue(fragment.json_pointer, start, end)

        candidates.extend(by_span[span] for span in sorted(by_span))

    return candidates


def _inside_any(position: int, spans: list[tuple[int, int]]) -> bool:
    return any(start <= position < end for start, end in spans)


def _assignment_value_span(text: str, start: int) -> tuple[int, int] | None:
    if start >= len(text) or text[start] in "\r\n;":
        return None
    if text[start] in _QUOTE_CHARS:
        return _quoted_span(text, start)

    end = start
    while end < len(text) and text[end] not in _BARE_END:
        end += 1
    if end == start or text[start:end] in {"null", "undefined"}:
        return None
    return start, end


def _quoted_values(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    index = 0
    while index < len(text):
        if text[index] not in _QUOTE_CHARS:
            index += 1
            continue
        span = _quoted_span(text, index)
        if span is None:
            index += 1
            continue
        spans.append(span)
        index = span[1] + 1
    return spans


def _quoted_span(text: str, opening: int) -> tuple[int, int] | None:
    quote = text[opening]
    index = opening + 1
    while index < len(text):
        if text[index] == "\\" and index + 1 < len(text):
            index += 2
            continue
        if text[index] == quote:
            return (opening + 1, index) if index > opening + 1 else None
        if text[index] in "\r\n" and quote != "`":
            return None
        index += 1
    return None


def identifier_occurrences(text: str, name: str) -> list[tuple[int, int]]:
    """Return whole identifier uses; matching names alone is not data flow."""

    return [
        (match.start(), match.end())
        for match in _IDENTIFIER.finditer(text)
        if match.group() == name
    ]

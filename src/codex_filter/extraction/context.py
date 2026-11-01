"""Gather bounded code context around candidate values for local inspection."""

from dataclasses import dataclass

from codex_filter.extraction.candidates import CandidateValue, identifier_occurrences
from codex_filter.models import ContentFragment

_WINDOW_RADIUS = 160
_MAX_WINDOWS = 8


@dataclass(frozen=True, slots=True)
class ContextWindow:
    """A slice of an original fragment, without copying its content."""

    json_pointer: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class CandidateContext:
    """A value and nearby evidence, addressed by source offsets."""

    candidate: CandidateValue
    windows: tuple[ContextWindow, ...]


def build_contexts(
    fragments: list[ContentFragment], candidates: list[CandidateValue]
) -> list[CandidateContext]:
    """Add the candidate's line and nearby uses of its variable name.

    Related uses are limited to the same fragment: a repeated identifier in a
    different file or message may refer to a different value.
    """

    by_pointer = {fragment.json_pointer: fragment for fragment in fragments}
    contexts: list[CandidateContext] = []

    for candidate in candidates:
        fragment = by_pointer.get(candidate.json_pointer)
        if fragment is None or candidate.end > len(fragment.text):
            raise ValueError("candidate does not belong to the supplied fragments")

        text = fragment.text
        positions = [(candidate.start, candidate.end)]
        if candidate.variable_name is not None:
            positions.extend(
                identifier_occurrences(text, candidate.variable_name)
            )

        windows: list[ContextWindow] = []
        seen_lines: set[tuple[int, int]] = set()
        for start, end in positions:
            line_start = text.rfind("\n", 0, start) + 1
            line_end = text.find("\n", end)
            if line_end == -1:
                line_end = len(text)
            line = (line_start, line_end)
            if line in seen_lines:
                continue
            seen_lines.add(line)

            window_start = max(line_start, start - _WINDOW_RADIUS)
            window_end = min(line_end, end + _WINDOW_RADIUS)
            windows.append(
                ContextWindow(candidate.json_pointer, window_start, window_end)
            )
            if len(windows) == _MAX_WINDOWS:
                break

        contexts.append(CandidateContext(candidate, tuple(windows)))

    return contexts

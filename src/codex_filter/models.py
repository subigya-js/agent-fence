"""Shared data shapes for request extraction and sensitive-data detection."""

from dataclasses import dataclass
from enum import StrEnum
from math import isfinite


class SourceType(StrEnum):
    """Where a text fragment came from in the agent conversation."""

    USER_INPUT = "user_input"
    SYSTEM_INSTRUCTION = "system_instruction"
    TOOL_OUTPUT = "tool_output"
    CONVERSATION = "conversation"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class ContentFragment:
    """One string and its location in the original JSON request."""

    text: str
    json_pointer: str
    source_type: SourceType = SourceType.UNKNOWN

    def __post_init__(self) -> None:
        _check_json_pointer(self.json_pointer)


@dataclass(frozen=True, slots=True)
class Finding:
    """A detector's evidence about a span of a request string.

    A finding stores offsets, never a copy of the sensitive value.
    """

    category: str
    detector: str
    confidence: float
    json_pointer: str
    start: int
    end: int
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.category:
            raise ValueError("category must not be empty")
        if not self.detector:
            raise ValueError("detector must not be empty")
        if not isfinite(self.confidence) or not 0 <= self.confidence <= 1:
            raise ValueError("confidence must be a finite number between 0 and 1")
        _check_json_pointer(self.json_pointer)
        if self.start < 0 or self.end <= self.start:
            raise ValueError("start and end must describe a non-empty span")


@dataclass(frozen=True, slots=True)
class UncertainCandidate:
    """A span whose safety could not be established, without copying its value."""

    detector: str
    json_pointer: str
    start: int
    end: int
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.detector:
            raise ValueError("detector must not be empty")
        _check_json_pointer(self.json_pointer)
        if self.start < 0 or self.end <= self.start:
            raise ValueError("start and end must describe a non-empty span")


def _check_json_pointer(pointer: str) -> None:
    """Accept the root pointer or a path rooted in the JSON document."""

    if pointer and not pointer.startswith("/"):
        raise ValueError("json_pointer must be empty or start with '/'")

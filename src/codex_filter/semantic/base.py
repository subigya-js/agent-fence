"""Model-independent contract for classifying a candidate in code context."""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

from codex_filter.extraction.context import CandidateContext
from codex_filter.models import ContentFragment
from codex_filter.semantic.evidence import CodeEvidence, extract_javascript_evidence


class SemanticLabel(StrEnum):
    """A classifier may abstain when available context is insufficient."""

    SENSITIVE = "sensitive"
    NOT_SENSITIVE = "not_sensitive"
    UNCERTAIN = "uncertain"


class SensitiveKind(StrEnum):
    """Broad roles; precise replacement labels can be added after evaluation."""

    CREDENTIAL = "credential"
    PERSONAL_DATA = "personal_data"
    PROPRIETARY_DATA = "proprietary_data"
    OTHER = "other_sensitive"


@dataclass(frozen=True, slots=True)
class SemanticInput:
    """The bounded local-model input, with raw content hidden from repr."""

    json_pointer: str
    start: int
    end: int
    variable_name: str | None
    value: str = field(repr=False)
    context: tuple[str, ...] = field(repr=False)
    evidence: tuple[CodeEvidence, ...] = ()


@dataclass(frozen=True, slots=True)
class SemanticVerdict:
    """A constrained classification, without free-form model explanations."""

    label: SemanticLabel
    kind: SensitiveKind | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.label, SemanticLabel):
            raise TypeError("label must be a SemanticLabel")
        if self.kind is not None and not isinstance(self.kind, SensitiveKind):
            raise TypeError("kind must be a SensitiveKind")
        if (self.label is SemanticLabel.SENSITIVE) != (self.kind is not None):
            raise ValueError("kind is required exactly when label is sensitive")


class SemanticClassifier(Protocol):
    """A local implementation classifies one candidate and its context."""

    def classify(self, sample: SemanticInput) -> SemanticVerdict: ...


def prepare_semantic_input(
    fragment: ContentFragment, candidate_context: CandidateContext
) -> SemanticInput:
    """Read referenced source spans only when preparing a local model call."""

    candidate = candidate_context.candidate
    if (
        candidate.json_pointer != fragment.json_pointer
        or candidate.start < 0
        or candidate.end > len(fragment.text)
    ):
        raise ValueError("candidate does not belong to the fragment")

    windows: list[str] = []
    for window in candidate_context.windows:
        if (
            window.json_pointer != fragment.json_pointer
            or window.start < 0
            or window.end > len(fragment.text)
            or window.end <= window.start
        ):
            raise ValueError("context window does not belong to the fragment")
        windows.append(fragment.text[window.start : window.end])

    if not windows:
        raise ValueError("candidate needs at least one context window")

    return SemanticInput(
        json_pointer=candidate.json_pointer,
        start=candidate.start,
        end=candidate.end,
        variable_name=candidate.variable_name,
        value=fragment.text[candidate.start : candidate.end],
        context=tuple(windows),
        evidence=extract_javascript_evidence(fragment.text, candidate),
    )

"""Convert local semantic verdicts into standard detection records."""

from collections.abc import Collection
from dataclasses import dataclass, replace

from codex_filter.extraction.candidates import collect_candidates
from codex_filter.extraction.context import build_contexts
from codex_filter.models import ContentFragment, Finding, UncertainCandidate
from codex_filter.semantic.base import (
    SemanticClassifier,
    SemanticInput,
    SemanticLabel,
    SemanticVerdict,
    prepare_semantic_input,
)

_SEMANTIC_CONFIDENCE = 0.75


@dataclass(frozen=True, slots=True)
class SemanticDetectionResult:
    """Semantic findings and candidates that could not be classified safely."""

    findings: tuple[Finding, ...] = ()
    uncertainties: tuple[UncertainCandidate, ...] = ()


class SemanticDetector:
    """Inspect uncovered candidates and bridge verdicts to detection records."""

    name = "semantic_v1"

    def __init__(self, classifier: SemanticClassifier) -> None:
        self._classifier = classifier

    def scan(
        self,
        fragment: ContentFragment,
        *,
        covered_by: Collection[Finding] = (),
    ) -> SemanticDetectionResult:
        """Classify candidates not fully covered by deterministic findings."""

        coverage = _coverage(fragment, covered_by)
        masked_text = _mask(fragment.text, coverage)
        candidates = [
            candidate
            for candidate in collect_candidates([fragment])
            if not _fully_covered(candidate.start, candidate.end, coverage)
        ]
        contexts = build_contexts([fragment], candidates)
        findings: list[Finding] = []
        uncertainties: list[UncertainCandidate] = []

        for context in contexts:
            sample = prepare_semantic_input(fragment, context)
            partially_covered = any(
                start < sample.end and end > sample.start for start, end in coverage
            )
            # Preserve character offsets and syntax evidence while removing
            # already-accounted-for values from both candidate and context.
            sample = replace(
                sample,
                value=masked_text[sample.start : sample.end],
                context=tuple(
                    masked_text[window.start : window.end]
                    for window in context.windows
                ),
            )
            try:
                verdict = self._classifier.classify(sample)
                if not isinstance(verdict, SemanticVerdict):
                    raise TypeError("classifier returned an invalid verdict")
            except Exception:
                # Classifier exceptions may contain raw input. A failed local
                # classification remains unresolved and its message is hidden.
                uncertainties.append(_uncertain(self.name, sample))
                continue

            if verdict.label is SemanticLabel.SENSITIVE:
                if verdict.kind is None:  # Defensive check for custom classifiers.
                    uncertainties.append(_uncertain(self.name, sample))
                    continue
                if partially_covered:
                    # A broad verdict cannot locate an additional secret in
                    # the uncovered portion. Preserve it for blocking rather
                    # than dismissing it or replacing the entire container.
                    uncertainties.append(_uncertain(self.name, sample))
                    continue
                findings.append(
                    Finding(
                        category=verdict.kind.value,
                        detector=self.name,
                        confidence=_SEMANTIC_CONFIDENCE,
                        json_pointer=sample.json_pointer,
                        start=sample.start,
                        end=sample.end,
                        evidence=("semantic_adjudication", *_evidence_kinds(sample)),
                    )
                )
            elif verdict.label is SemanticLabel.UNCERTAIN:
                uncertainties.append(_uncertain(self.name, sample))

        return SemanticDetectionResult(tuple(findings), tuple(uncertainties))


def _coverage(
    fragment: ContentFragment, findings: Collection[Finding]
) -> tuple[tuple[int, int], ...]:
    spans: list[tuple[int, int]] = []
    for finding in findings:
        if finding.json_pointer != fragment.json_pointer:
            continue
        if finding.end > len(fragment.text):
            raise ValueError("coverage finding exceeds fragment bounds")
        spans.append((finding.start, finding.end))

    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return tuple(merged)


def _fully_covered(
    start: int, end: int, coverage: tuple[tuple[int, int], ...]
) -> bool:
    return any(left <= start and right >= end for left, right in coverage)


def _mask(text: str, coverage: tuple[tuple[int, int], ...]) -> str:
    characters = list(text)
    for start, end in coverage:
        for index in range(start, end):
            if characters[index] not in "\r\n":
                characters[index] = " "
    return "".join(characters)


def _evidence_kinds(sample: SemanticInput) -> tuple[str, ...]:
    # Kept separate from finding creation so evidence records contain only
    # structural labels, never variable names or raw context.
    return tuple(sorted({f"syntax:{item.kind.value}" for item in sample.evidence}))


def _uncertain(detector: str, sample: SemanticInput) -> UncertainCandidate:
    return UncertainCandidate(
        detector=detector,
        json_pointer=sample.json_pointer,
        start=sample.start,
        end=sample.end,
        evidence=("semantic_abstention", *_evidence_kinds(sample)),
    )

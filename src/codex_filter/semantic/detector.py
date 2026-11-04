"""Convert local semantic verdicts into standard detection records."""

from collections.abc import Collection
from dataclasses import dataclass

from codex_filter.extraction.candidates import collect_candidates
from codex_filter.extraction.context import build_contexts
from codex_filter.models import ContentFragment, Finding, UncertainCandidate
from codex_filter.semantic.base import (
    SemanticClassifier,
    SemanticInput,
    SemanticLabel,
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

        candidates = [
            candidate
            for candidate in collect_candidates([fragment])
            if not _fully_covered(
                candidate.start,
                candidate.end,
                fragment.json_pointer,
                covered_by,
            )
        ]
        contexts = build_contexts([fragment], candidates)
        findings: list[Finding] = []
        uncertainties: list[UncertainCandidate] = []

        for context in contexts:
            sample = prepare_semantic_input(fragment, context)
            try:
                verdict = self._classifier.classify(sample)
            except Exception:
                # Classifier exceptions may contain raw input. A failed local
                # classification remains unresolved and its message is hidden.
                uncertainties.append(_uncertain(self.name, sample))
                continue

            if verdict.label is SemanticLabel.SENSITIVE:
                if verdict.kind is None:  # Defensive check for custom classifiers.
                    uncertainties.append(_uncertain(self.name, sample))
                    continue
                if _same_category_overlap(
                    sample.start,
                    sample.end,
                    sample.json_pointer,
                    verdict.kind.value,
                    covered_by,
                ):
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


def _fully_covered(
    start: int, end: int, json_pointer: str, findings: Collection[Finding]
) -> bool:
    return any(
        item.json_pointer == json_pointer and item.start <= start and item.end >= end
        for item in findings
    )


def _same_category_overlap(
    start: int,
    end: int,
    json_pointer: str,
    category: str,
    findings: Collection[Finding],
) -> bool:
    return any(
        item.json_pointer == json_pointer
        and item.category == category
        and item.start < end
        and item.end > start
        for item in findings
    )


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

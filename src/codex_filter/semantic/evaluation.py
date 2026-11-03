"""Run labeled coding examples against any future local classifier."""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from codex_filter.extraction.candidates import collect_candidates
from codex_filter.extraction.context import build_contexts
from codex_filter.models import ContentFragment
from codex_filter.semantic.base import (
    SemanticClassifier,
    SemanticLabel,
    SemanticVerdict,
    SensitiveKind,
    prepare_semantic_input,
)


@dataclass(frozen=True, slots=True)
class EvaluationCase:
    """One synthetic target value and its expected semantic classification."""

    case_id: str
    json_pointer: str
    target_value: str = field(repr=False)
    text: str = field(repr=False)
    expected: SemanticVerdict


@dataclass(frozen=True, slots=True)
class EvaluationOutcome:
    """One case result; None means candidate collection missed the value."""

    case_id: str
    expected: SemanticVerdict
    actual: SemanticVerdict | None

    @property
    def correct(self) -> bool:
        return self.actual == self.expected


@dataclass(frozen=True, slots=True)
class EvaluationSummary:
    """Separate collection misses from model classification errors."""

    total: int
    correct: int
    collector_misses: int
    false_positives: int
    false_negatives: int
    abstentions: int


def load_cases(path: Path) -> list[EvaluationCase]:
    """Load synthetic evaluation examples from a local JSON file."""

    records: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    return [
        EvaluationCase(
            case_id=record["id"],
            json_pointer=record["pointer"],
            target_value=record["target"],
            text=record["text"],
            expected=SemanticVerdict(
                SemanticLabel(record["label"]),
                SensitiveKind(record["kind"]) if "kind" in record else None,
            ),
        )
        for record in records
    ]


def evaluate_cases(
    classifier: SemanticClassifier, cases: list[EvaluationCase]
) -> list[EvaluationOutcome]:
    """Measure collection and classification separately, without forwarding data."""

    outcomes: list[EvaluationOutcome] = []
    for case in cases:
        fragment = ContentFragment(case.text, case.json_pointer)
        candidates = collect_candidates([fragment])
        matches = [
            candidate
            for candidate in candidates
            if case.text[candidate.start : candidate.end] == case.target_value
        ]
        if len(matches) > 1:
            raise ValueError(f"case {case.case_id!r} has an ambiguous target value")
        if not matches:
            outcomes.append(EvaluationOutcome(case.case_id, case.expected, None))
            continue

        context = build_contexts([fragment], matches)[0]
        sample = prepare_semantic_input(fragment, context)
        actual = classifier.classify(sample)
        if not isinstance(actual, SemanticVerdict):
            raise TypeError("classifier must return a SemanticVerdict")
        outcomes.append(EvaluationOutcome(case.case_id, case.expected, actual))

    return outcomes


def summarize_outcomes(outcomes: list[EvaluationOutcome]) -> EvaluationSummary:
    """Count distinct failure modes; expected-uncertain cases remain in total."""

    return EvaluationSummary(
        total=len(outcomes),
        correct=sum(item.correct for item in outcomes),
        collector_misses=sum(item.actual is None for item in outcomes),
        false_positives=sum(
            item.expected.label is SemanticLabel.NOT_SENSITIVE
            and item.actual is not None
            and item.actual.label is SemanticLabel.SENSITIVE
            for item in outcomes
        ),
        false_negatives=sum(
            item.expected.label is SemanticLabel.SENSITIVE
            and (
                item.actual is None
                or item.actual.label is SemanticLabel.NOT_SENSITIVE
            )
            for item in outcomes
        ),
        abstentions=sum(
            item.actual is not None
            and item.actual.label is SemanticLabel.UNCERTAIN
            for item in outcomes
        ),
    )

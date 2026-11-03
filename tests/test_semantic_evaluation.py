"""Synthetic semantic cases and a model-independent evaluation contract."""

from pathlib import Path

import pytest

from codex_filter.semantic.base import (
    SemanticInput,
    SemanticLabel,
    SemanticVerdict,
    SensitiveKind,
)
from codex_filter.semantic.evaluation import (
    EvaluationCase,
    EvaluationOutcome,
    evaluate_cases,
    load_cases,
    summarize_outcomes,
)

_CASES_PATH = Path(__file__).parent / "fixtures" / "semantic_cases.json"
_HOLDOUT_PATH = Path(__file__).parent / "fixtures" / "semantic_holdout.json"
_ADJUDICATION_HOLDOUT_PATH = (
    Path(__file__).parent / "fixtures" / "semantic_adjudication_holdout.json"
)


def _load_cases() -> list[EvaluationCase]:
    return load_cases(_CASES_PATH)


class RecordingClassifier:
    def __init__(self, verdict: SemanticVerdict) -> None:
        self.verdict = verdict
        self.seen: list[SemanticInput] = []

    def classify(self, sample: SemanticInput) -> SemanticVerdict:
        self.seen.append(sample)
        return self.verdict


def test_every_fixture_target_is_reachable_by_collector() -> None:
    cases = [
        *_load_cases(),
        *load_cases(_HOLDOUT_PATH),
        *load_cases(_ADJUDICATION_HOLDOUT_PATH),
    ]
    classifier = RecordingClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))

    outcomes = evaluate_cases(classifier, cases)

    assert len(cases) == 30
    assert all(outcome.actual is not None for outcome in outcomes)
    assert len(classifier.seen) == len(cases)
    assert len({case.case_id for case in cases}) == len(cases)
    assert all(sample.context for sample in classifier.seen)


def test_evaluation_reports_misses_and_wrong_verdicts() -> None:
    cases = [
        EvaluationCase(
            "harmless",
            "/prompt",
            "ordinary",
            'const status = "ordinary";',
            SemanticVerdict(SemanticLabel.NOT_SENSITIVE),
        ),
        EvaluationCase(
            "missed",
            "/prompt",
            "missing-target",
            "const status = 'ordinary';",
            SemanticVerdict(SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL),
        ),
    ]
    classifier = RecordingClassifier(SemanticVerdict(SemanticLabel.NOT_SENSITIVE))

    outcomes = evaluate_cases(classifier, cases)

    assert [outcome.correct for outcome in outcomes] == [True, False]
    assert outcomes[1].actual is None
    assert len(classifier.seen) == 1
    assert "ordinary" not in repr(classifier.seen[0])
    summary = summarize_outcomes(outcomes)
    assert (summary.total, summary.correct, summary.collector_misses) == (2, 1, 1)
    assert summary.false_negatives == 1


def test_vague_value_model_input_contains_its_database_use() -> None:
    case = next(
        item for item in _load_cases() if item.case_id == "js_vague_database_password"
    )
    classifier = RecordingClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))

    evaluate_cases(classifier, [case])

    sample = classifier.seen[0]
    assert sample.variable_name == "THIS"
    assert sample.value == "synthetic-db-value-47"
    assert any(
        "connectToDatabase({ password: THIS })" in part for part in sample.context
    )


def test_summary_separates_false_positives_and_abstentions() -> None:
    sensitive = SemanticVerdict(SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL)
    harmless = SemanticVerdict(SemanticLabel.NOT_SENSITIVE)
    uncertain = SemanticVerdict(SemanticLabel.UNCERTAIN)
    outcomes = [
        EvaluationOutcome("false_positive", harmless, sensitive),
        EvaluationOutcome("false_negative", sensitive, harmless),
        EvaluationOutcome("uncertain", sensitive, uncertain),
    ]

    summary = summarize_outcomes(outcomes)

    assert (summary.false_positives, summary.false_negatives, summary.abstentions) == (
        1,
        1,
        1,
    )


@pytest.mark.parametrize(
    ("label", "kind"),
    [
        (SemanticLabel.SENSITIVE, None),
        (SemanticLabel.NOT_SENSITIVE, SensitiveKind.CREDENTIAL),
    ],
)
def test_verdict_rejects_inconsistent_kind(
    label: SemanticLabel, kind: SensitiveKind | None
) -> None:
    with pytest.raises(ValueError, match="kind is required"):
        SemanticVerdict(label, kind)

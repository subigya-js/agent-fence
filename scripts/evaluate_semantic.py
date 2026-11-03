"""Evaluate a local Ollama model using synthetic coding examples only."""

import argparse
from pathlib import Path
from time import perf_counter

from codex_filter.semantic.adjudicator import SemanticAdjudicator
from codex_filter.semantic.base import SemanticClassifier
from codex_filter.semantic.evaluation import (
    evaluate_cases,
    load_cases,
    summarize_outcomes,
)
from codex_filter.semantic.ollama import OllamaSemanticClassifier

_DEFAULT_CASES = (
    Path(__file__).resolve().parents[1] / "tests/fixtures/semantic_cases.json"
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="qwen3.5:4b")
    parser.add_argument("--cases", type=Path, default=_DEFAULT_CASES)
    parser.add_argument(
        "--raw-model",
        action="store_true",
        help="evaluate the model without deterministic adjudication",
    )
    arguments = parser.parse_args()

    cases = load_cases(arguments.cases)
    model = OllamaSemanticClassifier(model=arguments.model)
    classifier: SemanticClassifier = (
        model if arguments.raw_model else SemanticAdjudicator(model)
    )
    started = perf_counter()
    outcomes = evaluate_cases(classifier, cases)
    elapsed = perf_counter() - started
    summary = summarize_outcomes(outcomes)

    for outcome in outcomes:
        actual = outcome.actual
        answer = "collector_miss" if actual is None else actual.label.value
        kind = "" if actual is None or actual.kind is None else f"/{actual.kind.value}"
        result = "ok" if outcome.correct else "wrong"
        print(f"{outcome.case_id}: {answer}{kind} ({result})")

    print(
        f"correct={summary.correct}/{summary.total} "
        f"collector_misses={summary.collector_misses} "
        f"false_positives={summary.false_positives} "
        f"false_negatives={summary.false_negatives} "
        f"abstentions={summary.abstentions} "
        f"elapsed_seconds={elapsed:.2f}"
    )


if __name__ == "__main__":
    main()

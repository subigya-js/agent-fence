"""Secure default decisions for findings and semantic uncertainty."""

from codex_filter.detection import DetectionResult
from codex_filter.models import Finding, UncertainCandidate
from codex_filter.policy import BuiltInPolicy, PolicyAction


def test_overlapping_findings_become_one_deterministic_replacement() -> None:
    detection = DetectionResult(
        findings=(
            Finding("password", "password_v1", 0.9, "/input", 5, 20),
            Finding("jwt", "jwt_v1", 0.95, "/input", 5, 20),
        )
    )

    evaluation = BuiltInPolicy().evaluate(detection)

    assert len(evaluation.decisions) == 1
    decision = evaluation.decisions[0]
    assert decision.action is PolicyAction.REPLACE
    assert decision.replacement == "<jwt>"
    assert decision.categories == ("jwt", "password")
    assert not evaluation.blocked


def test_unknown_sensitive_category_uses_safe_generic_placeholder() -> None:
    finding = Finding("custom_secret", "custom_v1", 0.8, "/input", 0, 5)

    decision = BuiltInPolicy().evaluate(
        DetectionResult(findings=(finding,))
    ).decisions[0]

    assert decision.replacement == "<sensitive>"


def test_uncertainty_creates_block_decision() -> None:
    uncertain = UncertainCandidate("semantic_v1", "/input", 2, 12)

    evaluation = BuiltInPolicy().evaluate(
        DetectionResult(uncertainties=(uncertain,))
    )

    assert evaluation.blocked
    assert evaluation.decisions[0].action is PolicyAction.BLOCK
    assert evaluation.decisions[0].replacement is None

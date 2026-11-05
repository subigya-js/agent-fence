"""End-to-end built-in enforcement and post-transformation validation."""

import pytest

from codex_filter.detection import DetectionResult, build_default_pipeline
from codex_filter.enforcement import (
    EnforcementStatus,
    PrivacyEnforcer,
)
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.models import ContentFragment, Finding, UncertainCandidate
from codex_filter.semantic.base import (
    SemanticInput,
    SemanticLabel,
    SemanticVerdict,
    SensitiveKind,
)


class HarmlessClassifier:
    def classify(self, sample: SemanticInput) -> SemanticVerdict:
        return SemanticVerdict(SemanticLabel.NOT_SENSITIVE)


class UncertainClassifier:
    def __init__(self) -> None:
        self.calls = 0

    def classify(self, sample: SemanticInput) -> SemanticVerdict:
        self.calls += 1
        return SemanticVerdict(SemanticLabel.UNCERTAIN)


def test_detects_replaces_and_validates_before_forwarding() -> None:
    payload: JsonValue = {"input": "DATABASE_PASSWORD=actual-password"}
    enforcer = PrivacyEnforcer(build_default_pipeline(HarmlessClassifier()))

    result = enforcer.enforce(payload)

    assert result.status is EnforcementStatus.SANITIZED
    assert result.can_forward
    assert result.payload == {"input": "DATABASE_PASSWORD=<password>"}
    assert payload == {"input": "DATABASE_PASSWORD=actual-password"}
    assert result.validation_detection is not None
    assert result.validation_detection.is_clear
    assert "actual-password" not in repr(result)


def test_clean_request_is_allowed_after_validation() -> None:
    payload: JsonValue = {"input": 'const status = "ready";'}

    result = PrivacyEnforcer(
        build_default_pipeline(HarmlessClassifier())
    ).enforce(payload)

    assert result.status is EnforcementStatus.ALLOWED
    assert result.can_forward
    assert result.payload == payload


def test_url_replacement_preserves_url_when_remaining_content_is_harmless() -> None:
    payload: JsonValue = {
        "input": 'fetch("https://service.test/run?api_key=actual-value&mode=fast")'
    }
    classifier = HarmlessClassifier()

    result = PrivacyEnforcer(
        build_default_pipeline(classifier)
    ).enforce(payload)

    assert result.status is EnforcementStatus.SANITIZED
    assert result.payload == {
        "input": 'fetch("https://service.test/run?api_key=<credential>&mode=fast")'
    }
    assert result.can_forward


def test_url_with_known_secret_and_unresolved_payload_blocks() -> None:
    payload: JsonValue = {
        "input": 'fetch("https://host?api_key=FIRST_SECRET&payload=SECOND_SECRET")'
    }
    classifier = UncertainClassifier()

    result = PrivacyEnforcer(build_default_pipeline(classifier)).enforce(payload)

    assert result.status is EnforcementStatus.BLOCKED
    assert result.payload is None
    assert result.initial_detection.findings
    assert result.initial_detection.uncertainties
    assert classifier.calls == 1


def test_placeholder_next_to_unresolved_payload_blocks() -> None:
    payload: JsonValue = {
        "input": 'fetch("https://host?api_key=<credential>&payload=SECOND_SECRET")'
    }
    classifier = UncertainClassifier()

    result = PrivacyEnforcer(build_default_pipeline(classifier)).enforce(payload)

    assert result.status is EnforcementStatus.BLOCKED
    assert result.payload is None
    assert result.initial_detection.uncertainties
    assert classifier.calls == 1


@pytest.mark.parametrize("first_value", ["FIRST_SECRET", "<credential>"])
def test_second_secret_cannot_be_dismissed_by_first_value(first_value: str) -> None:
    class ResidualClassifier:
        def classify(self, sample: SemanticInput) -> SemanticVerdict:
            assert "FIRST_SECRET" not in sample.value
            assert "SECOND_SECRET" in sample.value
            return SemanticVerdict(
                SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL
            )

    payload: JsonValue = {
        "input": f'fetch("https://host?api_key={first_value}&payload=SECOND_SECRET")'
    }

    result = PrivacyEnforcer(
        build_default_pipeline(ResidualClassifier())
    ).enforce(payload)

    # A partly covered sensitive candidate remains unresolved. A candidate
    # with no covered spans may instead be conservatively replaced in full.
    # Neither path may return a payload containing the second secret.
    if first_value == "FIRST_SECRET":
        assert not result.can_forward
        assert result.payload is None
    else:
        assert result.status is EnforcementStatus.SANITIZED
        assert result.payload == {"input": 'fetch("<credential>")'}


class UncertainScanner:
    def scan(self, fragments: tuple[ContentFragment, ...]) -> DetectionResult:
        return DetectionResult(
            uncertainties=(UncertainCandidate("semantic_v1", "/input", 0, 6),)
        )


def test_uncertainty_blocks_without_returning_payload() -> None:
    result = PrivacyEnforcer(UncertainScanner()).enforce({"input": "secret"})

    assert result.status is EnforcementStatus.BLOCKED
    assert not result.can_forward
    assert result.payload is None


class ValidationFailureScanner:
    def __init__(self) -> None:
        self.calls = 0

    def scan(self, fragments: tuple[ContentFragment, ...]) -> DetectionResult:
        self.calls += 1
        if self.calls == 1:
            return DetectionResult(
                findings=(Finding("credential", "test", 1.0, "/input", 0, 6),)
            )
        return DetectionResult(
            findings=(Finding("credential", "test", 1.0, "/input", 0, 12),)
        )


def test_failed_final_validation_discards_transformed_payload() -> None:
    scanner = ValidationFailureScanner()

    result = PrivacyEnforcer(scanner).enforce({"input": "secret"})

    assert scanner.calls == 2
    assert result.status is EnforcementStatus.BLOCKED
    assert not result.can_forward
    assert result.payload is None
    assert result.validation_detection is not None


@pytest.mark.parametrize(
    "faulty_output",
    [
        {"input": "secret"},
        {"input": "<jwt>"},
        {"renamed": "<credential>"},
        {"input": "<credential>", "unexpected": True},
    ],
)
def test_verification_blocks_faulty_transformer_before_rescan(
    monkeypatch: pytest.MonkeyPatch, faulty_output: JsonValue
) -> None:
    scanner = ValidationFailureScanner()

    def faulty_transform(
        payload: JsonValue, decisions: tuple[object, ...]
    ) -> JsonValue:
        return faulty_output

    monkeypatch.setattr("codex_filter.enforcement.apply_replacements", faulty_transform)

    result = PrivacyEnforcer(scanner).enforce({"input": "secret"})

    assert result.status is EnforcementStatus.BLOCKED
    assert not result.can_forward
    assert result.payload is None
    assert scanner.calls == 1
    assert result.validation_detection is None

"""End-to-end built-in enforcement and post-transformation validation."""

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


def test_url_replacement_preserves_url_and_validates_without_model_guess() -> None:
    payload: JsonValue = {
        "input": 'fetch("https://service.test/run?api_key=actual-value&mode=fast")'
    }
    classifier = UncertainClassifier()

    result = PrivacyEnforcer(
        build_default_pipeline(classifier)
    ).enforce(payload)

    assert result.status is EnforcementStatus.SANITIZED
    assert result.payload == {
        "input": 'fetch("https://service.test/run?api_key=<credential>&mode=fast")'
    }
    assert result.can_forward
    assert classifier.calls == 0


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

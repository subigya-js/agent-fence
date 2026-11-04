"""Bridge adjudicated semantic verdicts into standard detection records."""

from codex_filter.models import ContentFragment, Finding
from codex_filter.semantic.base import (
    SemanticInput,
    SemanticLabel,
    SemanticVerdict,
    SensitiveKind,
)
from codex_filter.semantic.detector import SemanticDetector


class StubClassifier:
    def __init__(self, verdict: SemanticVerdict) -> None:
        self.verdict = verdict
        self.seen: list[SemanticInput] = []

    def classify(self, sample: SemanticInput) -> SemanticVerdict:
        self.seen.append(sample)
        return self.verdict


class FailingClassifier:
    def classify(self, sample: SemanticInput) -> SemanticVerdict:
        raise RuntimeError(f"failed on {sample.value}")


def test_sensitive_verdict_becomes_exact_standard_finding() -> None:
    text = 'const item = "opaque-value"; client.login({ secret: item });'
    classifier = StubClassifier(
        SemanticVerdict(SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL)
    )

    result = SemanticDetector(classifier).scan(ContentFragment(text, "/prompt"))

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.category == "credential"
    assert finding.detector == "semantic_v1"
    assert text[finding.start : finding.end] == "opaque-value"
    assert "opaque-value" not in repr(result)
    assert result.uncertainties == ()


def test_not_sensitive_verdict_produces_no_record() -> None:
    classifier = StubClassifier(SemanticVerdict(SemanticLabel.NOT_SENSITIVE))

    result = SemanticDetector(classifier).scan(
        ContentFragment('const status = "ready";', "/prompt")
    )

    assert result.findings == ()
    assert result.uncertainties == ()


def test_uncertain_verdict_is_preserved_without_raw_value() -> None:
    classifier = StubClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))
    text = 'const item = "unknown-value";'

    result = SemanticDetector(classifier).scan(ContentFragment(text, "/prompt"))

    assert result.findings == ()
    assert len(result.uncertainties) == 1
    unresolved = result.uncertainties[0]
    assert text[unresolved.start : unresolved.end] == "unknown-value"
    assert "unknown-value" not in repr(result)


def test_classifier_failure_becomes_uncertain_without_exposing_error() -> None:
    text = 'const item = "private-value";'

    result = SemanticDetector(FailingClassifier()).scan(
        ContentFragment(text, "/prompt")
    )

    assert len(result.uncertainties) == 1
    assert "private-value" not in repr(result)


def test_fully_covered_candidate_does_not_call_classifier() -> None:
    text = "DATABASE_PASSWORD=known-secret"
    classifier = StubClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))
    covered = Finding(
        "password", "password_field_v1", 0.9, "/prompt", 18, len(text)
    )

    result = SemanticDetector(classifier).scan(
        ContentFragment(text, "/prompt"), covered_by=(covered,)
    )

    assert result.findings == ()
    assert result.uncertainties == ()
    assert classifier.seen == []


def test_finding_from_another_fragment_does_not_suppress_candidate() -> None:
    text = "DATABASE_PASSWORD=known-secret"
    classifier = StubClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))
    unrelated = Finding(
        "password", "password_field_v1", 0.9, "/other", 18, len(text)
    )

    result = SemanticDetector(classifier).scan(
        ContentFragment(text, "/prompt"), covered_by=(unrelated,)
    )

    assert len(result.uncertainties) == 1
    assert len(classifier.seen) == 1


def test_precise_same_category_finding_suppresses_broader_semantic_finding() -> None:
    text = 'const endpoint = "https://service.test?api_key=actual-value";'
    classifier = StubClassifier(
        SemanticVerdict(SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL)
    )
    value_start = text.index("actual-value")
    precise = Finding(
        "credential",
        "credential_url_v1",
        0.95,
        "/prompt",
        value_start,
        value_start + len("actual-value"),
    )

    result = SemanticDetector(classifier).scan(
        ContentFragment(text, "/prompt"), covered_by=(precise,)
    )

    assert result.findings == ()
    assert result.uncertainties == ()

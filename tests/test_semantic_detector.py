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


def test_partial_coverage_retains_broader_sensitive_verdict_as_uncertain() -> None:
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
    assert len(result.uncertainties) == 1
    assert "actual-value" not in classifier.seen[0].value
    assert all("actual-value" not in part for part in classifier.seen[0].context)


def test_partial_coverage_keeps_second_value_and_original_unicode_offsets() -> None:
    text = 'const endpoint = "https://host?api_key=FIRST_SECRET&payload=😎SECOND";'
    classifier = StubClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))
    start = text.index("FIRST_SECRET")
    covered = Finding(
        "credential", "credential_url_v1", 0.95, "/prompt", start, start + 12
    )

    result = SemanticDetector(classifier).scan(
        ContentFragment(text, "/prompt"), covered_by=(covered,)
    )

    sample = classifier.seen[0]
    assert "FIRST_SECRET" not in sample.value
    assert "payload=😎SECOND" in sample.value
    assert len(sample.value) == sample.end - sample.start
    unresolved = result.uncertainties[0]
    assert text[unresolved.start : unresolved.end].endswith("payload=😎SECOND")


def test_adjacent_findings_can_jointly_cover_candidate() -> None:
    classifier = StubClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))
    covered = (
        Finding("credential", "first", 0.9, "/prompt", 0, 3),
        Finding("credential", "second", 0.9, "/prompt", 3, 6),
    )

    result = SemanticDetector(classifier).scan(
        ContentFragment("secret", "/prompt"), covered_by=covered
    )

    assert not classifier.seen
    assert not result.findings
    assert not result.uncertainties


def test_gap_in_coverage_is_still_inspected() -> None:
    classifier = StubClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))
    covered = (
        Finding("credential", "first", 0.9, "/prompt", 0, 2),
        Finding("credential", "second", 0.9, "/prompt", 3, 6),
    )

    result = SemanticDetector(classifier).scan(
        ContentFragment("secret", "/prompt"), covered_by=covered
    )

    assert classifier.seen[0].value == "  c   "
    assert len(result.uncertainties) == 1

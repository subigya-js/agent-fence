"""Deterministic evidence safely constrains semantic model verdicts."""

from codex_filter.semantic.adjudicator import SemanticAdjudicator
from codex_filter.semantic.base import (
    SemanticInput,
    SemanticLabel,
    SemanticVerdict,
    SensitiveKind,
)
from codex_filter.semantic.evidence import CodeEvidence, EvidenceKind


class StubClassifier:
    def __init__(self, verdict: SemanticVerdict) -> None:
        self.verdict = verdict
        self.calls = 0

    def classify(self, sample: SemanticInput) -> SemanticVerdict:
        self.calls += 1
        return self.verdict


def _sample(*evidence: CodeEvidence) -> SemanticInput:
    return SemanticInput(
        "/prompt",
        0,
        12,
        "item",
        "opaque-value",
        ("const item = 'opaque-value';",),
        evidence,
    )


def test_placeholder_is_harmless_without_calling_model() -> None:
    model = StubClassifier(
        SemanticVerdict(SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL)
    )
    adjudicator = SemanticAdjudicator(model)

    verdict = adjudicator.classify(
        SemanticInput("/prompt", 0, 12, "item", "<credential>", ("<credential>",))
    )

    assert verdict == SemanticVerdict(SemanticLabel.NOT_SENSITIVE)
    assert model.calls == 0


def test_strong_credential_property_is_sensitive_without_calling_model() -> None:
    model = StubClassifier(SemanticVerdict(SemanticLabel.NOT_SENSITIVE))
    adjudicator = SemanticAdjudicator(model)

    verdict = adjudicator.classify(
        _sample(
            CodeEvidence(
                EvidenceKind.OBJECT_PROPERTY, 20, 42, name="clientSecret"
            )
        )
    )

    assert verdict == SemanticVerdict(
        SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL
    )
    assert model.calls == 0


def test_credential_url_is_sensitive_without_calling_model() -> None:
    model = StubClassifier(SemanticVerdict(SemanticLabel.NOT_SENSITIVE))
    adjudicator = SemanticAdjudicator(model)
    sample = SemanticInput(
        "/prompt",
        0,
        52,
        "endpoint",
        "https://service.example.test/run?api_key=opaque",
        ("const endpoint = 'https://service.example.test/run?api_key=opaque';",),
    )

    verdict = adjudicator.classify(sample)

    assert verdict == SemanticVerdict(
        SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL
    )
    assert model.calls == 0


def test_url_with_credential_placeholder_still_requires_inspection() -> None:
    model = StubClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))
    sample = SemanticInput(
        "/prompt",
        0,
        56,
        "endpoint",
        "https://service.example.test/run?api_key=<credential>",
        (
            "const endpoint = "
            "'https://service.example.test/run?api_key=<credential>';",
        ),
    )

    verdict = SemanticAdjudicator(model).classify(sample)

    assert verdict == SemanticVerdict(SemanticLabel.UNCERTAIN)
    assert model.calls == 1


def test_placeholder_evidence_cannot_exempt_a_larger_candidate() -> None:
    model = StubClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))
    value = "https://host?api_key=<credential>&payload=SECOND_SECRET"
    sample = SemanticInput(
        "/prompt", 0, len(value), None, value, (value,),
        (CodeEvidence(EvidenceKind.PLACEHOLDER, 20, 32),),
    )

    verdict = SemanticAdjudicator(model).classify(sample)

    assert verdict.label is SemanticLabel.UNCERTAIN
    assert model.calls == 1


def test_metadata_name_does_not_create_credential_verdict() -> None:
    model = StubClassifier(SemanticVerdict(SemanticLabel.NOT_SENSITIVE))
    adjudicator = SemanticAdjudicator(model)

    verdict = adjudicator.classify(
        _sample(
            CodeEvidence(
                EvidenceKind.ASSIGNED_VARIABLE, 0, 20, name="tokenCount"
            )
        )
    )

    assert verdict == SemanticVerdict(SemanticLabel.NOT_SENSITIVE)
    assert model.calls == 1


def test_model_sensitive_with_usage_context_is_preserved() -> None:
    model = StubClassifier(
        SemanticVerdict(SemanticLabel.SENSITIVE, SensitiveKind.PERSONAL_DATA)
    )
    adjudicator = SemanticAdjudicator(model)

    verdict = adjudicator.classify(
        _sample(
            CodeEvidence(
                EvidenceKind.MEMBER_ASSIGNMENT,
                30,
                58,
                name="patientRecord.email",
            )
        )
    )

    assert verdict == model.verdict
    assert model.calls == 1


def test_model_sensitive_without_usage_context_becomes_uncertain() -> None:
    model = StubClassifier(
        SemanticVerdict(SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL)
    )
    adjudicator = SemanticAdjudicator(model)

    verdict = adjudicator.classify(
        _sample(
            CodeEvidence(EvidenceKind.ASSIGNED_VARIABLE, 0, 28, name="item")
        )
    )

    assert verdict == SemanticVerdict(SemanticLabel.UNCERTAIN)
    assert model.calls == 1


def test_uncertain_model_result_remains_uncertain() -> None:
    model = StubClassifier(SemanticVerdict(SemanticLabel.UNCERTAIN))

    verdict = SemanticAdjudicator(model).classify(_sample())

    assert verdict == SemanticVerdict(SemanticLabel.UNCERTAIN)

"""Combine deterministic code evidence with a local semantic verdict."""

from codex_filter.recognition.credential_names import is_credential_name
from codex_filter.recognition.credential_urls import find_credential_url_spans
from codex_filter.recognition.placeholders import is_explicit_placeholder
from codex_filter.semantic.base import (
    SemanticClassifier,
    SemanticInput,
    SemanticLabel,
    SemanticVerdict,
    SensitiveKind,
)
from codex_filter.semantic.evidence import EvidenceKind

_CONTEXT_KINDS = frozenset(
    {
        EvidenceKind.CALL_ARGUMENT,
        EvidenceKind.JSON_FIELD,
        EvidenceKind.MEMBER_ASSIGNMENT,
        EvidenceKind.OBJECT_PROPERTY,
    }
)


class SemanticAdjudicator:
    """Apply safe precedence around a fallible local classifier."""

    def __init__(self, classifier: SemanticClassifier) -> None:
        self._classifier = classifier

    def classify(self, sample: SemanticInput) -> SemanticVerdict:
        """Return a verdict after applying deterministic evidence rules.

        Explicit placeholders bypass the model. Strong credential labels are
        sensitive even when the model would disagree. A model-only sensitive
        guess needs meaningful usage evidence; otherwise it becomes uncertain.
        """

        if is_explicit_placeholder(sample.value):
            return SemanticVerdict(SemanticLabel.NOT_SENSITIVE)

        if find_credential_url_spans(sample.value):
            return SemanticVerdict(SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL)

        if any(is_credential_name(item.name) for item in sample.evidence):
            return SemanticVerdict(SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL)

        model_verdict = self._classifier.classify(sample)
        if model_verdict.label is SemanticLabel.SENSITIVE and not any(
            item.kind in _CONTEXT_KINDS for item in sample.evidence
        ):
            return SemanticVerdict(SemanticLabel.UNCERTAIN)

        return model_verdict

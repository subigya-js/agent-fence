"""Combine deterministic code evidence with a local semantic verdict."""

import re

from codex_filter.recognition.credential_urls import (
    find_credential_url_spans,
    has_only_placeholder_credentials,
)
from codex_filter.semantic.base import (
    SemanticClassifier,
    SemanticInput,
    SemanticLabel,
    SemanticVerdict,
    SensitiveKind,
)
from codex_filter.semantic.evidence import EvidenceKind

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NAME_PART = re.compile(r"[A-Za-z0-9]+")
_DIRECT_CREDENTIAL_WORDS = frozenset(
    {"auth", "authorization", "credential", "passwd", "password", "secret"}
)
_KEY_PREFIXES = frozenset({"access", "api", "client", "private", "signing"})
_METADATA_WORDS = frozenset(
    {"count", "example", "hint", "label", "length", "name", "sample", "status"}
)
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

        if any(item.kind is EvidenceKind.PLACEHOLDER for item in sample.evidence):
            return SemanticVerdict(SemanticLabel.NOT_SENSITIVE)

        if find_credential_url_spans(sample.value):
            return SemanticVerdict(
                SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL
            )

        if has_only_placeholder_credentials(sample.value):
            return SemanticVerdict(SemanticLabel.NOT_SENSITIVE)

        if any(_names_a_credential(item.name) for item in sample.evidence):
            return SemanticVerdict(
                SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL
            )

        model_verdict = self._classifier.classify(sample)
        if (
            model_verdict.label is SemanticLabel.SENSITIVE
            and not any(item.kind in _CONTEXT_KINDS for item in sample.evidence)
        ):
            return SemanticVerdict(SemanticLabel.UNCERTAIN)

        return model_verdict


def _names_a_credential(name: str | None) -> bool:
    if not name:
        return False

    separated = _CAMEL_BOUNDARY.sub("_", name)
    words = [part.casefold() for part in _NAME_PART.findall(separated)]
    if not words or any(word in _METADATA_WORDS for word in words):
        return False
    if any(word in _DIRECT_CREDENTIAL_WORDS for word in words):
        return True
    if "token" in words:
        return True
    return "key" in words and any(prefix in words for prefix in _KEY_PREFIXES)

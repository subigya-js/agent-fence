"""Integration of deterministic and semantic detection paths."""

import pytest

from codex_filter.detection import build_default_pipeline
from codex_filter.models import ContentFragment
from codex_filter.semantic.base import (
    SemanticInput,
    SemanticLabel,
    SemanticVerdict,
    SensitiveKind,
)


class UsageClassifier:
    def __init__(self) -> None:
        self.seen: list[SemanticInput] = []

    def classify(self, sample: SemanticInput) -> SemanticVerdict:
        self.seen.append(sample)
        if sample.variable_name == "THIS":
            return SemanticVerdict(
                SemanticLabel.SENSITIVE, SensitiveKind.CREDENTIAL
            )
        return SemanticVerdict(SemanticLabel.UNCERTAIN)


def test_pipeline_combines_built_in_semantic_and_uncertain_results() -> None:
    classifier = UsageClassifier()
    fragments = [
        ContentFragment("DATABASE_PASSWORD=known-secret", "/password"),
        ContentFragment(
            'const THIS = "opaque"; client.login({ secret: THIS });', "/semantic"
        ),
        ContentFragment('const item = "unresolved";', "/uncertain"),
    ]

    result = build_default_pipeline(classifier).scan(fragments)

    assert [(item.category, item.json_pointer) for item in result.findings] == [
        ("password", "/password"),
        ("credential", "/semantic"),
    ]
    assert [item.json_pointer for item in result.uncertainties] == ["/uncertain"]
    assert [sample.value for sample in classifier.seen] == ["unresolved"]
    assert not result.is_clear


def test_pipeline_is_clear_only_when_both_channels_are_empty() -> None:
    class HarmlessClassifier:
        def classify(self, sample: SemanticInput) -> SemanticVerdict:
            return SemanticVerdict(SemanticLabel.NOT_SENSITIVE)

    result = build_default_pipeline(HarmlessClassifier()).scan(
        [ContentFragment('const status = "ready";', "/prompt")]
    )

    assert result.is_clear


def test_pipeline_rejects_duplicate_fragment_locations() -> None:
    classifier = UsageClassifier()
    pipeline = build_default_pipeline(classifier)

    with pytest.raises(ValueError, match="unique JSON pointers"):
        pipeline.scan(
            [
                ContentFragment("first", "/prompt"),
                ContentFragment("second", "/prompt"),
            ]
        )

"""Checks for the shared data contract."""

from math import inf, nan

import pytest

from codex_filter.models import ContentFragment, Finding, SourceType


def test_fragment_records_source_without_changing_text() -> None:
    fragment = ContentFragment(
        text="sample token",
        json_pointer="/input/0/content",
        source_type=SourceType.TOOL_OUTPUT,
    )

    assert fragment.text == "sample token"
    assert fragment.json_pointer == "/input/0/content"
    assert fragment.source_type is SourceType.TOOL_OUTPUT


def test_root_document_can_be_a_string() -> None:
    assert ContentFragment(text="hello", json_pointer="").json_pointer == ""


@pytest.mark.parametrize("pointer", ["input/0", "input", "~1input"])
def test_fragment_rejects_unrooted_location(pointer: str) -> None:
    with pytest.raises(ValueError, match="json_pointer"):
        ContentFragment(text="hello", json_pointer=pointer)


def test_finding_records_offsets_without_copying_sensitive_value() -> None:
    finding = Finding(
        category="jwt",
        detector="jwt_v1",
        confidence=0.98,
        json_pointer="/input/0/content",
        start=7,
        end=19,
        evidence=("valid_header", "valid_payload"),
    )

    assert (finding.start, finding.end) == (7, 19)
    assert "sample-secret" not in repr(finding)


@pytest.mark.parametrize("confidence", [-0.1, 1.1, nan, inf, -inf])
def test_finding_rejects_invalid_confidence(confidence: float) -> None:
    with pytest.raises(ValueError, match="confidence"):
        Finding("jwt", "jwt_v1", confidence, "/input", 0, 5)


@pytest.mark.parametrize("start,end", [(-1, 5), (0, 0), (5, 4)])
def test_finding_rejects_invalid_span(start: int, end: int) -> None:
    with pytest.raises(ValueError, match="span"):
        Finding("jwt", "jwt_v1", 0.9, "/input", start, end)


@pytest.mark.parametrize("category,detector", [("", "jwt_v1"), ("jwt", "")])
def test_finding_requires_identifiers(category: str, detector: str) -> None:
    with pytest.raises(ValueError):
        Finding(category, detector, 0.9, "/input", 0, 5)

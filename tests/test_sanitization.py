"""Exact JSON string replacement without input mutation."""

import pytest

from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.policy import PolicyAction, PolicyDecision
from codex_filter.sanitization import SanitizationError, apply_replacements


def _replace(pointer: str, start: int, end: int, value: str) -> PolicyDecision:
    return PolicyDecision(
        PolicyAction.REPLACE,
        "builtin.replace.test",
        pointer,
        start,
        end,
        replacement=value,
    )


def test_replaces_multiple_spans_from_right_to_left() -> None:
    payload: JsonValue = {"input": "first SECRET second TOKEN"}
    decisions = (
        _replace("/input", 6, 12, "<credential>"),
        _replace("/input", 20, 25, "<jwt>"),
    )

    transformed = apply_replacements(payload, decisions)

    assert transformed == {"input": "first <credential> second <jwt>"}
    assert payload == {"input": "first SECRET second TOKEN"}


def test_supports_arrays_and_escaped_json_pointer_tokens() -> None:
    payload: JsonValue = {"a/b": [{"~key": "secret"}]}

    transformed = apply_replacements(
        payload, (_replace("/a~1b/0/~0key", 0, 6, "<credential>"),)
    )

    assert transformed == {"a/b": [{"~key": "<credential>"}]}


@pytest.mark.parametrize(
    "decisions",
    [
        (_replace("/missing", 0, 2, "<credential>"),),
        (
            _replace("/input", 0, 4, "<credential>"),
            _replace("/input", 3, 6, "<jwt>"),
        ),
        (_replace("/input", 0, 100, "<credential>"),),
    ],
)
def test_rejects_missing_invalid_or_overlapping_edits(
    decisions: tuple[PolicyDecision, ...]
) -> None:
    with pytest.raises(SanitizationError):
        apply_replacements({"input": "secret"}, decisions)


def test_rejects_block_decision_as_a_transformation() -> None:
    decision = PolicyDecision(
        PolicyAction.BLOCK, "builtin.block.uncertain", "/input", 0, 6
    )

    with pytest.raises(SanitizationError, match="non-replacement"):
        apply_replacements({"input": "secret"}, (decision,))

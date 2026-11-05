"""Verification rejects plausible transformation faults before residual scanning."""

import pytest

from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.policy import PolicyAction, PolicyDecision
from codex_filter.sanitization import SanitizationError, verify_replacements


def _edit(pointer: str, start: int, end: int, replacement: str) -> PolicyDecision:
    return PolicyDecision(
        PolicyAction.REPLACE, "test.replace", pointer, start, end, replacement
    )


def test_verifies_unicode_adjacent_edits_and_escaped_json_locations() -> None:
    original: JsonValue = {"a/b": [{"~field": "😎FIRSTSECOND;PORT=5432"}], "n": 5}
    transformed: JsonValue = {
        "a/b": [{"~field": "😎<password><credential>;PORT=5432"}], "n": 5
    }
    # Decisions need not arrive in source order.
    edits = (
        _edit("/a~1b/0/~0field", 6, 12, "<credential>"),
        _edit("/a~1b/0/~0field", 1, 6, "<password>"),
    )

    verify_replacements(original, transformed, edits)


def test_verifies_root_string_replacement() -> None:
    verify_replacements("secret", "<credential>", (_edit("", 0, 6, "<credential>"),))


@pytest.mark.parametrize(
    "output",
    [
        "DB_PASSWORD=secret;PORT=5432",  # Edit omitted.
        "DB_PASSWORD=<jwt>;PORT=5432",  # Incorrect placeholder.
        "DB_PASSWORD=<password>;PORT=9999",  # Unrelated text changed.
        "DB_PASSWORD=<password>;PORT=5432secret",  # Secret appended.
        "DB_PASSWORD=<password>",  # Unrelated suffix deleted.
    ],
)
def test_rejects_incorrect_string_transformations_without_exposing_content(
    output: str,
) -> None:
    with pytest.raises(SanitizationError) as error:
        verify_replacements(
            {"input": "DB_PASSWORD=secret;PORT=5432"},
            {"input": output},
            (_edit("/input", 12, 18, "<password>"),),
        )

    assert "secret" not in str(error.value)
    assert output not in str(error.value)


@pytest.mark.parametrize(
    ("original", "transformed"),
    [
        ({"input": "ready"}, {"renamed": "ready"}),
        ({"input": "ready"}, {"input": "ready", "extra": None}),
        (["first", "second"], ["second", "first"]),
        (["ready"], ["ready", "extra"]),
        ({"n": True}, {"n": 1}),
        ({"n": 1}, {"n": 1.0}),
        ({"n": 5}, {"n": 6}),
        ({"input": "ready"}, {"input": "changed"}),
    ],
)
def test_rejects_unapproved_structure_scalar_and_type_changes(
    original: JsonValue, transformed: JsonValue
) -> None:
    with pytest.raises(SanitizationError):
        verify_replacements(original, transformed, ())


@pytest.mark.parametrize(
    "edits",
    [
        (_edit("/missing", 0, 6, "<password>"),),
        (_edit("/input", 0, 7, "<password>"),),
        (
            _edit("/input", 0, 4, "<password>"),
            _edit("/input", 3, 6, "<credential>"),
        ),
        (PolicyDecision(PolicyAction.BLOCK, "test.block", "/input", 0, 6),),
    ],
)
def test_verifier_independently_rejects_invalid_edit_plans(
    edits: tuple[PolicyDecision, ...],
) -> None:
    with pytest.raises(SanitizationError):
        verify_replacements({"input": "secret"}, {"input": "<password>"}, edits)

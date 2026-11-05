"""Independently verify approved string edits and unchanged JSON structure."""

from math import isfinite

from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.policy.builtin import PolicyAction, PolicyDecision
from codex_filter.sanitization.transformer import SanitizationError


def verify_replacements(
    original: JsonValue,
    transformed: JsonValue,
    decisions: tuple[PolicyDecision, ...],
) -> None:
    """Raise on any missing edit or unapproved change, without exposing data.

    This checks the edit contract, not the completeness of secret detection.
    String verification walks unchanged slices and replacements left to right,
    independently of the transformer's right-to-left edit implementation.
    """

    edits: dict[str, list[PolicyDecision]] = {}
    for decision in decisions:
        if decision.action is not PolicyAction.REPLACE:
            raise SanitizationError("verification requires replacement decisions")
        edits.setdefault(decision.json_pointer, []).append(decision)

    visited: set[str] = set()
    _compare(original, transformed, "", edits, visited, 0)
    if visited != set(edits):
        raise SanitizationError("approved replacement location was not verified")


def _compare(
    original: JsonValue,
    transformed: JsonValue,
    pointer: str,
    edits: dict[str, list[PolicyDecision]],
    visited: set[str],
    depth: int,
) -> None:
    if depth > 128:
        raise SanitizationError("verification nesting exceeds supported depth")
    # Python considers True == 1 == 1.0; JSON type changes must still fail.
    if type(original) is not type(transformed):
        raise SanitizationError("JSON value type changed during replacement")

    if isinstance(original, str) and isinstance(transformed, str):
        if pointer in edits:
            _verify_text(original, transformed, edits[pointer])
            visited.add(pointer)
        elif original != transformed:
            raise SanitizationError("unapproved string change")
        return

    if isinstance(original, dict) and isinstance(transformed, dict):
        if original.keys() != transformed.keys():
            raise SanitizationError("JSON object fields changed during replacement")
        for key, value in original.items():
            if not isinstance(key, str):
                raise SanitizationError("JSON object keys must be strings")
            token = key.replace("~", "~0").replace("/", "~1")
            _compare(
                value, transformed[key], f"{pointer}/{token}", edits, visited, depth + 1
            )
        return

    if isinstance(original, list) and isinstance(transformed, list):
        if len(original) != len(transformed):
            raise SanitizationError("JSON array length changed during replacement")
        pairs = zip(original, transformed, strict=True)
        for index, (before, after) in enumerate(pairs):
            _compare(before, after, f"{pointer}/{index}", edits, visited, depth + 1)
        return

    if isinstance(original, float) and not isfinite(original):
        raise SanitizationError("JSON numbers must be finite")
    if original is not None and not isinstance(original, (bool, int, float)):
        raise SanitizationError("verification encountered an unsupported JSON value")
    if original != transformed:
        raise SanitizationError("unapproved scalar change")


def _verify_text(
    original: str, transformed: str, decisions: list[PolicyDecision]
) -> None:
    source_cursor = 0
    output_cursor = 0
    for decision in sorted(decisions, key=lambda item: (item.start, item.end)):
        if (
            decision.start < source_cursor
            or decision.start < 0
            or decision.end <= decision.start
            or decision.end > len(original)
            or decision.replacement is None
        ):
            raise SanitizationError("invalid or overlapping verified replacement spans")

        unchanged = original[source_cursor : decision.start]
        if not transformed.startswith(unchanged, output_cursor):
            raise SanitizationError("content outside approved spans changed")
        output_cursor += len(unchanged)
        if not transformed.startswith(decision.replacement, output_cursor):
            raise SanitizationError("approved placeholder is missing or incorrect")
        output_cursor += len(decision.replacement)
        source_cursor = decision.end

    if transformed[output_cursor:] != original[source_cursor:]:
        raise SanitizationError("content after approved replacements changed")

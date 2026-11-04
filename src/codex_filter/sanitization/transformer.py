"""Apply policy-approved replacements without mutating the input payload."""

from math import isfinite

from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.policy.builtin import PolicyAction, PolicyDecision


class SanitizationError(Exception):
    """The requested transformation could not be applied safely."""


def apply_replacements(
    payload: JsonValue, decisions: tuple[PolicyDecision, ...]
) -> JsonValue:
    """Return a transformed copy or fail without exposing source content."""

    replacements: dict[str, list[PolicyDecision]] = {}
    for decision in decisions:
        if decision.action is not PolicyAction.REPLACE:
            raise SanitizationError("non-replacement decision cannot be transformed")
        replacements.setdefault(decision.json_pointer, []).append(decision)

    consumed: set[str] = set()
    transformed = _transform(payload, "", replacements, consumed, 0)
    if consumed != set(replacements):
        raise SanitizationError("replacement location does not exist")
    return transformed


def _transform(
    value: JsonValue,
    pointer: str,
    replacements: dict[str, list[PolicyDecision]],
    consumed: set[str],
    depth: int,
) -> JsonValue:
    if depth > 128:
        raise SanitizationError("JSON nesting exceeds supported depth")

    if isinstance(value, str):
        edits = replacements.get(pointer)
        if not edits:
            return value
        consumed.add(pointer)
        return _replace_text(value, edits)

    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not isfinite(value):
            raise SanitizationError("JSON numbers must be finite")
        return value
    if isinstance(value, list):
        return [
            _transform(item, f"{pointer}/{index}", replacements, consumed, depth + 1)
            for index, item in enumerate(value)
        ]
    if isinstance(value, dict):
        transformed: dict[str, JsonValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise SanitizationError("JSON object keys must be strings")
            child_pointer = f"{pointer}/{_escape(key)}"
            transformed[key] = _transform(
                item, child_pointer, replacements, consumed, depth + 1
            )
        return transformed
    raise SanitizationError("payload contains an unsupported value")


def _replace_text(text: str, decisions: list[PolicyDecision]) -> str:
    ordered = sorted(decisions, key=lambda item: (item.start, item.end))
    previous_end = 0
    for decision in ordered:
        if decision.end > len(text) or decision.start < previous_end:
            raise SanitizationError("replacement spans are invalid or overlapping")
        previous_end = decision.end

    result = text
    for decision in reversed(ordered):
        if decision.replacement is None:
            raise SanitizationError("replace decision has no replacement")
        result = (
            result[: decision.start]
            + decision.replacement
            + result[decision.end :]
        )
    return result


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")

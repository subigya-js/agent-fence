"""Extract text from parsed JSON while preserving its location."""

from math import isfinite

from codex_filter.models import ContentFragment, SourceType

type JsonValue = (
    str | int | float | bool | dict[str, JsonValue] | list[JsonValue] | None
)

_MAX_DEPTH = 128


def extract_text_fragments(payload: JsonValue) -> list[ContentFragment]:
    """Return non-empty string leaves with RFC 6901 JSON Pointers.

    This first extractor covers every string in a parsed JSON value. A later
    protocol adapter can select meaningful fields without changing locations.
    Unsupported Python values and excessive nesting are rejected rather than
    silently omitted from a security scan.
    """

    fragments: list[ContentFragment] = []
    _walk(payload, "", SourceType.UNKNOWN, 0, fragments)
    return fragments


def _walk(
    value: JsonValue,
    pointer: str,
    source_type: SourceType,
    depth: int,
    fragments: list[ContentFragment],
) -> None:
    if depth > _MAX_DEPTH:
        raise ValueError(f"JSON nesting exceeds {_MAX_DEPTH} levels")

    if isinstance(value, str):
        if value:
            fragments.append(ContentFragment(value, pointer, source_type))
        return

    if value is None or isinstance(value, (bool, int)):
        return

    if isinstance(value, float):
        if not isfinite(value):
            raise ValueError("JSON numbers must be finite")
        return

    if isinstance(value, dict):
        current_source = _source_from_object(value, source_type)
        for key, child in value.items():
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings")
            child_pointer = f"{pointer}/{_escape(key)}"
            _walk(child, child_pointer, current_source, depth + 1, fragments)
        return

    if isinstance(value, list):
        for index, child in enumerate(value):
            _walk(child, f"{pointer}/{index}", source_type, depth + 1, fragments)
        return

    raise TypeError(f"unsupported JSON value type: {type(value).__name__}")


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _source_from_object(
    value: dict[str, JsonValue], inherited: SourceType
) -> SourceType:
    role = value.get("role")
    if role == "user":
        return SourceType.USER_INPUT
    if role in ("system", "developer"):
        return SourceType.SYSTEM_INSTRUCTION
    if role == "assistant":
        return SourceType.CONVERSATION
    if role == "tool":
        return SourceType.TOOL_OUTPUT

    if value.get("type") == "function_call_output":
        return SourceType.TOOL_OUTPUT

    return inherited

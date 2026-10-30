"""Behavior checks for request text extraction."""

from typing import cast

import pytest

from codex_filter.extraction import extract_text_fragments
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.models import SourceType


def test_nested_request_returns_exact_locations_and_sources() -> None:
    request: JsonValue = {
        "model": "example-model",
        "input": [
            {"role": "user", "content": "Debug this"},
            {"type": "function_call_output", "output": "terminal output"},
        ],
        "stream": True,
    }

    fragments = extract_text_fragments(request)

    assert [(item.json_pointer, item.text) for item in fragments] == [
        ("/model", "example-model"),
        ("/input/0/role", "user"),
        ("/input/0/content", "Debug this"),
        ("/input/1/type", "function_call_output"),
        ("/input/1/output", "terminal output"),
    ]
    assert fragments[2].source_type is SourceType.USER_INPUT
    assert fragments[-1].source_type is SourceType.TOOL_OUTPUT


def test_escapes_pointer_tokens_and_preserves_duplicate_values() -> None:
    fragments = extract_text_fragments({"a/b": {"c~d": "same"}, "other": "same"})

    assert [item.json_pointer for item in fragments] == [
        "/a~1b/c~0d",
        "/other",
    ]
    assert [item.text for item in fragments] == ["same", "same"]


def test_supports_root_text_and_unicode() -> None:
    fragments = extract_text_fragments("नमस्ते 👋")

    assert len(fragments) == 1
    assert fragments[0].json_pointer == ""
    assert fragments[0].text == "नमस्ते 👋"


def test_ignores_empty_strings_and_non_text_scalars() -> None:
    assert extract_text_fragments({"empty": "", "values": [None, False, 4, 2.5]}) == []


def test_rejects_non_json_values_and_keys() -> None:
    with pytest.raises(TypeError, match="bytes"):
        extract_text_fragments(cast("JsonValue", {"data": b"binary"}))

    with pytest.raises(TypeError, match="keys must be strings"):
        extract_text_fragments(cast("JsonValue", {1: "text"}))


def test_rejects_non_finite_numbers_and_excessive_nesting() -> None:
    with pytest.raises(ValueError, match="finite"):
        extract_text_fragments({"value": float("nan")})

    nested: JsonValue = "text"
    for _ in range(129):
        nested = [nested]

    with pytest.raises(ValueError, match="nesting exceeds"):
        extract_text_fragments(nested)

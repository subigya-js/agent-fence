"""Explicit multi-file source identity and original-payload span mapping."""

import pytest

from codex_filter.detection import DetectionResult
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.policy import BuiltInPolicy
from codex_filter.sanitization import apply_replacements, verify_replacements
from codex_filter.sources import (
    SourceBinding,
    SourceLanguage,
    SourceLimits,
    build_source_bundle,
)


def test_multi_file_bundle_preserves_unbound_prompts_and_file_identity() -> None:
    payload: JsonValue = {
        "prompt": "Fix the database feature",
        "files": [
            {"content": 'export const THIS = "opaque-secret";'},
            {"content": 'import { THIS } from "./config";'},
        ],
    }

    bundle = build_source_bundle(
        payload,
        (
            SourceBinding("src/config.ts", "/files/0/content"),
            SourceBinding("src/database.ts", "/files/1/content"),
        ),
    )

    assert len(bundle.documents) == 2
    assert {document.language for document in bundle.documents} == {
        SourceLanguage.TYPESCRIPT
    }
    assert {fragment.json_pointer for fragment in bundle.fragments} == {
        "/prompt",
        "/files/0/content",
        "/files/1/content",
    }
    assert "opaque-secret" not in repr(bundle)
    assert "opaque-secret" not in repr(bundle.documents)


def test_embedded_source_maps_unicode_offsets_into_existing_sanitization() -> None:
    prefix = "File: src/config.ts 😎\n"
    code = 'export const THIS = "opaque-secret";'
    suffix = "\nEnd of file"
    payload: JsonValue = {"tool/output": [{"~content": prefix + code + suffix}]}
    bundle = build_source_bundle(
        payload,
        (
            SourceBinding(
                "src/config.ts",
                "/tool~1output/0/~0content",
                payload_start=len(prefix),
                payload_end=len(prefix) + len(code),
            ),
        ),
    )
    document = bundle.documents[0]
    start = code.index("opaque-secret")
    finding = document.finding(
        start=start,
        end=start + len("opaque-secret"),
        category="credential",
        detector="test_analyzer",
        confidence=0.9,
    )
    decisions = BuiltInPolicy().evaluate(DetectionResult(findings=(finding,))).decisions

    transformed = apply_replacements(payload, decisions)
    verify_replacements(payload, transformed, decisions)

    assert document.text == code
    assert finding.start == len(prefix) + start
    assert transformed == {
        "tool/output": [
            {"~content": prefix + 'export const THIS = "<credential>";' + suffix}
        ]
    }


@pytest.mark.parametrize(
    ("path", "language"),
    [
        ("src/view.tsx", SourceLanguage.TSX),
        ("src/view.jsx", SourceLanguage.JSX),
        ("src/main.mjs", SourceLanguage.JAVASCRIPT),
        ("src/main.cts", SourceLanguage.TYPESCRIPT),
        ("src/main.py", SourceLanguage.PYTHON),
        ("src/main.go", SourceLanguage.UNKNOWN),
    ],
)
def test_language_identity_does_not_require_a_language_analyzer(
    path: str, language: SourceLanguage
) -> None:
    document = build_source_bundle("code", (SourceBinding(path, ""),)).documents[0]
    assert document.language is language


def test_explicit_language_and_partial_file_offset_are_retained() -> None:
    binding = SourceBinding(
        "generated/config",
        "/code",
        language=SourceLanguage.TYPESCRIPT,
        source_start=200,
        is_complete=False,
    )

    document = build_source_bundle({"code": "const x = 1;"}, (binding,)).documents[0]

    assert document.language is SourceLanguage.TYPESCRIPT
    assert document.binding.source_start == 200
    assert not document.binding.is_complete


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/src/a.ts",
        "../a.ts",
        "src/../a.ts",
        "./a.ts",
        "src//a.ts",
        "C:\\a.ts",
        "src/a.ts\n",
        "src/",
    ],
)
def test_rejects_ambiguous_or_non_repository_relative_paths(path: str) -> None:
    with pytest.raises(ValueError, match="source path"):
        SourceBinding(path, "/code")


@pytest.mark.parametrize("pointer", ["/missing", "/code", "/items/01", "/bad~2"])
def test_rejects_missing_non_string_or_invalid_locations(pointer: str) -> None:
    payload: JsonValue = {"code": 5, "items": ["a", "b"]}
    with pytest.raises(ValueError):
        build_source_bundle(payload, (SourceBinding("a.ts", pointer),))


def test_rejects_duplicate_source_snapshots_instead_of_guessing() -> None:
    with pytest.raises(ValueError, match="duplicate source identity"):
        build_source_bundle(
            {"first": "old", "second": "new"},
            (SourceBinding("a.ts", "/first"), SourceBinding("a.ts", "/second")),
        )


def test_rejects_overlapping_bindings_but_supports_separate_files_in_one_string() -> (
    None
):
    bindings = (
        SourceBinding("a.ts", "", payload_end=3),
        SourceBinding("b.ts", "", payload_start=3),
    )
    bundle = build_source_bundle("abcdef", bindings)
    assert [document.text for document in bundle.documents] == ["abc", "def"]
    with pytest.raises(ValueError, match="overlap"):
        build_source_bundle(
            "abcdef", (bindings[0], SourceBinding("b.ts", "", payload_start=2))
        )


def test_source_limits_raise_without_silently_dropping_files() -> None:
    with pytest.raises(ValueError, match="count"):
        build_source_bundle(
            ["a", "b"],
            (SourceBinding("a.ts", "/0"), SourceBinding("b.ts", "/1")),
            limits=SourceLimits(max_documents=1),
        )
    with pytest.raises(ValueError, match="character limit"):
        build_source_bundle(
            "abcd",
            (SourceBinding("a.ts", ""),),
            limits=SourceLimits(max_total_characters=3),
        )


def test_empty_file_and_unbound_request_are_supported() -> None:
    bundle = build_source_bundle(
        {"code": "", "prompt": "work"}, (SourceBinding("a.ts", "/code"),)
    )
    assert bundle.documents[0].text == ""
    assert len(bundle.fragments) == 1
    assert not build_source_bundle({"prompt": "work"}, ()).documents


def test_rejects_out_of_bounds_bindings_and_analyzer_spans() -> None:
    with pytest.raises(ValueError, match="bounds"):
        build_source_bundle("code", (SourceBinding("a.ts", "", payload_end=10),))
    with pytest.raises(ValueError, match="offset zero"):
        SourceBinding("a.ts", "", source_start=10)
    document = build_source_bundle("code", (SourceBinding("a.ts", ""),)).documents[0]
    with pytest.raises(ValueError, match="analyzer span"):
        document.finding(
            start=0, end=10, category="credential", detector="test", confidence=1
        )

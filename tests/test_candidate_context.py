"""Candidate collection and code context, using synthetic values only."""

import pytest

from codex_filter.extraction.candidates import CandidateValue, collect_candidates
from codex_filter.extraction.context import build_contexts
from codex_filter.extraction.json_extractor import extract_text_fragments
from codex_filter.models import ContentFragment


def test_url_query_parameters_inside_string_are_not_nested_assignments() -> None:
    text = 'fetch("https://service.test/run?api_key=value&mode=fast")'

    candidates = collect_candidates([ContentFragment(text, "/prompt")])

    assert [text[item.start : item.end] for item in candidates] == [
        "https://service.test/run?api_key=value&mode=fast"
    ]


def test_vague_variable_keeps_value_span_and_use_as_context() -> None:
    code = (
        'const THIS = "synthetic-value-47";\n'
        "connectToDatabase({ password: THIS });\n"
        "const THISISH = 'ordinary';"
    )
    fragments = extract_text_fragments(
        {"messages": [{"role": "user", "content": code}]}
    )

    candidates = collect_candidates(fragments)
    target = next(
        item
        for item in candidates
        if code[item.start : item.end] == "synthetic-value-47"
    )
    context = next(
        item
        for item in build_contexts(fragments, candidates)
        if item.candidate == target
    )

    assert target.json_pointer == "/messages/0/content"
    assert target.variable_name == "THIS"
    rendered = [code[window.start : window.end] for window in context.windows]
    assert len(rendered) == 2
    assert any("connectToDatabase({ password: THIS })" in line for line in rendered)
    assert all("THISISH" not in line for line in rendered)
    assert "synthetic-value-47" not in repr(target)
    assert "synthetic-value-47" not in repr(context)


def test_collects_bare_assignment_and_plain_json_value() -> None:
    fragments = extract_text_fragments(
        {"prompt": "THIS=synthetic-value-47", "config": {"opaque": "other-value"}}
    )

    candidates = collect_candidates(fragments)

    assert [
        (
            item.json_pointer,
            item.variable_name,
            fragments[index].text[item.start : item.end],
        )
        for index, item in enumerate(candidates)
    ] == [
        ("/prompt", "THIS", "synthetic-value-47"),
        ("/config/opaque", None, "other-value"),
    ]


def test_collects_distinct_literals_without_duplicate_assignment_value() -> None:
    text = 'const THIS = "first-value"; const OTHER = "second-value";'
    fragment = ContentFragment(text, "/prompt")

    candidates = collect_candidates([fragment])

    actual = [(text[item.start : item.end], item.variable_name) for item in candidates]
    assert actual == [
        ("first-value", "THIS"),
        ("second-value", "OTHER"),
    ]


def test_context_does_not_link_same_name_in_different_fragments() -> None:
    fragments = [
        ContentFragment('const THIS = "synthetic-value-47";', "/messages/0/content"),
        ContentFragment(
            "connectToDatabase({ password: THIS });", "/messages/1/content"
        ),
    ]

    candidate = collect_candidates(fragments)[0]
    context = build_contexts(fragments, [candidate])[0]

    assert {window.json_pointer for window in context.windows} == {
        "/messages/0/content"
    }


def test_rejects_candidate_outside_fragment() -> None:
    with pytest.raises(ValueError, match="does not belong"):
        build_contexts(
            [ContentFragment("short", "/prompt")],
            [CandidateValue("/prompt", 0, 100)],
        )

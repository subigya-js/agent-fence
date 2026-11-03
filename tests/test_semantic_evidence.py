"""Structured JavaScript and TypeScript evidence for semantic inspection."""

from codex_filter.extraction.candidates import collect_candidates
from codex_filter.models import ContentFragment
from codex_filter.semantic.evidence import (
    CodeEvidence,
    EvidenceKind,
    extract_javascript_evidence,
)


def _evidence_for(
    text: str, target: str, pointer: str = "/prompt"
) -> tuple[CodeEvidence, ...]:
    fragment = ContentFragment(text, pointer)
    candidate = next(
        item
        for item in collect_candidates([fragment])
        if text[item.start : item.end] == target
    )
    return extract_javascript_evidence(text, candidate)


def test_direct_object_value_has_property_and_container_flow() -> None:
    text = (
        "const connection = { user: 'reader', password: 'opaque-sample-84' };\n"
        "openDatabase(connection);"
    )

    evidence = _evidence_for(text, "opaque-sample-84")

    assert any(
        item.kind is EvidenceKind.OBJECT_PROPERTY and item.name == "password"
        for item in evidence
    )
    assert any(
        item.kind is EvidenceKind.ASSIGNED_VARIABLE and item.name == "connection"
        for item in evidence
    )
    assert any(
        item.kind is EvidenceKind.CALL_ARGUMENT
        and item.name == "openDatabase"
        and item.argument_index == 0
        for item in evidence
    )


def test_vague_variable_flows_to_property_inside_call() -> None:
    text = (
        "const item = 'opaque-sample-42';\n"
        "client.login({ secret: item });"
    )

    evidence = _evidence_for(text, "opaque-sample-42")

    assert any(
        item.kind is EvidenceKind.OBJECT_PROPERTY and item.name == "secret"
        for item in evidence
    )
    assert any(
        item.kind is EvidenceKind.CALL_ARGUMENT
        and item.name == "client.login"
        and item.argument_index == 0
        for item in evidence
    )


def test_variable_flow_to_member_assignment_is_recorded() -> None:
    text = (
        "const contact = 'patient7@example.test';\n"
        "patientRecord.email = contact;"
    )

    evidence = _evidence_for(text, "patient7@example.test")

    assert any(
        item.kind is EvidenceKind.MEMBER_ASSIGNMENT
        and item.name == "patientRecord.email"
        for item in evidence
    )


def test_explicit_placeholder_and_json_field_are_separate_facts() -> None:
    evidence = _evidence_for("<API_TOKEN>", "<API_TOKEN>", "/config/apiToken")

    assert {(item.kind, item.name) for item in evidence} == {
        (EvidenceKind.PLACEHOLDER, None),
        (EvidenceKind.JSON_FIELD, "apiToken"),
    }


def test_uppercase_documentation_placeholder_is_explicit_evidence() -> None:
    evidence = _evidence_for("YOUR_TOKEN_HERE", "YOUR_TOKEN_HERE")

    assert any(item.kind is EvidenceKind.PLACEHOLDER for item in evidence)


def test_unicode_before_candidate_preserves_character_offsets() -> None:
    text = "const emoji = '😎'; const password = 'opaque-value';"

    evidence = _evidence_for(text, "opaque-value")
    assignment = next(
        item for item in evidence if item.kind is EvidenceKind.ASSIGNED_VARIABLE
    )

    assert text[assignment.start : assignment.end] == "password = 'opaque-value'"


def test_comments_and_string_contents_do_not_create_fake_variable_uses() -> None:
    text = (
        "const item = 'ordinary';\n"
        "// client.login({ secret: item });\n"
        "const message = 'password: item';"
    )

    evidence = _evidence_for(text, "ordinary")

    assert {item.kind for item in evidence} == {EvidenceKind.ASSIGNED_VARIABLE}

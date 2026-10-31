"""Password-field detection using synthetic assignments and JSON fields."""

import pytest

from codex_filter.detection import PasswordFieldDetector
from codex_filter.models import ContentFragment


def test_finds_only_assigned_password_value_with_exact_offsets() -> None:
    text = "The log says DATABASE_PASSWORD=demo-secret; then continues."

    findings = PasswordFieldDetector().detect(ContentFragment(text, "/input"))

    assert len(findings) == 1
    assert text[findings[0].start : findings[0].end] == "demo-secret"
    assert findings[0].category == "password"
    assert "demo-secret" not in repr(findings[0])


def test_finds_password_in_json_field_using_pointer_name() -> None:
    fragment = ContentFragment("opaque-value", "/config/databasePassword")

    findings = PasswordFieldDetector().detect(fragment)

    assert len(findings) == 1
    assert (findings[0].start, findings[0].end) == (0, len(fragment.text))
    assert findings[0].evidence == ("json_field_name",)


def test_finds_multiple_assignments_and_quoted_values() -> None:
    text = 'DB_PASSWORD="first value"\nclient-passwd=second-value'

    findings = PasswordFieldDetector().detect(ContentFragment(text, "/output"))

    assert [text[item.start : item.end] for item in findings] == [
        "first value",
        "second-value",
    ]


@pytest.mark.parametrize(
    "text",
    [
        'password_label="Password"',
        "password is required",
        'password == "comparison"',
        "DATABASE_PASSWORD=",
        "DATABASE_PASSWORD=<YOUR_PASSWORD>",
        "password_hint=first pet's name",
    ],
)
def test_skips_labels_messages_empty_values_and_placeholders(text: str) -> None:
    assert PasswordFieldDetector().detect(ContentFragment(text, "/input")) == []


def test_skips_placeholder_in_json_field() -> None:
    fragment = ContentFragment("<YOUR_PASSWORD>", "/config/password")

    assert PasswordFieldDetector().detect(fragment) == []

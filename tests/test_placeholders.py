"""Strict explicit-placeholder recognition."""

import pytest

from codex_filter.recognition.placeholders import is_explicit_placeholder


@pytest.mark.parametrize(
    "value",
    [
        "<API_TOKEN>",
        "<dbPassword>",
        "[REDACTED]",
        "***redacted***",
        "YOUR_TOKEN_HERE",
        "YOUR_DATABASE_PASSWORD_VALUE",
        "REPLACE_ME",
        "INSERT_API_KEY_HERE",
        "changeme",
    ],
)
def test_recognizes_complete_explicit_markers(value: str) -> None:
    assert is_explicit_placeholder(value)


@pytest.mark.parametrize(
    "value",
    [
        "example-token",
        "token-example-real-value",
        "my-redacted-backup",
        "YOUR_TOKEN_HERE-suffix",
        " YOUR_TOKEN_HERE ",
        "insert_api_key_here",
    ],
)
def test_does_not_guess_from_documentation_words(value: str) -> None:
    assert not is_explicit_placeholder(value)

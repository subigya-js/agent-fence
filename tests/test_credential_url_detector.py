"""Credential URL detection with exact replacement-ready offsets."""

import pytest

from codex_filter.detection import CredentialUrlDetector
from codex_filter.models import ContentFragment


def _values(text: str) -> list[str]:
    findings = CredentialUrlDetector().detect(ContentFragment(text, "/prompt"))
    return [text[item.start : item.end] for item in findings]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "fetch('https://service.test/run?api_key=actual-value&mode=fast')",
            ["actual-value"],
        ),
        (
            "postgresql://reader:db-password@db.test/app",
            ["db-password"],
        ),
        (
            "https://user:password@host/path?access_token=token-value#part",
            ["password", "token-value"],
        ),
        (
            "https://service.test/?client%5Fsecret=encoded-value",
            ["encoded-value"],
        ),
    ],
)
def test_finds_only_credential_component_values(
    text: str, expected: list[str]
) -> None:
    assert _values(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "https://service.test/run?mode=fast&token_count=128",
        "https://service.test/run?api_key=YOUR_TOKEN_HERE",
        "https://service.test/run?api_key=",
        "not a URL: api_key=actual-value",
    ],
)
def test_skips_harmless_or_incomplete_url_values(text: str) -> None:
    assert _values(text) == []


def test_finding_does_not_retain_secret_or_full_url() -> None:
    text = "https://service.test/run?api_key=actual-value"

    finding = CredentialUrlDetector().detect(ContentFragment(text, "/prompt"))[0]

    assert (finding.start, finding.end) == (33, 45)
    assert "actual-value" not in repr(finding)
    assert "service.test" not in repr(finding)

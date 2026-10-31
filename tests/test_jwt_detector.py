"""JWT detection checks using synthetic values only."""

import base64
import json

import pytest

from codex_filter.detection import JwtDetector
from codex_filter.detection.base import Detector
from codex_filter.extraction import extract_text_fragments
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.models import ContentFragment


def _encoded(value: object) -> str:
    data = json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _token(
    *, header: object = None, payload: object = None, signature: str = "c2ln"
) -> str:
    header = {"alg": "HS256", "typ": "JWT"} if header is None else header
    payload = {"sub": "test-user"} if payload is None else payload
    return f"{_encoded(header)}.{_encoded(payload)}.{signature}"


def test_detector_contract_works_with_extracted_request_text() -> None:
    token = _token()
    content = f"Check {token}, please."
    request: JsonValue = {"input": [{"role": "user", "content": content}]}
    detector: Detector = JwtDetector()

    findings = [
        finding
        for fragment in extract_text_fragments(request)
        for finding in detector.detect(fragment)
    ]

    assert len(findings) == 1
    finding = findings[0]
    assert finding.category == "jwt"
    assert finding.detector == "jwt_v1"
    assert finding.json_pointer == "/input/0/content"
    assert content[finding.start : finding.end] == token
    assert token not in repr(finding)


def test_detects_two_tokens_at_distinct_offsets() -> None:
    first = _token(payload={"sub": "first"})
    second = _token(payload={"sub": "second"})
    fragment = ContentFragment(f"{first}\n{second}", "/input")

    findings = JwtDetector().detect(fragment)

    assert len(findings) == 2
    assert [fragment.text[item.start : item.end] for item in findings] == [
        first,
        second,
    ]


@pytest.mark.parametrize(
    "candidate",
    [
        "ordinary.dotted.text",
        f"{_encoded({'typ': 'JWT'})}.{_encoded({'sub': 'user'})}.c2ln",
        f"{_encoded({'alg': 'HS256'})}.bm90LWpzb24.c2ln",
        f"{_encoded({'alg': 'HS256'})}.{_encoded(['not an object'])}.c2ln",
        f"{_encoded({'alg': 'HS256'})}.{_encoded({'sub': 'user'})}.x",
    ],
)
def test_rejects_invalid_structure(candidate: str) -> None:
    assert JwtDetector().detect(ContentFragment(candidate, "/input")) == []


def test_rejects_oversized_candidate() -> None:
    token = _token(payload={"data": "a" * 9_000})

    assert JwtDetector().detect(ContentFragment(token, "/input")) == []

"""Checks for coordinating detectors across request fragments."""

import base64
import json

import pytest

from codex_filter.detection import (
    DetectionError,
    DetectorRegistration,
    DetectorRunner,
    DetectorSelector,
    JwtDetector,
)
from codex_filter.extraction import extract_text_fragments
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.models import ContentFragment, Finding


def _jwt(subject: str) -> str:
    def encoded(value: dict[str, str]) -> str:
        data = json.dumps(value).encode()
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    return f"{encoded({'alg': 'HS256'})}.{encoded({'sub': subject})}.c2ln"


def _runner(*registrations: DetectorRegistration) -> DetectorRunner:
    return DetectorRunner(DetectorSelector(registrations))


def test_scans_all_fragments_and_collects_all_jwts() -> None:
    first = _jwt("first")
    second = _jwt("second")
    request: JsonValue = {
        "input": [
            {"role": "user", "content": f"First: {first}"},
            {"type": "function_call_output", "output": f"Second: {second}"},
        ]
    }

    findings = _runner(DetectorRegistration(JwtDetector(), always_run=True)).scan(
        extract_text_fragments(request)
    )

    assert [item.json_pointer for item in findings] == [
        "/input/0/content",
        "/input/1/output",
    ]
    assert all(item.category == "jwt" for item in findings)
    assert first not in repr(findings)
    assert second not in repr(findings)


def test_returns_no_findings_for_clean_text() -> None:
    fragments = [ContentFragment("ordinary.dotted.words", "/input")]

    assert _runner(DetectorRegistration(JwtDetector(), always_run=True)).scan(
        fragments
    ) == []


class _MarkerDetector:
    name = "marker"

    def detect(self, fragment: ContentFragment) -> list[Finding]:
        start = fragment.text.find("MARKER")
        if start < 0:
            return []
        return [
            Finding("marker", self.name, 0.9, fragment.json_pointer, start, start + 6)
        ]


def test_collects_findings_from_multiple_detectors() -> None:
    fragment = ContentFragment(f"MARKER and {_jwt('user')}", "/input")

    findings = _runner(
        DetectorRegistration(_MarkerDetector(), clues=("MARKER",)),
        DetectorRegistration(JwtDetector(), always_run=True),
    ).scan([fragment])

    assert [finding.category for finding in findings] == ["marker", "jwt"]


class _FailingDetector:
    name = "failing"

    def detect(self, fragment: ContentFragment) -> list[Finding]:
        raise RuntimeError(f"failed while scanning {fragment.text}")


def test_detector_failure_does_not_look_like_clean_scan() -> None:
    runner = _runner(
        DetectorRegistration(JwtDetector(), always_run=True),
        DetectorRegistration(_FailingDetector(), clues=("sensitive-value",)),
    )

    with pytest.raises(DetectionError, match="detector 'failing' failed") as error:
        runner.scan([ContentFragment("sensitive-value", "/input")])

    assert "sensitive-value" not in str(error.value)


def test_unrelated_specialist_is_not_called() -> None:
    runner = _runner(
        DetectorRegistration(JwtDetector(), always_run=True),
        DetectorRegistration(_FailingDetector(), clues=("PRIVATE KEY",)),
    )

    assert runner.scan([ContentFragment("ordinary text", "/input")]) == []


class _MisreportingDetector:
    name = "misreporting"

    def __init__(self, *, pointer: str = "/input", end: int = 2) -> None:
        self.pointer = pointer
        self.end = end

    def detect(self, fragment: ContentFragment) -> list[Finding]:
        return [Finding("secret", self.name, 0.9, self.pointer, 0, self.end)]


@pytest.mark.parametrize(
    "detector",
    [
        _MisreportingDetector(pointer="/other"),
        _MisreportingDetector(end=100),
    ],
)
def test_rejects_findings_outside_the_source_fragment(
    detector: _MisreportingDetector,
) -> None:
    with pytest.raises(DetectionError, match="invalid finding"):
        _runner(DetectorRegistration(detector, always_run=True)).scan(
            [ContentFragment("text", "/input")]
        )


def test_requires_at_least_one_detector() -> None:
    with pytest.raises(ValueError, match="at least one detector"):
        DetectorSelector([])

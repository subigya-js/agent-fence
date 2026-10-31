"""Finding aggregation keeps distinct evidence and non-overlapping edits."""

import base64
import json

from codex_filter.detection import (
    DetectorRunner,
    aggregate_findings,
    build_default_selector,
)
from codex_filter.extraction import extract_text_fragments
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.models import Finding


def _finding(
    detector: str,
    category: str,
    start: int,
    end: int,
    pointer: str = "/input",
) -> Finding:
    return Finding(category, detector, 0.9, pointer, start, end)


def test_groups_same_span_without_discarding_distinct_detectors() -> None:
    password = _finding("password_field_v1", "password", 10, 30)
    jwt = _finding("jwt_v1", "jwt", 10, 30)

    groups = aggregate_findings([password, jwt, password])

    assert len(groups) == 1
    assert (groups[0].start, groups[0].end) == (10, 30)
    assert set(groups[0].findings) == {password, jwt}
    assert len(groups[0].findings) == 2


def test_merges_partly_overlapping_chain_into_union_span() -> None:
    findings = [
        _finding("first", "first", 0, 5),
        _finding("second", "second", 4, 9),
        _finding("third", "third", 8, 12),
    ]

    groups = aggregate_findings(findings)

    assert len(groups) == 1
    assert (groups[0].start, groups[0].end) == (0, 12)
    assert len(groups[0].findings) == 3


def test_touching_ranges_stay_separate() -> None:
    groups = aggregate_findings(
        [_finding("first", "first", 0, 5), _finding("second", "second", 5, 10)]
    )

    assert [(group.start, group.end) for group in groups] == [(0, 5), (5, 10)]


def test_same_offsets_in_different_fields_stay_separate() -> None:
    groups = aggregate_findings(
        [
            _finding("first", "jwt", 0, 5, "/input/0/content"),
            _finding("second", "jwt", 0, 5, "/input/1/output"),
        ]
    )

    assert [group.json_pointer for group in groups] == [
        "/input/0/content",
        "/input/1/output",
    ]


def test_result_does_not_depend_on_detector_order() -> None:
    findings = [
        _finding("third", "jwt", 5, 10),
        _finding("first", "password", 0, 7),
        _finding("second", "jwt", 20, 30),
    ]

    assert aggregate_findings(findings) == aggregate_findings(reversed(findings))


def test_empty_input_has_no_groups() -> None:
    assert aggregate_findings([]) == []


def test_real_detectors_group_jwt_used_as_password() -> None:
    def encoded(value: dict[str, str]) -> str:
        data = json.dumps(value).encode()
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    token = f"{encoded({'alg': 'HS256'})}.{encoded({'sub': 'user'})}.c2ln"
    content = f"PASSWORD={token}"
    request: JsonValue = {"input": content}
    findings = DetectorRunner(build_default_selector()).scan(
        extract_text_fragments(request)
    )

    groups = aggregate_findings(findings)

    assert len(groups) == 1
    assert {finding.category for finding in groups[0].findings} == {
        "password",
        "jwt",
    }
    assert content[groups[0].start : groups[0].end] == token
    assert token not in repr(groups)

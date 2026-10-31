"""Checks for clue-indexed detector selection."""

import pytest

from codex_filter.detection import DetectorRegistration, DetectorSelector
from codex_filter.models import ContentFragment, Finding


class _NamedDetector:
    def __init__(self, name: str) -> None:
        self.name = name

    def detect(self, fragment: ContentFragment) -> list[Finding]:
        return []


def _names(selector: DetectorSelector, fragment: ContentFragment) -> list[str]:
    return [detector.name for detector in selector.select(fragment)]


def test_selects_all_matching_specialists_and_general_detector() -> None:
    selector = DetectorSelector(
        [
            DetectorRegistration(_NamedDetector("jwt"), always_run=True),
            DetectorRegistration(_NamedDetector("password"), clues=("PASSWORD",)),
            DetectorRegistration(
                _NamedDetector("private_key"), clues=("BEGIN PRIVATE KEY",)
            ),
            DetectorRegistration(_NamedDetector("unrelated"), clues=("AKIA",)),
        ]
    )
    fragment = ContentFragment(
        "database_password=x and -----BEGIN PRIVATE KEY-----", "/input"
    )

    assert _names(selector, fragment) == ["jwt", "password", "private_key"]


def test_location_can_select_a_detector_even_when_value_has_no_clue() -> None:
    selector = DetectorSelector(
        [
            DetectorRegistration(_NamedDetector("general"), always_run=True),
            DetectorRegistration(_NamedDetector("password"), clues=("DB_PASSWORD",)),
        ]
    )

    assert _names(selector, ContentFragment("opaque-value", "/config/db_password")) == [
        "general",
        "password",
    ]


def test_overlapping_clues_select_every_matching_detector_once() -> None:
    selector = DetectorSelector(
        [
            DetectorRegistration(_NamedDetector("general"), always_run=True),
            DetectorRegistration(_NamedDetector("key"), clues=("KEY",)),
            DetectorRegistration(_NamedDetector("api_key"), clues=("API_KEY",)),
        ]
    )

    assert _names(selector, ContentFragment("API_KEY and API_KEY", "/input")) == [
        "general",
        "key",
        "api_key",
    ]


def test_no_clue_still_selects_general_detector() -> None:
    selector = DetectorSelector(
        [
            DetectorRegistration(_NamedDetector("general"), always_run=True),
            DetectorRegistration(_NamedDetector("private_key"), clues=("BEGIN",)),
        ]
    )

    assert _names(selector, ContentFragment("ordinary text", "/input")) == [
        "general"
    ]


def test_rejects_configuration_without_general_detector() -> None:
    with pytest.raises(ValueError, match="general detector"):
        DetectorSelector(
            [DetectorRegistration(_NamedDetector("only"), clues=("TOKEN",))]
        )


def test_rejects_duplicate_detector_names() -> None:
    with pytest.raises(ValueError, match="unique"):
        DetectorSelector(
            [
                DetectorRegistration(_NamedDetector("same"), always_run=True),
                DetectorRegistration(_NamedDetector("same"), clues=("TOKEN",)),
            ]
        )


def test_rejects_registration_without_selection_rule() -> None:
    with pytest.raises(ValueError, match="needs clues"):
        DetectorRegistration(_NamedDetector("unreachable"))

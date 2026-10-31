"""Coordinate detectors across all extracted request fragments."""

from collections.abc import Iterable

from codex_filter.detection.selector import DetectorSelector
from codex_filter.models import ContentFragment, Finding


class DetectionError(Exception):
    """A scan could not complete reliably; callers must not treat it as clean."""


class DetectorRunner:
    """Run enabled detectors and collect their findings for one request."""

    def __init__(self, selector: DetectorSelector) -> None:
        self._selector = selector

    def scan(self, fragments: Iterable[ContentFragment]) -> list[Finding]:
        """Return every finding or raise if any detector fails or misreports."""

        findings: list[Finding] = []

        for fragment in fragments:
            for detector in self._selector.select(fragment):
                try:
                    reported = detector.detect(fragment)
                except Exception:
                    # Detector exceptions may contain raw input. Do not expose
                    # their messages in the error returned to a caller.
                    raise DetectionError(
                        f"detector {detector.name!r} failed"
                    ) from None

                for finding in reported:
                    if (
                        not isinstance(finding, Finding)
                        or finding.detector != detector.name
                        or finding.json_pointer != fragment.json_pointer
                        or finding.end > len(fragment.text)
                    ):
                        raise DetectionError(
                            f"detector {detector.name!r} returned an invalid finding"
                        )
                    findings.append(finding)

        return findings

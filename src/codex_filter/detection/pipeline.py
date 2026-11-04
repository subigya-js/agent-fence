"""Coordinate deterministic and local semantic detection without losing uncertainty."""

from collections.abc import Iterable
from dataclasses import dataclass

from codex_filter.detection.runner import DetectorRunner
from codex_filter.models import ContentFragment, Finding, UncertainCandidate
from codex_filter.semantic.detector import SemanticDetector


@dataclass(frozen=True, slots=True)
class DetectionResult:
    """Complete scan output; unresolved candidates are not treated as clean."""

    findings: tuple[Finding, ...] = ()
    uncertainties: tuple[UncertainCandidate, ...] = ()

    @property
    def is_clear(self) -> bool:
        """Return true only when no sensitive or unresolved span exists."""

        return not self.findings and not self.uncertainties


class DetectionPipeline:
    """Run fast built-ins first, then semantic analysis on uncovered values."""

    def __init__(
        self, deterministic: DetectorRunner, semantic: SemanticDetector
    ) -> None:
        self._deterministic = deterministic
        self._semantic = semantic

    def scan(self, fragments: Iterable[ContentFragment]) -> DetectionResult:
        """Return deterministic and semantic findings plus every uncertainty."""

        materialized = tuple(fragments)
        pointers = [fragment.json_pointer for fragment in materialized]
        if len(pointers) != len(set(pointers)):
            raise ValueError("content fragments must have unique JSON pointers")

        deterministic_findings = self._deterministic.scan(materialized)
        findings = list(deterministic_findings)
        uncertainties: list[UncertainCandidate] = []

        by_pointer: dict[str, list[Finding]] = {}
        for finding in deterministic_findings:
            by_pointer.setdefault(finding.json_pointer, []).append(finding)

        for fragment in materialized:
            result = self._semantic.scan(
                fragment, covered_by=by_pointer.get(fragment.json_pointer, ())
            )
            findings.extend(result.findings)
            uncertainties.extend(result.uncertainties)

        return DetectionResult(tuple(findings), tuple(uncertainties))

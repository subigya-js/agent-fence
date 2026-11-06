"""Coordinate deterministic and local semantic detection without losing uncertainty."""

from collections.abc import Iterable
from dataclasses import dataclass

from codex_filter.analysis.credentials import detect_cross_file_credentials
from codex_filter.analysis.models import ResolutionIssue, ResolutionLimits
from codex_filter.detection.runner import DetectorRunner
from codex_filter.models import ContentFragment, Finding, UncertainCandidate
from codex_filter.semantic.detector import SemanticDetector
from codex_filter.sources import SourceBundle


@dataclass(frozen=True, slots=True)
class DetectionResult:
    """Complete scan output; unresolved candidates are not treated as clean."""

    findings: tuple[Finding, ...] = ()
    uncertainties: tuple[UncertainCandidate, ...] = ()
    analysis_issues: tuple[ResolutionIssue, ...] = ()

    @property
    def is_clear(self) -> bool:
        """Return true only when no sensitive or unresolved span exists."""

        return not self.findings and not self.uncertainties and not self.analysis_issues


class DetectionPipeline:
    """Run fast built-ins first, then semantic analysis on uncovered values."""

    def __init__(
        self,
        deterministic: DetectorRunner,
        semantic: SemanticDetector,
        *,
        resolution_limits: ResolutionLimits | None = None,
    ) -> None:
        self._deterministic = deterministic
        self._semantic = semantic
        self._resolution_limits = resolution_limits or ResolutionLimits()

    def scan(self, fragments: Iterable[ContentFragment]) -> DetectionResult:
        """Return deterministic and semantic findings plus every uncertainty."""

        return self._scan(tuple(fragments))

    def scan_sources(self, bundle: SourceBundle) -> DetectionResult:
        """Run cross-file detection before semantic inspection of all text."""

        return self._scan(bundle.fragments, sources=bundle)

    def _scan(
        self,
        materialized: tuple[ContentFragment, ...],
        *,
        sources: SourceBundle | None = None,
    ) -> DetectionResult:
        pointers = [fragment.json_pointer for fragment in materialized]
        if len(pointers) != len(set(pointers)):
            raise ValueError("content fragments must have unique JSON pointers")

        deterministic_findings = self._deterministic.scan(materialized)
        findings = list(deterministic_findings)
        uncertainties: list[UncertainCandidate] = []
        issues: tuple[ResolutionIssue, ...] = ()
        if sources is not None:
            cross_file = detect_cross_file_credentials(
                sources, limits=self._resolution_limits
            )
            findings.extend(cross_file.findings)
            uncertainties.extend(cross_file.uncertainties)
            issues = cross_file.issues

        by_pointer: dict[str, list[Finding]] = {}
        for finding in findings:
            by_pointer.setdefault(finding.json_pointer, []).append(finding)

        for fragment in materialized:
            result = self._semantic.scan(
                fragment, covered_by=by_pointer.get(fragment.json_pointer, ())
            )
            findings.extend(result.findings)
            uncertainties.extend(result.uncertainties)

        return DetectionResult(tuple(findings), tuple(uncertainties), issues)

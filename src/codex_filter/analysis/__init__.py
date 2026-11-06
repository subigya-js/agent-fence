"""Bounded source relationship analysis with explicit unsupported cases."""

from codex_filter.analysis.credentials import (
    CrossFileDetectionResult,
    detect_cross_file_credentials,
)
from codex_filter.analysis.javascript import resolve_javascript_imports
from codex_filter.analysis.models import (
    ImportLink,
    ResolutionIssue,
    ResolutionIssueKind,
    ResolutionLimits,
    ResolutionResult,
    SourceSymbol,
)

__all__ = [
    "CrossFileDetectionResult",
    "ImportLink",
    "ResolutionIssue",
    "ResolutionIssueKind",
    "ResolutionLimits",
    "ResolutionResult",
    "SourceSymbol",
    "detect_cross_file_credentials",
    "resolve_javascript_imports",
]

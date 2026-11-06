"""Secure built-in decisions before user-defined policy is introduced."""

from dataclasses import dataclass
from enum import StrEnum

from codex_filter.analysis.models import ResolutionIssue
from codex_filter.detection.aggregator import aggregate_findings
from codex_filter.detection.pipeline import DetectionResult

_CATEGORY_PRIORITY = (
    "private_key",
    "jwt",
    "password",
    "credential",
    "personal_data",
    "proprietary_data",
    "other_sensitive",
)
_PLACEHOLDERS = {
    "private_key": "<private_key>",
    "jwt": "<jwt>",
    "password": "<password>",
    "credential": "<credential>",
    "personal_data": "<personal_data>",
    "proprietary_data": "<proprietary_data>",
    "other_sensitive": "<sensitive>",
}


class PolicyAction(StrEnum):
    """Actions currently supported by the secure built-in policy."""

    REPLACE = "replace"
    BLOCK = "block"


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """One enforcement decision addressed by source offsets, without raw data."""

    action: PolicyAction
    rule_id: str
    json_pointer: str
    start: int
    end: int
    replacement: str | None = None
    categories: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.rule_id:
            raise ValueError("rule_id must not be empty")
        if self.json_pointer and not self.json_pointer.startswith("/"):
            raise ValueError("json_pointer must be empty or start with '/'")
        if self.start < 0 or self.end <= self.start:
            raise ValueError("decision must have a non-empty span")
        if (self.action is PolicyAction.REPLACE) != (self.replacement is not None):
            raise ValueError("replacement is required exactly for replace decisions")


@dataclass(frozen=True, slots=True)
class PolicyEvaluation:
    """Deterministic decisions and whether forwarding must stop."""

    decisions: tuple[PolicyDecision, ...] = ()
    analysis_issues: tuple[ResolutionIssue, ...] = ()

    @property
    def blocked(self) -> bool:
        return bool(self.analysis_issues) or any(
            item.action is PolicyAction.BLOCK for item in self.decisions
        )


class BuiltInPolicy:
    """Replace detected values and block every unresolved semantic candidate."""

    def evaluate(self, detection: DetectionResult) -> PolicyEvaluation:
        decisions: list[PolicyDecision] = []

        for group in aggregate_findings(detection.findings):
            categories = tuple(sorted({item.category for item in group.findings}))
            selected = _select_category(categories)
            decisions.append(
                PolicyDecision(
                    action=PolicyAction.REPLACE,
                    rule_id=f"builtin.replace.{selected}",
                    json_pointer=group.json_pointer,
                    start=group.start,
                    end=group.end,
                    replacement=_PLACEHOLDERS.get(selected, "<sensitive>"),
                    categories=categories,
                )
            )

        for uncertain in detection.uncertainties:
            decisions.append(
                PolicyDecision(
                    action=PolicyAction.BLOCK,
                    rule_id="builtin.block.uncertain",
                    json_pointer=uncertain.json_pointer,
                    start=uncertain.start,
                    end=uncertain.end,
                )
            )

        return PolicyEvaluation(tuple(decisions), detection.analysis_issues)


def _select_category(categories: tuple[str, ...]) -> str:
    for category in _CATEGORY_PRIORITY:
        if category in categories:
            return category
    return "sensitive"

"""Group duplicate and overlapping findings without losing detector evidence."""

from collections.abc import Iterable
from dataclasses import dataclass

from codex_filter.models import Finding


@dataclass(frozen=True, slots=True)
class FindingGroup:
    """One affected text span and every distinct finding that overlaps it."""

    json_pointer: str
    start: int
    end: int
    findings: tuple[Finding, ...]


def aggregate_findings(findings: Iterable[Finding]) -> list[FindingGroup]:
    """Merge overlapping spans within each JSON field.

    Intervals use half-open offsets: [start, end). Exact duplicate findings
    are removed, while distinct detector reports and evidence are preserved.
    """

    ordered = sorted(
        set(findings),
        key=lambda finding: (
            finding.json_pointer,
            finding.start,
            finding.end,
            finding.category,
            finding.detector,
            finding.confidence,
            finding.evidence,
        ),
    )
    if not ordered:
        return []

    groups: list[FindingGroup] = []
    pointer = ordered[0].json_pointer
    start = ordered[0].start
    end = ordered[0].end
    members = [ordered[0]]

    for finding in ordered[1:]:
        if finding.json_pointer == pointer and finding.start < end:
            end = max(end, finding.end)
            members.append(finding)
            continue

        groups.append(FindingGroup(pointer, start, end, tuple(members)))
        pointer = finding.json_pointer
        start = finding.start
        end = finding.end
        members = [finding]

    groups.append(FindingGroup(pointer, start, end, tuple(members)))
    return groups

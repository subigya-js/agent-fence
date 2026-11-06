"""Rebase source views after verified edits without guessing boundary overlaps."""

from dataclasses import replace

from codex_filter.policy.builtin import PolicyAction, PolicyDecision
from codex_filter.sanitization.transformer import SanitizationError
from codex_filter.sources import SourceBinding, SourceBundle


def rebase_source_bindings(
    original: SourceBundle, decisions: tuple[PolicyDecision, ...]
) -> tuple[SourceBinding, ...]:
    """Map source views into a payload whose replacements were verified.

    Edits preceding a view shift both boundaries; contained edits change its
    length. An edit crossing a boundary destroys reliable provenance and must
    block validation rather than silently dropping the affected source file.
    """

    edits: dict[str, list[PolicyDecision]] = {}
    for decision in decisions:
        if decision.action is not PolicyAction.REPLACE or decision.replacement is None:
            raise SanitizationError("source rebasing requires replacement decisions")
        edits.setdefault(decision.json_pointer, []).append(decision)
    for values in edits.values():
        values.sort(key=lambda item: (item.start, item.end))
        previous_end = 0
        for decision in values:
            if decision.start < previous_end:
                raise SanitizationError("source rebasing edits overlap")
            previous_end = decision.end

    rebased: list[SourceBinding] = []
    for document in original.documents:
        binding = document.binding
        start = binding.payload_start
        end = start + len(document.text)
        start_delta = 0
        end_delta = 0
        for decision in edits.get(binding.json_pointer, ()):
            if decision.replacement is None:
                raise SanitizationError("source rebasing replacement is missing")
            delta = len(decision.replacement) - (decision.end - decision.start)
            if decision.end <= start:
                start_delta += delta
                end_delta += delta
            elif decision.start >= end:
                continue
            elif decision.start >= start and decision.end <= end:
                end_delta += delta
            else:
                raise SanitizationError("replacement crosses a source binding boundary")
        rebased.append(
            replace(
                binding, payload_start=start + start_delta, payload_end=end + end_delta
            )
        )
    return tuple(rebased)

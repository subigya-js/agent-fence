"""Enforce built-in privacy decisions and validate transformed requests."""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

from codex_filter.detection.pipeline import DetectionResult
from codex_filter.extraction import extract_text_fragments
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.models import ContentFragment
from codex_filter.policy.builtin import BuiltInPolicy, PolicyDecision
from codex_filter.sanitization import (
    SanitizationError,
    apply_replacements,
    verify_replacements,
)


class DetectionScanner(Protocol):
    """Detection capability required by the enforcement boundary."""

    def scan(self, fragments: tuple[ContentFragment, ...]) -> DetectionResult: ...


class EnforcementStatus(StrEnum):
    """Whether a request may be forwarded and whether it changed."""

    ALLOWED = "allowed"
    SANITIZED = "sanitized"
    BLOCKED = "blocked"


@dataclass(frozen=True, slots=True)
class EnforcementResult:
    """Forwardable payload or a fail-closed result, with safe metadata only."""

    status: EnforcementStatus
    decisions: tuple[PolicyDecision, ...] = ()
    payload: JsonValue | None = field(default=None, repr=False)
    initial_detection: DetectionResult = field(default_factory=DetectionResult)
    validation_detection: DetectionResult | None = None

    @property
    def can_forward(self) -> bool:
        return self.status is not EnforcementStatus.BLOCKED and self.payload is not None


class PrivacyEnforcer:
    """Detect, decide, transform, and re-scan before allowing forwarding."""

    def __init__(
        self, scanner: DetectionScanner, policy: BuiltInPolicy | None = None
    ) -> None:
        self._scanner = scanner
        self._policy = policy or BuiltInPolicy()

    def enforce(self, payload: JsonValue) -> EnforcementResult:
        initial = self._scanner.scan(tuple(extract_text_fragments(payload)))
        evaluation = self._policy.evaluate(initial)
        if evaluation.blocked:
            return EnforcementResult(
                EnforcementStatus.BLOCKED,
                decisions=evaluation.decisions,
                initial_detection=initial,
            )

        replacements = tuple(
            decision
            for decision in evaluation.decisions
            if decision.replacement is not None
        )
        try:
            transformed = apply_replacements(payload, replacements)
            verify_replacements(payload, transformed, replacements)
        except SanitizationError:
            return EnforcementResult(
                EnforcementStatus.BLOCKED,
                decisions=evaluation.decisions,
                initial_detection=initial,
            )

        validation = self._scanner.scan(
            tuple(extract_text_fragments(transformed))
        )
        if not validation.is_clear:
            return EnforcementResult(
                EnforcementStatus.BLOCKED,
                decisions=evaluation.decisions,
                initial_detection=initial,
                validation_detection=validation,
            )

        status = (
            EnforcementStatus.SANITIZED
            if replacements
            else EnforcementStatus.ALLOWED
        )
        return EnforcementResult(
            status,
            decisions=evaluation.decisions,
            payload=transformed,
            initial_detection=initial,
            validation_detection=validation,
        )

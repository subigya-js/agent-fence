"""Enforce built-in privacy decisions and validate transformed requests."""

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol, runtime_checkable

from codex_filter.detection.pipeline import DetectionResult
from codex_filter.extraction import extract_text_fragments
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.models import ContentFragment
from codex_filter.policy.builtin import BuiltInPolicy, PolicyDecision
from codex_filter.sanitization import (
    SanitizationError,
    apply_replacements,
    rebase_source_bindings,
    verify_replacements,
)
from codex_filter.sources import (
    SourceBinding,
    SourceBundle,
    SourceLimits,
    build_source_bundle,
)


class DetectionScanner(Protocol):
    """Detection capability required by the enforcement boundary."""

    def scan(self, fragments: tuple[ContentFragment, ...]) -> DetectionResult: ...


@runtime_checkable
class SourceDetectionScanner(DetectionScanner, Protocol):
    """A scanner that preserves explicit file provenance during detection."""

    def scan_sources(self, bundle: SourceBundle) -> DetectionResult: ...


class EnforcementStatus(StrEnum):
    """Whether a request may be forwarded and whether it changed."""

    ALLOWED = "allowed"
    SANITIZED = "sanitized"
    BLOCKED = "blocked"


class EnforcementBlockReason(StrEnum):
    """Safe failure codes without exception messages or request content."""

    POLICY_BLOCKED = "policy_blocked"
    DETECTION_FAILED = "detection_failed"
    TRANSFORMATION_FAILED = "transformation_failed"
    VALIDATION_FAILED = "validation_failed"
    SOURCE_SCANNING_UNAVAILABLE = "source_scanning_unavailable"


@dataclass(frozen=True, slots=True)
class EnforcementResult:
    """Forwardable payload or a fail-closed result, with safe metadata only."""

    status: EnforcementStatus
    decisions: tuple[PolicyDecision, ...] = ()
    payload: JsonValue | None = field(default=None, repr=False)
    initial_detection: DetectionResult = field(default_factory=DetectionResult)
    validation_detection: DetectionResult | None = None
    block_reason: EnforcementBlockReason | None = None

    @property
    def can_forward(self) -> bool:
        return self.status is not EnforcementStatus.BLOCKED and self.payload is not None


class PrivacyEnforcer:
    """Detect, decide, transform, and re-scan before allowing forwarding."""

    def __init__(
        self,
        scanner: DetectionScanner,
        policy: BuiltInPolicy | None = None,
        *,
        source_limits: SourceLimits | None = None,
    ) -> None:
        self._scanner = scanner
        self._policy = policy or BuiltInPolicy()
        self._source_limits = source_limits or SourceLimits()

    def enforce(
        self,
        payload: JsonValue,
        *,
        source_bindings: Sequence[SourceBinding] | None = None,
    ) -> EnforcementResult:
        """Enforce text detection or explicitly supplied source-aware detection.

        Bindings are supplied by the caller, never inferred from prompt text.
        Both scans must use source-aware analysis when bindings are provided.
        """

        if source_bindings is not None and not isinstance(
            self._scanner, SourceDetectionScanner
        ):
            return EnforcementResult(
                EnforcementStatus.BLOCKED,
                block_reason=EnforcementBlockReason.SOURCE_SCANNING_UNAVAILABLE,
            )
        try:
            bindings = tuple(source_bindings) if source_bindings is not None else None
            initial, original_sources = self._scan_request(payload, bindings)
        except Exception:
            # Scanner failures and malformed provenance must not fall back to
            # ordinary text inspection; exceptions may contain raw content.
            return EnforcementResult(
                EnforcementStatus.BLOCKED,
                block_reason=EnforcementBlockReason.DETECTION_FAILED,
            )
        evaluation = self._policy.evaluate(initial)
        if evaluation.blocked:
            return EnforcementResult(
                EnforcementStatus.BLOCKED,
                decisions=evaluation.decisions,
                initial_detection=initial,
                block_reason=EnforcementBlockReason.POLICY_BLOCKED,
            )

        replacements = tuple(
            decision
            for decision in evaluation.decisions
            if decision.replacement is not None
        )
        try:
            transformed = apply_replacements(payload, replacements)
            verify_replacements(payload, transformed, replacements)
            validation_bindings = (
                rebase_source_bindings(original_sources, replacements)
                if original_sources is not None
                else None
            )
        except SanitizationError:
            return EnforcementResult(
                EnforcementStatus.BLOCKED,
                decisions=evaluation.decisions,
                initial_detection=initial,
                block_reason=EnforcementBlockReason.TRANSFORMATION_FAILED,
            )

        try:
            validation, _ = self._scan_request(transformed, validation_bindings)
        except Exception:
            return EnforcementResult(
                EnforcementStatus.BLOCKED,
                decisions=evaluation.decisions,
                initial_detection=initial,
                block_reason=EnforcementBlockReason.VALIDATION_FAILED,
            )
        if not validation.is_clear:
            return EnforcementResult(
                EnforcementStatus.BLOCKED,
                decisions=evaluation.decisions,
                initial_detection=initial,
                validation_detection=validation,
                block_reason=EnforcementBlockReason.VALIDATION_FAILED,
            )

        status = (
            EnforcementStatus.SANITIZED if replacements else EnforcementStatus.ALLOWED
        )
        return EnforcementResult(
            status,
            decisions=evaluation.decisions,
            payload=transformed,
            initial_detection=initial,
            validation_detection=validation,
        )

    def _scan_request(
        self, payload: JsonValue, bindings: tuple[SourceBinding, ...] | None
    ) -> tuple[DetectionResult, SourceBundle | None]:
        sources = None
        if bindings is None:
            result = self._scanner.scan(tuple(extract_text_fragments(payload)))
        else:
            if not isinstance(self._scanner, SourceDetectionScanner):
                raise TypeError("source-aware scanning is required")
            sources = build_source_bundle(payload, bindings, limits=self._source_limits)
            result = self._scanner.scan_sources(sources)
        if not isinstance(result, DetectionResult):
            raise TypeError("scanner returned an invalid detection result")
        return result, sources

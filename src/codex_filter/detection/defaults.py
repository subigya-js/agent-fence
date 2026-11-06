"""Production registration for the detectors currently built into Codex Filter."""

from codex_filter.analysis.models import ResolutionLimits
from codex_filter.detection.credential_url import CredentialUrlDetector
from codex_filter.detection.jwt import JwtDetector
from codex_filter.detection.password_field import PasswordFieldDetector
from codex_filter.detection.pipeline import DetectionPipeline
from codex_filter.detection.runner import DetectorRunner
from codex_filter.detection.selector import DetectorRegistration, DetectorSelector
from codex_filter.semantic.adjudicator import SemanticAdjudicator
from codex_filter.semantic.base import SemanticClassifier
from codex_filter.semantic.detector import SemanticDetector


def build_default_selector() -> DetectorSelector:
    """Build the clue index once when a detection pipeline is configured."""

    return DetectorSelector(
        (
            DetectorRegistration(JwtDetector(), always_run=True),
            DetectorRegistration(CredentialUrlDetector(), always_run=True),
            DetectorRegistration(PasswordFieldDetector(), clues=("password", "passwd")),
        )
    )


def build_default_pipeline(
    classifier: SemanticClassifier, *, resolution_limits: ResolutionLimits | None = None
) -> DetectionPipeline:
    """Build the combined deterministic and adjudicated semantic pipeline."""

    deterministic = DetectorRunner(build_default_selector())
    semantic = SemanticDetector(SemanticAdjudicator(classifier))
    return DetectionPipeline(
        deterministic, semantic, resolution_limits=resolution_limits
    )

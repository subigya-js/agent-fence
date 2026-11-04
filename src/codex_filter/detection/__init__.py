"""Built-in detection components."""

from codex_filter.detection.aggregator import FindingGroup, aggregate_findings
from codex_filter.detection.credential_url import CredentialUrlDetector
from codex_filter.detection.defaults import (
    build_default_pipeline,
    build_default_selector,
)
from codex_filter.detection.jwt import JwtDetector
from codex_filter.detection.password_field import PasswordFieldDetector
from codex_filter.detection.pipeline import DetectionPipeline, DetectionResult
from codex_filter.detection.runner import DetectionError, DetectorRunner
from codex_filter.detection.selector import DetectorRegistration, DetectorSelector

__all__ = [
    "CredentialUrlDetector",
    "DetectionError",
    "DetectionPipeline",
    "DetectionResult",
    "DetectorRegistration",
    "DetectorRunner",
    "DetectorSelector",
    "FindingGroup",
    "JwtDetector",
    "PasswordFieldDetector",
    "aggregate_findings",
    "build_default_pipeline",
    "build_default_selector",
]

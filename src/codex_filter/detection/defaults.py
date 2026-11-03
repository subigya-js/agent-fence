"""Production registration for the detectors currently built into Codex Filter."""

from codex_filter.detection.credential_url import CredentialUrlDetector
from codex_filter.detection.jwt import JwtDetector
from codex_filter.detection.password_field import PasswordFieldDetector
from codex_filter.detection.selector import DetectorRegistration, DetectorSelector


def build_default_selector() -> DetectorSelector:
    """Build the clue index once when a detection pipeline is configured."""

    return DetectorSelector(
        (
            DetectorRegistration(JwtDetector(), always_run=True),
            DetectorRegistration(CredentialUrlDetector(), always_run=True),
            DetectorRegistration(
                PasswordFieldDetector(), clues=("password", "passwd")
            ),
        )
    )

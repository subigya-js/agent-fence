"""Contract shared by all sensitive-data detectors."""

from typing import Protocol

from codex_filter.models import ContentFragment, Finding


class Detector(Protocol):
    """Examine a fragment and report sensitive spans using common findings."""

    @property
    def name(self) -> str:
        """Stable identifier for audit and testing."""
        ...

    def detect(self, fragment: ContentFragment) -> list[Finding]:
        """Return offsets relative to the fragment's text."""
        ...

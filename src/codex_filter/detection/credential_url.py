"""Detect credential values embedded in URL user-info and query parameters."""

from codex_filter.models import ContentFragment, Finding
from codex_filter.recognition.credential_urls import find_credential_url_spans


class CredentialUrlDetector:
    """Report exact credential-value spans without retaining complete URLs."""

    name = "credential_url_v1"

    def detect(self, fragment: ContentFragment) -> list[Finding]:
        return [
            Finding(
                category="credential",
                detector=self.name,
                confidence=0.95,
                json_pointer=fragment.json_pointer,
                start=span.start,
                end=span.end,
                evidence=(span.component,),
            )
            for span in find_credential_url_spans(fragment.text)
        ]

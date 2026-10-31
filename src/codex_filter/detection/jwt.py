"""Detect compact, signed JWT-shaped values by decoding their structure."""

import base64
import binascii
import json
import re

from codex_filter.models import ContentFragment, Finding

_MAX_CANDIDATE_LENGTH = 8_192
_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?P<token>[A-Za-z0-9_-]{2,4096}\.[A-Za-z0-9_-]{2,4096}\."
    r"[A-Za-z0-9_-]{1,4096})"
    r"(?![A-Za-z0-9_-])"
)


class JwtDetector:
    """Find plausible JWTs without verifying their cryptographic signatures."""

    name = "jwt_v1"

    def detect(self, fragment: ContentFragment) -> list[Finding]:
        findings: list[Finding] = []

        for match in _CANDIDATE.finditer(fragment.text):
            candidate = match.group("token")
            if len(candidate) > _MAX_CANDIDATE_LENGTH:
                continue

            if not _has_jwt_structure(candidate):
                continue

            findings.append(
                Finding(
                    category="jwt",
                    detector=self.name,
                    confidence=0.95,
                    json_pointer=fragment.json_pointer,
                    start=match.start("token"),
                    end=match.end("token"),
                    evidence=(
                        "three_segments",
                        "json_header_with_algorithm",
                        "json_payload",
                        "encoded_signature",
                    ),
                )
            )

        return findings


def _has_jwt_structure(candidate: str) -> bool:
    header_segment, payload_segment, signature_segment = candidate.split(".")
    header = _decode_json_object(header_segment)
    payload = _decode_json_object(payload_segment)
    signature = _decode_base64url(signature_segment)
    algorithm = header.get("alg") if header is not None else None

    return bool(
        header is not None
        and payload is not None
        and signature
        and isinstance(algorithm, str)
        and algorithm.strip()
    )


def _decode_json_object(segment: str) -> dict[str, object] | None:
    decoded = _decode_base64url(segment)
    if decoded is None:
        return None

    try:
        value = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None

    if not isinstance(value, dict):
        return None
    return value


def _decode_base64url(segment: str) -> bytes | None:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None

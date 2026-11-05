"""Exact-span transformation of JSON request payloads."""

from codex_filter.sanitization.transformer import (
    SanitizationError,
    apply_replacements,
)
from codex_filter.sanitization.verifier import verify_replacements

__all__ = ["SanitizationError", "apply_replacements", "verify_replacements"]

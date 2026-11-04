"""Exact-span transformation of JSON request payloads."""

from codex_filter.sanitization.transformer import (
    SanitizationError,
    apply_replacements,
)

__all__ = ["SanitizationError", "apply_replacements"]

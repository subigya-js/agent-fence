"""Exact-span transformation of JSON request payloads."""

from codex_filter.sanitization.source_bindings import rebase_source_bindings
from codex_filter.sanitization.transformer import (
    SanitizationError,
    apply_replacements,
)
from codex_filter.sanitization.verifier import verify_replacements

__all__ = [
    "SanitizationError",
    "apply_replacements",
    "rebase_source_bindings",
    "verify_replacements",
]

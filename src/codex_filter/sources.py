"""Explicit source identity and request locations for language analyzers.

Bindings must come from a protocol adapter or caller that knows the file's
identity. File names embedded in prompt text are not inferred as provenance.
This module reads only the supplied JSON payload, never the local filesystem.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import PurePosixPath

from codex_filter.extraction import extract_text_fragments
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.models import ContentFragment, Finding


class SourceLanguage(StrEnum):
    """Source identity only; a language label does not imply analyzer support."""

    JAVASCRIPT = "javascript"
    JSX = "jsx"
    TYPESCRIPT = "typescript"
    TSX = "tsx"
    PYTHON = "python"
    UNKNOWN = "unknown"


_EXTENSIONS = {
    ".js": SourceLanguage.JAVASCRIPT,
    ".mjs": SourceLanguage.JAVASCRIPT,
    ".cjs": SourceLanguage.JAVASCRIPT,
    ".jsx": SourceLanguage.JSX,
    ".ts": SourceLanguage.TYPESCRIPT,
    ".mts": SourceLanguage.TYPESCRIPT,
    ".cts": SourceLanguage.TYPESCRIPT,
    ".tsx": SourceLanguage.TSX,
    ".py": SourceLanguage.PYTHON,
}


@dataclass(frozen=True, slots=True)
class SourceBinding:
    """Identify code inside one outgoing JSON string, using character offsets.

    Paths are canonical repository-relative POSIX paths. payload_end defaults
    to the end of the string. source_start is the code's character offset in
    its source file, not a line number or a UTF-8 byte offset. A partial read
    must declare is_complete=False, even if source_start happens to be zero.
    """

    path: str
    json_pointer: str
    language: SourceLanguage | None = None
    payload_start: int = 0
    payload_end: int | None = None
    source_start: int = 0
    is_complete: bool = True

    def __post_init__(self) -> None:
        _validate_path(self.path)
        if self.json_pointer and not self.json_pointer.startswith("/"):
            raise ValueError("source JSON pointer must be rooted")
        if self.language is not None and not isinstance(self.language, SourceLanguage):
            raise TypeError("source language must be a SourceLanguage")
        if self.payload_start < 0 or self.source_start < 0:
            raise ValueError("source offsets must not be negative")
        if self.payload_end is not None and self.payload_end < self.payload_start:
            raise ValueError("source payload span is reversed")
        if self.is_complete and self.source_start != 0:
            raise ValueError("complete source files must start at offset zero")


@dataclass(frozen=True, slots=True)
class SourceDocument:
    """One supplied file or file slice, anchored to its outgoing request."""

    binding: SourceBinding
    language: SourceLanguage
    text: str = field(repr=False)

    def finding(
        self,
        *,
        start: int,
        end: int,
        category: str,
        detector: str,
        confidence: float,
        evidence: tuple[str, ...] = (),
    ) -> Finding:
        """Map analyzer-local character offsets to ordinary request findings."""

        if start < 0 or end <= start or end > len(self.text):
            raise ValueError("analyzer span does not belong to source document")
        return Finding(
            category=category,
            detector=detector,
            confidence=confidence,
            json_pointer=self.binding.json_pointer,
            start=self.binding.payload_start + start,
            end=self.binding.payload_start + end,
            evidence=evidence,
        )


@dataclass(frozen=True, slots=True)
class SourceLimits:
    """Bound the explicitly supplied source set; exceeding limits is an error."""

    max_documents: int = 32
    max_total_characters: int = 250_000

    def __post_init__(self) -> None:
        if self.max_documents < 1 or self.max_total_characters < 1:
            raise ValueError("source limits must be positive")


@dataclass(frozen=True, slots=True)
class SourceBundle:
    """All extracted request strings plus explicitly identified code views.

    Ordinary prompts and tool output stay in fragments even when they have no
    file binding. Source metadata must never reduce text detection coverage.
    One file identity is allowed per bundle until versioned snapshots and
    multiple slices of the same file can be resolved explicitly.
    """

    fragments: tuple[ContentFragment, ...] = field(repr=False)
    documents: tuple[SourceDocument, ...] = field(repr=False)


_DEFAULT_LIMITS = SourceLimits()


def build_source_bundle(
    payload: JsonValue,
    bindings: Sequence[SourceBinding],
    *,
    limits: SourceLimits = _DEFAULT_LIMITS,
) -> SourceBundle:
    """Validate file bindings against this request and retain unbound text.

    Empty string leaves are valid empty source files, although the ordinary
    extractor intentionally excludes them from text detection.
    """

    if len(bindings) > limits.max_documents:
        raise ValueError("source document count exceeds configured limit")
    fragments = tuple(extract_text_fragments(payload))
    documents: list[SourceDocument] = []
    paths: set[str] = set()
    spans: dict[str, list[tuple[int, int]]] = {}
    total = 0
    for binding in bindings:
        if binding.path in paths:
            raise ValueError(
                "duplicate source identity requires explicit disambiguation"
            )
        text = _resolve_string(payload, binding.json_pointer)
        end = len(text) if binding.payload_end is None else binding.payload_end
        if binding.payload_start > len(text) or end > len(text):
            raise ValueError("source binding exceeds request string bounds")
        existing = spans.setdefault(binding.json_pointer, [])
        if any(
            binding.payload_start < right and end > left for left, right in existing
        ):
            raise ValueError("source bindings overlap within a request string")
        existing.append((binding.payload_start, end))
        code = text[binding.payload_start : end]
        total += len(code)
        if total > limits.max_total_characters:
            raise ValueError("source content exceeds configured character limit")
        paths.add(binding.path)
        documents.append(
            SourceDocument(
                binding=binding,
                language=binding.language or _infer_language(binding.path),
                text=code,
            )
        )
    return SourceBundle(fragments=fragments, documents=tuple(documents))


def _infer_language(path: str) -> SourceLanguage:
    return _EXTENSIONS.get(PurePosixPath(path).suffix.lower(), SourceLanguage.UNKNOWN)


def _validate_path(path: str) -> None:
    if (
        not path
        or path.startswith("/")
        or "\\" in path
        or ":" in path
        or any(ord(character) < 32 or ord(character) == 127 for character in path)
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        raise ValueError(
            "source path must be a canonical repository-relative POSIX path"
        )


def _resolve_string(payload: JsonValue, pointer: str) -> str:
    current = payload
    if pointer:
        for raw_token in pointer[1:].split("/"):
            index = 0
            while index < len(raw_token):
                if raw_token[index] == "~":
                    if index + 1 == len(raw_token) or raw_token[index + 1] not in "01":
                        raise ValueError(
                            "source JSON pointer contains an invalid escape"
                        )
                    index += 1
                index += 1
            component = raw_token.replace("~1", "/").replace("~0", "~")
            if isinstance(current, dict) and component in current:
                current = current[component]
            elif isinstance(current, list) and (
                component == "0"
                or (
                    component.isascii()
                    and component.isdecimal()
                    and not component.startswith("0")
                )
            ):
                position = int(component)
                if position >= len(current):
                    raise ValueError("source JSON pointer does not exist")
                current = current[position]
            else:
                raise ValueError("source JSON pointer does not exist")
    if not isinstance(current, str):
        raise ValueError("source binding must reference a JSON string")
    return current

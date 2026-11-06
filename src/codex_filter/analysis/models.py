"""Source relationships expressed without retaining source code or values."""

from dataclasses import dataclass, field
from enum import StrEnum


class ResolutionIssueKind(StrEnum):
    """Reasons the resolver cannot establish a supported symbol relationship."""

    UNSUPPORTED_LANGUAGE = "unsupported_language"
    PARTIAL_FILE = "partial_file"
    PARSE_ERROR = "parse_error"
    UNSUPPORTED_IMPORT = "unsupported_import"
    UNSUPPORTED_EXPORT = "unsupported_export"
    UNSUPPORTED_MODULE_SPECIFIER = "unsupported_module_specifier"
    MODULE_NOT_SUPPLIED = "module_not_supplied"
    AMBIGUOUS_MODULE = "ambiguous_module"
    MODULE_NOT_ANALYZABLE = "module_not_analyzable"
    EXPORT_NOT_FOUND = "export_not_found"
    AMBIGUOUS_SYMBOL = "ambiguous_symbol"
    UNSUPPORTED_FLOW = "unsupported_flow"
    UNSUPPORTED_INITIALIZER = "unsupported_initializer"
    MUTABLE_BINDING = "mutable_binding"


@dataclass(frozen=True, slots=True)
class SourceSymbol:
    """A top-level declaration, with character offsets local to its document."""

    path: str
    name: str = field(repr=False)
    start: int
    end: int
    declaration_kind: str
    initializer_start: int | None = None
    initializer_end: int | None = None


@dataclass(frozen=True, slots=True)
class ImportLink:
    """One named import bound to its source declaration; not a data-flow proof."""

    importing_path: str
    local_name: str = field(repr=False)
    exported_name: str = field(repr=False)
    start: int
    end: int
    declaration: SourceSymbol


@dataclass(frozen=True, slots=True)
class ResolutionIssue:
    """A safe diagnostic location; raw specifiers and source are excluded."""

    kind: ResolutionIssueKind
    path: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class ResolutionResult:
    """Established direct links and all unsupported or unresolved cases.

    Absence of issues means only that this resolver's declared scope completed;
    it makes no statement about secret detection or request forwarding safety.
    """

    links: tuple[ImportLink, ...] = ()
    issues: tuple[ResolutionIssue, ...] = ()


@dataclass(frozen=True, slots=True)
class ResolutionLimits:
    """Hard limits; excess work raises instead of returning partial success."""

    max_documents: int = 32
    max_characters: int = 250_000
    max_nodes: int = 100_000
    max_imports: int = 512

    def __post_init__(self) -> None:
        if (
            min(
                self.max_documents,
                self.max_characters,
                self.max_nodes,
                self.max_imports,
            )
            < 1
        ):
            raise ValueError("resolution limits must be positive")

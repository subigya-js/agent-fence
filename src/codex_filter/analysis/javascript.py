"""Resolve a bounded subset of JS/TS ESM imports among supplied source files.

Supported: top-level named variable exports, local export aliases, named
relative imports and import aliases. Resolution does not inspect the disk,
package manifests, tsconfig aliases, or runtime module loading. It deliberately
reports ambiguous extension/index matches instead of guessing runtime precedence.
"""

import posixpath
from bisect import bisect_left
from dataclasses import dataclass, field
from pathlib import PurePosixPath

import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from codex_filter.analysis.models import (
    ImportLink,
    ResolutionIssue,
    ResolutionIssueKind,
    ResolutionLimits,
    ResolutionResult,
    SourceSymbol,
)
from codex_filter.sources import SourceBundle, SourceDocument, SourceLanguage

_TS = Language(tree_sitter_typescript.language_typescript())
_TSX = Language(tree_sitter_typescript.language_tsx())
_SUPPORTED = frozenset(
    {
        SourceLanguage.JAVASCRIPT,
        SourceLanguage.JSX,
        SourceLanguage.TYPESCRIPT,
        SourceLanguage.TSX,
    }
)
_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
_DEFAULT_LIMITS = ResolutionLimits()


@dataclass(frozen=True, slots=True)
class _NamedImport:
    imported_name: str = field(repr=False)
    local_name: str = field(repr=False)
    specifier: str = field(repr=False)
    start: int
    end: int


@dataclass(slots=True)
class _Module:
    document: SourceDocument
    declarations: dict[str, list[SourceSymbol]] = field(default_factory=dict)
    exports: dict[str, list[str]] = field(default_factory=dict)
    imports: list[_NamedImport] = field(default_factory=list)
    analyzable: bool = True


def resolve_javascript_imports(
    bundle: SourceBundle, *, limits: ResolutionLimits = _DEFAULT_LIMITS
) -> ResolutionResult:
    """Resolve direct named imports only; unsupported cases remain explicit.

    Every parser and symbol offset is converted to Python character offsets.
    The caller must retain issues and must not treat unresolved links as safe.
    No transitive traversal occurs, so cycles cannot trigger recursive loading.
    """

    if len(bundle.documents) > limits.max_documents:
        raise ValueError("resolution document limit exceeded")
    if sum(len(document.text) for document in bundle.documents) > limits.max_characters:
        raise ValueError("resolution character limit exceeded")
    paths = [document.binding.path for document in bundle.documents]
    if len(paths) != len(set(paths)):
        raise ValueError("resolution requires unique source identities")

    issues: list[ResolutionIssue] = []
    modules: dict[str, _Module] = {}
    node_count = 0
    import_count = 0
    for document in bundle.documents:
        module, nodes = _index(document, issues, limits.max_nodes - node_count)
        modules[document.binding.path] = module
        node_count += nodes
        import_count += len(module.imports)
        if import_count > limits.max_imports:
            raise ValueError("resolution import limit exceeded")

    links: list[ImportLink] = []
    for path, module in modules.items():
        if not module.analyzable:
            continue
        local_names: dict[str, int] = {}
        for item in module.imports:
            local_names[item.local_name] = local_names.get(item.local_name, 0) + 1
        for item in module.imports:
            if (
                local_names[item.local_name] > 1
                or item.local_name in module.declarations
            ):
                issues.append(
                    _import_issue(ResolutionIssueKind.AMBIGUOUS_SYMBOL, path, item)
                )
                continue
            target, failure = _resolve_module(path, item.specifier, modules)
            if failure is not None:
                issues.append(_import_issue(failure, path, item))
                continue
            if target is None:
                raise ValueError("module resolution returned no target or failure")
            names = target.exports.get(item.imported_name, [])
            if not names:
                issues.append(
                    _import_issue(ResolutionIssueKind.EXPORT_NOT_FOUND, path, item)
                )
                continue
            declarations = target.declarations.get(names[0], [])
            if len(names) != 1 or len(declarations) > 1:
                issues.append(
                    _import_issue(ResolutionIssueKind.AMBIGUOUS_SYMBOL, path, item)
                )
            elif not declarations:
                issues.append(
                    _import_issue(ResolutionIssueKind.UNSUPPORTED_EXPORT, path, item)
                )
            else:
                links.append(
                    ImportLink(
                        path,
                        item.local_name,
                        item.imported_name,
                        item.start,
                        item.end,
                        declarations[0],
                    )
                )
    return ResolutionResult(tuple(links), tuple(issues))


def _index(
    document: SourceDocument, issues: list[ResolutionIssue], remaining_nodes: int
) -> tuple[_Module, int]:
    module = _Module(document)
    path = document.binding.path
    if document.language not in _SUPPORTED or not document.binding.is_complete:
        kind = (
            ResolutionIssueKind.UNSUPPORTED_LANGUAGE
            if document.language not in _SUPPORTED
            else ResolutionIssueKind.PARTIAL_FILE
        )
        issues.append(ResolutionIssue(kind, path, 0, len(document.text)))
        module.analyzable = False
        return module, 0

    language = (
        _TSX if document.language in {SourceLanguage.JSX, SourceLanguage.TSX} else _TS
    )
    source = document.text.encode("utf-8")
    root = Parser(language).parse(source).root_node
    offsets = [0]
    for character in document.text:
        offsets.append(offsets[-1] + len(character.encode("utf-8")))

    pending = [root]
    nodes = 0
    while pending:
        node = pending.pop()
        nodes += 1
        if nodes > remaining_nodes:
            raise ValueError("resolution syntax node limit exceeded")
        pending.extend(reversed(node.named_children))
        if node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is not None and _text(function, source) in {
                "import",
                "require",
            }:
                issues.append(
                    _node_issue(
                        ResolutionIssueKind.UNSUPPORTED_IMPORT, path, node, offsets
                    )
                )

    if root.has_error:
        issues.append(
            ResolutionIssue(
                ResolutionIssueKind.PARSE_ERROR, path, 0, len(document.text)
            )
        )
        module.analyzable = False
        return module, nodes

    for statement in root.named_children:
        if statement.type in {"lexical_declaration", "variable_declaration"}:
            _declarations(module, statement, source, offsets)
        elif statement.type == "export_statement":
            _exports(module, statement, source, offsets, issues)
        elif statement.type == "import_statement":
            _imports(module, statement, source, offsets, issues)
    return module, nodes


def _declarations(
    module: _Module, declaration: Node, source: bytes, offsets: list[int]
) -> list[str]:
    names: list[str] = []
    kind = declaration.children[0].type
    for child in declaration.named_children:
        if child.type != "variable_declarator":
            continue
        name = child.child_by_field_name("name")
        value = child.child_by_field_name("value")
        if name is None or name.type != "identifier":
            continue
        identifier = _text(name, source)
        symbol = SourceSymbol(
            module.document.binding.path,
            identifier,
            _character(offsets, child.start_byte),
            _character(offsets, child.end_byte),
            kind,
            _character(offsets, value.start_byte) if value is not None else None,
            _character(offsets, value.end_byte) if value is not None else None,
        )
        module.declarations.setdefault(identifier, []).append(symbol)
        names.append(identifier)
    return names


def _exports(
    module: _Module,
    node: Node,
    source: bytes,
    offsets: list[int],
    issues: list[ResolutionIssue],
) -> None:
    if any(child.type == "type" for child in node.children):
        return
    if node.child_by_field_name("source") is not None or any(
        child.type == "default" for child in node.children
    ):
        issues.append(
            _node_issue(
                ResolutionIssueKind.UNSUPPORTED_EXPORT,
                module.document.binding.path,
                node,
                offsets,
            )
        )
        return
    declaration = node.child_by_field_name("declaration")
    if declaration is not None:
        if declaration.type in {"lexical_declaration", "variable_declaration"}:
            names = _declarations(module, declaration, source, offsets)
            for exported_name in names:
                module.exports.setdefault(exported_name, []).append(exported_name)
            if len(names) == len(declaration.named_children):
                return
        issues.append(
            _node_issue(
                ResolutionIssueKind.UNSUPPORTED_EXPORT,
                module.document.binding.path,
                node,
                offsets,
            )
        )
        return
    clause = next(
        (child for child in node.named_children if child.type == "export_clause"), None
    )
    if clause is None:
        issues.append(
            _node_issue(
                ResolutionIssueKind.UNSUPPORTED_EXPORT,
                module.document.binding.path,
                node,
                offsets,
            )
        )
        return
    for specifier in clause.named_children:
        if any(child.type == "type" for child in specifier.children):
            continue
        name = specifier.child_by_field_name("name")
        alias = specifier.child_by_field_name("alias")
        if (
            name is None
            or name.type != "identifier"
            or (alias is not None and alias.type != "identifier")
        ):
            issues.append(
                _node_issue(
                    ResolutionIssueKind.UNSUPPORTED_EXPORT,
                    module.document.binding.path,
                    specifier,
                    offsets,
                )
            )
            continue
        local = _text(name, source)
        module.exports.setdefault(
            _text(alias, source) if alias is not None else local, []
        ).append(local)


def _imports(
    module: _Module,
    node: Node,
    source: bytes,
    offsets: list[int],
    issues: list[ResolutionIssue],
) -> None:
    if any(child.type == "type" for child in node.children):
        return
    path = module.document.binding.path
    raw_source = node.child_by_field_name("source")
    clause = next(
        (child for child in node.named_children if child.type == "import_clause"), None
    )
    if (
        raw_source is None
        or clause is None
        or any(child.type == "escape_sequence" for child in raw_source.named_children)
    ):
        issues.append(
            _node_issue(ResolutionIssueKind.UNSUPPORTED_IMPORT, path, node, offsets)
        )
        return
    if any(
        child.type not in {"import_clause", "string"} for child in node.named_children
    ):
        issues.append(
            _node_issue(ResolutionIssueKind.UNSUPPORTED_IMPORT, path, node, offsets)
        )
        return
    specifier = _text(raw_source, source)[1:-1]
    for child in clause.named_children:
        if child.type != "named_imports":
            issues.append(
                _node_issue(
                    ResolutionIssueKind.UNSUPPORTED_IMPORT, path, child, offsets
                )
            )
            continue
        for item in child.named_children:
            if any(part.type == "type" for part in item.children):
                continue
            name = item.child_by_field_name("name")
            alias = item.child_by_field_name("alias")
            if name is None or name.type != "identifier":
                issues.append(
                    _node_issue(
                        ResolutionIssueKind.UNSUPPORTED_IMPORT, path, item, offsets
                    )
                )
                continue
            module.imports.append(
                _NamedImport(
                    _text(name, source),
                    _text(alias, source) if alias is not None else _text(name, source),
                    specifier,
                    _character(offsets, item.start_byte),
                    _character(offsets, item.end_byte),
                )
            )


def _resolve_module(
    importer: str, specifier: str, modules: dict[str, _Module]
) -> tuple[_Module | None, ResolutionIssueKind | None]:
    if not specifier.startswith(("./", "../")) or any(
        character in specifier for character in "\\?#\x00"
    ):
        return None, ResolutionIssueKind.UNSUPPORTED_MODULE_SPECIFIER
    base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), specifier))
    if base in {".", ".."} or base.startswith("../") or base.startswith("/"):
        return None, ResolutionIssueKind.UNSUPPORTED_MODULE_SPECIFIER
    candidates = [base]
    if not PurePosixPath(base).suffix:
        candidates.extend(base + extension for extension in _EXTENSIONS)
        candidates.extend(base + "/index" + extension for extension in _EXTENSIONS)
    matches = [modules[candidate] for candidate in candidates if candidate in modules]
    if not matches:
        return None, ResolutionIssueKind.MODULE_NOT_SUPPLIED
    if len(matches) > 1:
        return None, ResolutionIssueKind.AMBIGUOUS_MODULE
    if not matches[0].analyzable:
        return None, ResolutionIssueKind.MODULE_NOT_ANALYZABLE
    return matches[0], None


def _text(node: Node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8")


def _character(offsets: list[int], byte_offset: int) -> int:
    position = bisect_left(offsets, byte_offset)
    if position == len(offsets) or offsets[position] != byte_offset:
        raise ValueError("parser offset is not a character boundary")
    return position


def _node_issue(
    kind: ResolutionIssueKind, path: str, node: Node, offsets: list[int]
) -> ResolutionIssue:
    return ResolutionIssue(
        kind,
        path,
        _character(offsets, node.start_byte),
        _character(offsets, node.end_byte),
    )


def _import_issue(
    kind: ResolutionIssueKind, path: str, item: _NamedImport
) -> ResolutionIssue:
    return ResolutionIssue(kind, path, item.start, item.end)

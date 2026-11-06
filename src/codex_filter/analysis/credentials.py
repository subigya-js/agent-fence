"""Trace direct imported credential uses to immutable string initializers.

This is deliberately one-hop analysis. Aliases, function returns, computed
properties, mutable source bindings, and transformations remain unresolved.
It produces ordinary findings and explicit uncertainty; it does not forward
requests or read files outside the supplied bundle.
"""

from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass, field

import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from codex_filter.analysis.javascript import resolve_javascript_imports
from codex_filter.analysis.models import (
    ImportLink,
    ResolutionIssue,
    ResolutionIssueKind,
    ResolutionLimits,
)
from codex_filter.models import Finding, UncertainCandidate
from codex_filter.recognition.credential_names import is_credential_name
from codex_filter.recognition.placeholders import is_explicit_placeholder
from codex_filter.sources import SourceBundle, SourceDocument, SourceLanguage

_NAME = "cross_file_credential_v1"
_TS = Language(tree_sitter_typescript.language_typescript())
_TSX = Language(tree_sitter_typescript.language_tsx())
_DEFAULT_LIMITS = ResolutionLimits()
_FUNCTIONS = frozenset(
    {
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "arrow_function",
        "method_definition",
    }
)
_BLOCKS = frozenset(
    {
        "statement_block",
        "catch_clause",
        "for_statement",
        "for_in_statement",
        "switch_body",
        "class_body",
        "class_static_block",
    }
)


@dataclass(frozen=True, slots=True)
class CrossFileDetectionResult:
    """Cross-file findings plus unresolved source spans and analysis issues."""

    findings: tuple[Finding, ...] = ()
    uncertainties: tuple[UncertainCandidate, ...] = ()
    issues: tuple[ResolutionIssue, ...] = ()


@dataclass(slots=True)
class _Scope:
    parent: _Scope | None = None
    is_function: bool = False
    # True identifies an imported binding; False identifies a local shadow.
    bindings: dict[str, bool] = field(default_factory=dict)


@dataclass(slots=True)
class _Parsed:
    document: SourceDocument
    source: bytes = field(repr=False)
    offsets: list[int]
    nodes: dict[tuple[int, int], Node] = field(default_factory=dict, repr=False)
    references: list[tuple[Node, _Scope]] = field(default_factory=list, repr=False)
    conflicting_imports: set[str] = field(default_factory=set)


def detect_cross_file_credentials(
    bundle: SourceBundle, *, limits: ResolutionLimits = _DEFAULT_LIMITS
) -> CrossFileDetectionResult:
    """Resolve imports, respect lexical shadows, and locate original literals.

    A direct credential object property or member assignment is evidence of a
    credential role, regardless of the function receiving the object. This is
    not a claim that any particular call executes or accesses a real database.
    """

    resolution = resolve_javascript_imports(bundle, limits=limits)
    issues = list(resolution.issues)
    documents = {document.binding.path: document for document in bundle.documents}
    grouped: dict[str, dict[str, ImportLink]] = {}
    for resolved_link in resolution.links:
        grouped.setdefault(resolved_link.importing_path, {})[
            resolved_link.local_name
        ] = resolved_link

    # Parse each participating file once for the tracing pass. Resolution has
    # already enforced source-size and import-count limits.
    participating = set(grouped)
    participating.update(link.declaration.path for link in resolution.links)
    parsed: dict[str, _Parsed] = {}
    remaining = limits.max_nodes
    for document in bundle.documents:
        path = document.binding.path
        if path in participating:
            result, count = _parse(document, grouped.get(path, {}), remaining)
            parsed[path] = result
            remaining -= count

    findings: list[Finding] = []
    uncertainties: list[UncertainCandidate] = []
    for path, imports in grouped.items():
        current = parsed[path]
        for conflicting_name in sorted(current.conflicting_imports):
            conflicting_link = imports[conflicting_name]
            issues.append(
                ResolutionIssue(
                    ResolutionIssueKind.AMBIGUOUS_SYMBOL,
                    path,
                    conflicting_link.start,
                    conflicting_link.end,
                )
            )
            uncertainties.append(
                _uncertain_source(documents, conflicting_link, "ambiguous_symbol")
            )
        for node, scope in current.references:
            name = _text(current, node)
            link = imports.get(name)
            if link is None:
                continue
            is_imported, steps = _lookup(scope, name, remaining)
            remaining -= steps
            if not is_imported:
                continue
            sink = _credential_sink(node, current)
            if sink is None:
                issues.append(
                    _issue(current, node, ResolutionIssueKind.UNSUPPORTED_FLOW)
                )
                uncertainties.append(
                    _uncertain_source(documents, link, "unsupported_flow")
                )
                continue
            origin = parsed[link.declaration.path]
            span, problem = _literal_span(origin, link)
            if problem is not None:
                issues.append(_issue(current, node, problem))
                uncertainties.append(_uncertain_source(documents, link, problem.value))
                continue
            if span is None:
                continue  # Empty string or explicit placeholder, not a secret.
            start, end = span
            findings.append(
                origin.document.finding(
                    start=start,
                    end=end,
                    category="credential",
                    detector=_NAME,
                    confidence=0.9,
                    evidence=("resolved_named_import", sink),
                )
            )

    # Resolution issues are retained even when there is no source declaration
    # to trace. Anchor them at the affected outgoing code rather than dropping
    # them as if the source set had been fully inspected.
    for issue in resolution.issues:
        document = documents[issue.path]
        if issue.end > issue.start:
            uncertainties.append(
                UncertainCandidate(
                    _NAME,
                    document.binding.json_pointer,
                    document.binding.payload_start + issue.start,
                    document.binding.payload_start + issue.end,
                    evidence=(issue.kind.value,),
                )
            )

    return CrossFileDetectionResult(
        tuple(dict.fromkeys(findings)),
        tuple(dict.fromkeys(uncertainties)),
        tuple(dict.fromkeys(issues)),
    )


def _parse(
    document: SourceDocument, imports: dict[str, ImportLink], remaining: int
) -> tuple[_Parsed, int]:
    language = (
        _TSX if document.language in {SourceLanguage.TSX, SourceLanguage.JSX} else _TS
    )
    source = document.text.encode("utf-8")
    root = Parser(language).parse(source).root_node
    offsets = [0]
    for character in document.text:
        offsets.append(offsets[-1] + len(character.encode("utf-8")))
    parsed = _Parsed(document, source, offsets)
    global_scope = _Scope(is_function=True, bindings={name: True for name in imports})
    pending = [(root, global_scope, False)]
    count = 0
    binding_nodes: set[int] = set()
    while pending:
        node, scope, ignored = pending.pop()
        count += 1
        if count > remaining:
            raise ValueError("cross-file tracing work limit exceeded")
        parsed.nodes[(node.start_byte, node.end_byte)] = node
        ignored = ignored or node.type in {
            "import_statement",
            "type_annotation",
            "type_query",
            "type_alias_declaration",
            "interface_declaration",
        }

        if node.type in _FUNCTIONS:
            name = node.child_by_field_name("name")
            if name is not None and "declaration" in node.type:
                _bind(name, scope, parsed, binding_nodes)
            scope = _Scope(scope, is_function=True)
            if name is not None:
                _bind(name, scope, parsed, binding_nodes)
            parameters = node.child_by_field_name("parameters")
            parameter = node.child_by_field_name("parameter")
            if parameters is not None:
                _bind(parameters, scope, parsed, binding_nodes)
            if parameter is not None:
                _bind(parameter, scope, parsed, binding_nodes)
        elif node.type in {"class_declaration", "class"}:
            name = node.child_by_field_name("name")
            if name is not None and node.type == "class_declaration":
                _bind(name, scope, parsed, binding_nodes)
            scope = _Scope(scope)
            if name is not None:
                _bind(name, scope, parsed, binding_nodes)
        elif node.type in _BLOCKS:
            scope = _Scope(scope)
            if node.type == "catch_clause":
                parameter = node.child_by_field_name("parameter")
                if parameter is not None:
                    _bind(parameter, scope, parsed, binding_nodes)
            if node.type == "for_in_statement":
                left = node.child_by_field_name("left")
                kinds = {child.type for child in node.children}
                if left is not None and kinds & {"let", "const", "var"}:
                    target_scope = _function_scope(scope) if "var" in kinds else scope
                    _bind(left, target_scope, parsed, binding_nodes)

        if node.type in {"lexical_declaration", "variable_declaration"}:
            target_scope = (
                _function_scope(scope) if node.type == "variable_declaration" else scope
            )
            for declarator in node.named_children:
                name = declarator.child_by_field_name("name")
                if name is not None:
                    _bind(name, target_scope, parsed, binding_nodes)

        if (
            not ignored
            and node.type in {"identifier", "shorthand_property_identifier"}
            and node.id not in binding_nodes
        ):
            parsed.references.append((node, scope))
        pending.extend(
            (child, scope, ignored) for child in reversed(node.named_children)
        )
    parsed.conflicting_imports = {
        name for name in imports if not global_scope.bindings.get(name, False)
    }
    return parsed, count


def _bind(
    pattern: Node, scope: _Scope, parsed: _Parsed, binding_nodes: set[int]
) -> None:
    pending = [pattern]
    while pending:
        node = pending.pop()
        if node.type in {
            "identifier",
            "shorthand_property_identifier_pattern",
            "type_identifier",
        }:
            scope.bindings[_text(parsed, node)] = False
            binding_nodes.add(node.id)
        elif node.type in {"pair_pattern"}:
            value = node.child_by_field_name("value")
            if value is not None:
                pending.append(value)
        elif node.type in {"assignment_pattern", "object_assignment_pattern"}:
            left = node.child_by_field_name("left")
            if left is not None:
                pending.append(left)
        elif node.type in {"required_parameter", "optional_parameter"}:
            value = node.child_by_field_name("pattern") or node.child_by_field_name(
                "name"
            )
            if value is not None:
                pending.append(value)
        elif node.type in {
            "formal_parameters",
            "object_pattern",
            "array_pattern",
            "rest_pattern",
        }:
            pending.extend(node.named_children)


def _function_scope(scope: _Scope) -> _Scope:
    while not scope.is_function and scope.parent is not None:
        scope = scope.parent
    return scope


def _lookup(scope: _Scope | None, name: str, remaining: int) -> tuple[bool, int]:
    steps = 0
    while scope is not None:
        steps += 1
        if steps > remaining:
            raise ValueError("cross-file tracing work limit exceeded")
        if name in scope.bindings:
            return scope.bindings[name], steps
        scope = scope.parent
    return False, steps


def _credential_sink(node: Node, parsed: _Parsed) -> str | None:
    parent = node.parent
    if parent is None:
        return None
    if node.type == "shorthand_property_identifier":
        return (
            "credential_object_property"
            if is_credential_name(_text(parsed, node))
            else None
        )
    if parent.type == "pair" and parent.child_by_field_name("value") == node:
        key = parent.child_by_field_name("key")
        if key is not None and _static_credential_key(key, parsed):
            return "credential_object_property"
    if (
        parent.type == "assignment_expression"
        and parent.child_by_field_name("right") == node
    ):
        left = parent.child_by_field_name("left")
        if left is not None and left.type in {
            "member_expression",
            "subscript_expression",
        }:
            key = left.child_by_field_name("property") or left.child_by_field_name(
                "index"
            )
            if key is not None and _static_credential_key(key, parsed):
                return "credential_member_assignment"
    return None


def _static_credential_key(node: Node, parsed: _Parsed) -> bool:
    if node.type == "property_identifier":
        return is_credential_name(_text(parsed, node))
    if node.type == "string" and all(
        child.type != "escape_sequence" for child in node.named_children
    ):
        return is_credential_name(_text(parsed, node)[1:-1])
    return False


def _literal_span(
    parsed: _Parsed, link: ImportLink
) -> tuple[tuple[int, int] | None, ResolutionIssueKind | None]:
    symbol = link.declaration
    if symbol.declaration_kind != "const":
        return None, ResolutionIssueKind.MUTABLE_BINDING
    start, end = symbol.initializer_start, symbol.initializer_end
    if start is None or end is None:
        return None, ResolutionIssueKind.UNSUPPORTED_INITIALIZER
    node = parsed.nodes.get((parsed.offsets[start], parsed.offsets[end]))
    if node is None or node.type != "string":
        return None, ResolutionIssueKind.UNSUPPORTED_INITIALIZER
    value = parsed.document.text[start + 1 : end - 1]
    if not value or is_explicit_placeholder(value):
        return None, None
    return (start + 1, end - 1), None


def _uncertain_source(
    documents: dict[str, SourceDocument], link: ImportLink, reason: str
) -> UncertainCandidate:
    symbol = link.declaration
    document = documents[symbol.path]
    start = (
        symbol.initializer_start
        if symbol.initializer_start is not None
        else symbol.start
    )
    end = symbol.initializer_end if symbol.initializer_end is not None else symbol.end
    return UncertainCandidate(
        _NAME,
        document.binding.json_pointer,
        document.binding.payload_start + start,
        document.binding.payload_start + end,
        evidence=(reason,),
    )


def _issue(parsed: _Parsed, node: Node, kind: ResolutionIssueKind) -> ResolutionIssue:
    start = bisect_left(parsed.offsets, node.start_byte)
    end = bisect_left(parsed.offsets, node.end_byte)
    return ResolutionIssue(kind, parsed.document.binding.path, start, end)


def _text(parsed: _Parsed, node: Node) -> str:
    return parsed.source[node.start_byte : node.end_byte].decode("utf-8")

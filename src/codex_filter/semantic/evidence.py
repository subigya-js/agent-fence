"""Extract structured JavaScript and TypeScript evidence for a candidate value."""

from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import StrEnum

import tree_sitter_typescript
from tree_sitter import Language, Node, Parser, Tree

from codex_filter.extraction.candidates import CandidateValue
from codex_filter.recognition.placeholders import is_explicit_placeholder

_TYPESCRIPT = Language(tree_sitter_typescript.language_typescript())
_TSX = Language(tree_sitter_typescript.language_tsx())
_GENERIC_POINTER_FIELDS = frozenset(
    {"content", "input", "message", "output", "prompt", "text"}
)


class EvidenceKind(StrEnum):
    """Syntax relationships that help explain how a candidate is used."""

    ASSIGNED_VARIABLE = "assigned_variable"
    CALL_ARGUMENT = "call_argument"
    JSON_FIELD = "json_field"
    MEMBER_ASSIGNMENT = "member_assignment"
    OBJECT_PROPERTY = "object_property"
    PLACEHOLDER = "placeholder"


@dataclass(frozen=True, slots=True)
class CodeEvidence:
    """One structured fact with offsets in the original request fragment."""

    kind: EvidenceKind
    start: int
    end: int
    name: str | None = field(default=None, repr=False)
    argument_index: int | None = None

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise ValueError("evidence must have a non-empty span")
        if self.argument_index is not None and self.argument_index < 0:
            raise ValueError("argument_index must not be negative")


def extract_javascript_evidence(
    text: str, candidate: CandidateValue
) -> tuple[CodeEvidence, ...]:
    """Describe a candidate's local JS/TS syntax and simple variable flow.

    The flow is intentionally limited to one fragment and one identifier. It
    does not resolve scopes, aliases, destructuring, imports, or function
    returns, so its facts are supporting evidence rather than proof.
    """

    if candidate.start < 0 or candidate.end > len(text):
        raise ValueError("candidate does not belong to the supplied text")

    evidence: set[CodeEvidence] = set()
    value = text[candidate.start : candidate.end]
    if is_explicit_placeholder(value):
        evidence.add(
            CodeEvidence(
                EvidenceKind.PLACEHOLDER, candidate.start, candidate.end
            )
        )

    pointer_field = _last_pointer_field(candidate.json_pointer)
    if pointer_field is not None:
        evidence.add(
            CodeEvidence(
                EvidenceKind.JSON_FIELD,
                candidate.start,
                candidate.end,
                name=pointer_field,
            )
        )

    source = text.encode("utf-8")
    byte_offsets = _character_byte_offsets(text)
    start_byte = byte_offsets[candidate.start]
    end_byte = byte_offsets[candidate.end]
    tree = _best_tree(source)
    target = _smallest_covering(tree.root_node, start_byte, end_byte)
    if target is None:
        return _ordered(evidence)

    variable_names = set[str]()
    if candidate.variable_name is not None:
        variable_names.add(candidate.variable_name)

    for ancestor in _ancestors(target):
        if ancestor.type != "variable_declarator":
            continue
        assigned = ancestor.child_by_field_name("value")
        name = ancestor.child_by_field_name("name")
        if assigned is None or name is None or not _contains(assigned, target):
            continue
        variable_name = _node_text(source, name)
        if _is_identifier(name) and variable_name:
            variable_names.add(variable_name)
            evidence.add(
                _fact(
                    EvidenceKind.ASSIGNED_VARIABLE,
                    ancestor,
                    byte_offsets,
                    name=variable_name,
                )
            )

    targets = [target]
    for node in _walk(tree.root_node):
        if node.type == "identifier" and _node_text(source, node) in variable_names:
            targets.append(node)

    for reference in targets:
        _collect_reference_facts(
            reference, source=source, byte_offsets=byte_offsets, evidence=evidence
        )

    return _ordered(evidence)


def _collect_reference_facts(
    reference: Node,
    *,
    source: bytes,
    byte_offsets: list[int],
    evidence: set[CodeEvidence],
) -> None:
    for ancestor in _ancestors(reference):
        if ancestor.type == "pair":
            value = ancestor.child_by_field_name("value")
            key = ancestor.child_by_field_name("key")
            if value is not None and key is not None and _contains(value, reference):
                evidence.add(
                    _fact(
                        EvidenceKind.OBJECT_PROPERTY,
                        ancestor,
                        byte_offsets,
                        name=_clean_name(_node_text(source, key)),
                    )
                )

        if ancestor.type == "arguments":
            call = ancestor.parent
            if call is not None and call.type == "call_expression":
                function = call.child_by_field_name("function")
                index = _argument_index(ancestor, reference)
                if function is not None and index is not None:
                    evidence.add(
                        _fact(
                            EvidenceKind.CALL_ARGUMENT,
                            ancestor,
                            byte_offsets,
                            name=_node_text(source, function),
                            argument_index=index,
                        )
                    )

        if ancestor.type == "assignment_expression":
            right = ancestor.child_by_field_name("right")
            left = ancestor.child_by_field_name("left")
            if right is not None and left is not None and _contains(right, reference):
                if left.type in {"member_expression", "subscript_expression"}:
                    evidence.add(
                        _fact(
                            EvidenceKind.MEMBER_ASSIGNMENT,
                            ancestor,
                            byte_offsets,
                            name=_node_text(source, left),
                        )
                    )


def _best_tree(source: bytes) -> Tree:
    trees = [Parser(language).parse(source) for language in (_TYPESCRIPT, _TSX)]
    return min(trees, key=lambda tree: _error_count(tree.root_node))


def _error_count(node: Node) -> int:
    return sum(child.type == "ERROR" or child.is_missing for child in _walk(node))


def _smallest_covering(node: Node, start: int, end: int) -> Node | None:
    if node.start_byte > start or node.end_byte < end:
        return None
    for child in node.named_children:
        covered = _smallest_covering(child, start, end)
        if covered is not None:
            return covered
    return node


def _argument_index(arguments: Node, reference: Node) -> int | None:
    for index, argument in enumerate(arguments.named_children):
        if _contains(argument, reference):
            return index
    return None


def _ancestors(node: Node) -> Iterator[Node]:
    current: Node | None = node
    while current is not None:
        yield current
        current = current.parent


def _walk(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(reversed(current.named_children))


def _contains(container: Node, child: Node) -> bool:
    return (
        container.start_byte <= child.start_byte
        and container.end_byte >= child.end_byte
    )


def _is_identifier(node: Node) -> bool:
    return node.type in {"identifier", "property_identifier"}


def _node_text(source: bytes, node: Node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8")


def _clean_name(name: str) -> str:
    if len(name) >= 2 and name[0] == name[-1] and name[0] in "\"'`":
        return name[1:-1]
    return name


def _fact(
    kind: EvidenceKind,
    node: Node,
    byte_offsets: list[int],
    *,
    name: str | None = None,
    argument_index: int | None = None,
) -> CodeEvidence:
    return CodeEvidence(
        kind,
        _byte_to_character(byte_offsets, node.start_byte),
        _byte_to_character(byte_offsets, node.end_byte),
        name=name,
        argument_index=argument_index,
    )


def _character_byte_offsets(text: str) -> list[int]:
    offsets = [0]
    for character in text:
        offsets.append(offsets[-1] + len(character.encode("utf-8")))
    return offsets


def _byte_to_character(offsets: list[int], byte_offset: int) -> int:
    index = bisect_left(offsets, byte_offset)
    if index == len(offsets) or offsets[index] != byte_offset:
        raise ValueError("parser returned a non-character byte boundary")
    return index


def _last_pointer_field(pointer: str) -> str | None:
    if not pointer:
        return None
    token = pointer.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~")
    if not token or token.isdecimal() or token.casefold() in _GENERIC_POINTER_FIELDS:
        return None
    return token


def _ordered(evidence: set[CodeEvidence]) -> tuple[CodeEvidence, ...]:
    return tuple(
        sorted(
            evidence,
            key=lambda item: (
                item.start,
                item.end,
                item.kind,
                item.name or "",
                item.argument_index if item.argument_index is not None else -1,
            ),
        )
    )

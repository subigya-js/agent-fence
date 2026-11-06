"""Direct ESM source links, explicit unsupported cases, and bounded work."""

import pytest

from codex_filter.analysis import (
    ResolutionIssueKind,
    ResolutionLimits,
    resolve_javascript_imports,
)
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.sources import SourceBinding, SourceBundle, build_source_bundle


def _bundle(files: dict[str, str]) -> SourceBundle:
    return build_source_bundle(
        list(files.values()),
        tuple(SourceBinding(path, f"/{index}") for index, path in enumerate(files)),
    )


def test_import_alias_and_export_alias_resolve_to_original_declaration() -> None:
    config = 'const THIS = "opaque-secret"; export { THIS as credential };'
    database = (
        'import { credential as value } from "./config"; connect({ password: value });'
    )
    bundle = _bundle({"src/config.ts": config, "src/database.ts": database})

    result = resolve_javascript_imports(bundle)

    assert not result.issues
    assert len(result.links) == 1
    link = result.links[0]
    assert link.importing_path == "src/database.ts"
    assert link.local_name == "value"
    assert link.exported_name == "credential"
    assert database[link.start : link.end] == "credential as value"
    symbol = link.declaration
    assert symbol.path == "src/config.ts"
    assert symbol.name == "THIS"
    assert symbol.declaration_kind == "const"
    assert config[symbol.start : symbol.end] == 'THIS = "opaque-secret"'
    assert symbol.initializer_start is not None
    assert symbol.initializer_end is not None
    assert (
        config[symbol.initializer_start : symbol.initializer_end] == '"opaque-secret"'
    )
    assert "opaque-secret" not in repr(result)


@pytest.mark.parametrize("extension", ["js", "jsx", "ts", "tsx", "mjs", "cts"])
def test_named_exports_and_imports_across_supported_languages(extension: str) -> None:
    result = resolve_javascript_imports(
        _bundle(
            {
                f"src/config.{extension}": 'export const THIS = "opaque";',
                f"src/database.{extension}": 'import { THIS } from "./config";',
            }
        )
    )

    assert not result.issues
    assert result.links[0].local_name == "THIS"


def test_nested_relative_and_index_resolution_use_supplied_files_only() -> None:
    result = resolve_javascript_imports(
        _bundle(
            {
                "src/config/index.ts": 'export const THIS = "opaque";',
                "src/db/client.ts": 'import { THIS } from "../config";',
            }
        )
    )

    assert not result.issues
    assert result.links[0].declaration.path == "src/config/index.ts"


def test_unicode_source_offsets_map_back_into_request() -> None:
    config = 'const emoji = "😎"; export const THIS = "opaque";'
    prefix = "File contents 😎\n"
    content = prefix + config
    payload: list[JsonValue] = [content, 'import { THIS as value } from "./config";']
    bundle = build_source_bundle(
        payload,
        (
            SourceBinding("config.ts", "/0", payload_start=len(prefix)),
            SourceBinding("database.ts", "/1"),
        ),
    )

    result = resolve_javascript_imports(bundle)

    assert not result.issues
    symbol = result.links[0].declaration
    assert symbol.initializer_start is not None
    assert symbol.initializer_end is not None
    finding = bundle.documents[0].finding(
        start=symbol.initializer_start + 1,
        end=symbol.initializer_end - 1,
        category="credential",
        detector="test",
        confidence=1,
    )
    assert content[finding.start : finding.end] == "opaque"


def test_type_only_imports_do_not_create_runtime_links() -> None:
    result = resolve_javascript_imports(
        _bundle(
            {
                "config.ts": 'export const THIS = "opaque";',
                "database.ts": (
                    'import type { T } from "./absent"; '
                    'import { type U, THIS } from "./config";'
                ),
            }
        )
    )

    assert not result.issues
    assert len(result.links) == 1
    assert result.links[0].local_name == "THIS"


@pytest.mark.parametrize(
    ("code", "kind"),
    [
        ('import value from "./config";', ResolutionIssueKind.UNSUPPORTED_IMPORT),
        ('import * as config from "./config";', ResolutionIssueKind.UNSUPPORTED_IMPORT),
        ('import "./config";', ResolutionIssueKind.UNSUPPORTED_IMPORT),
        ('const value = require("./config");', ResolutionIssueKind.UNSUPPORTED_IMPORT),
        ('const value = import("./config");', ResolutionIssueKind.UNSUPPORTED_IMPORT),
        (
            'import { THIS } from "package";',
            ResolutionIssueKind.UNSUPPORTED_MODULE_SPECIFIER,
        ),
        (
            'import { THIS } from "@/config";',
            ResolutionIssueKind.UNSUPPORTED_MODULE_SPECIFIER,
        ),
        (
            'import { THIS } from "../outside";',
            ResolutionIssueKind.UNSUPPORTED_MODULE_SPECIFIER,
        ),
        ('import { THIS } from "./missing";', ResolutionIssueKind.MODULE_NOT_SUPPLIED),
        ('import { ABSENT } from "./config";', ResolutionIssueKind.EXPORT_NOT_FOUND),
    ],
)
def test_unresolved_relationships_are_explicit(
    code: str, kind: ResolutionIssueKind
) -> None:
    result = resolve_javascript_imports(
        _bundle(
            {
                "config.ts": 'export const THIS = "opaque";',
                "database.ts": code,
            }
        )
    )

    assert not result.links
    assert kind in {issue.kind for issue in result.issues}


def test_ambiguous_extension_is_not_resolved_using_guessed_precedence() -> None:
    result = resolve_javascript_imports(
        _bundle(
            {
                "config.ts": "export const THIS = 1;",
                "config.js": "export const THIS = 2;",
                "database.ts": 'import { THIS } from "./config";',
            }
        )
    )

    assert not result.links
    assert result.issues[0].kind is ResolutionIssueKind.AMBIGUOUS_MODULE


def test_explicit_extension_disambiguates_target() -> None:
    result = resolve_javascript_imports(
        _bundle(
            {
                "config.ts": "export const THIS = 1;",
                "config.js": "export const THIS = 2;",
                "database.ts": 'import { THIS } from "./config.ts";',
            }
        )
    )

    assert not result.issues
    assert result.links[0].declaration.path == "config.ts"


@pytest.mark.parametrize(
    "config",
    [
        'export { THIS } from "./other";',
        'export * from "./other";',
        'export default "opaque";',
        "export const { THIS } = config;",
        "export function THIS() {}",
    ],
)
def test_unsupported_exports_are_recorded(config: str) -> None:
    result = resolve_javascript_imports(_bundle({"config.ts": config}))
    assert ResolutionIssueKind.UNSUPPORTED_EXPORT in {
        issue.kind for issue in result.issues
    }


def test_parse_errors_and_partial_files_cannot_supply_links() -> None:
    bundle = build_source_bundle(
        ['export const THIS = "unfinished', 'import { THIS } from "./config";'],
        (SourceBinding("config.ts", "/0"), SourceBinding("database.ts", "/1")),
    )
    result = resolve_javascript_imports(bundle)
    assert not result.links
    assert {issue.kind for issue in result.issues} == {
        ResolutionIssueKind.PARSE_ERROR,
        ResolutionIssueKind.MODULE_NOT_ANALYZABLE,
    }
    partial = build_source_bundle(
        ["export const THIS = 1;", 'import { THIS } from "./config";'],
        (
            SourceBinding("config.ts", "/0", is_complete=False),
            SourceBinding("database.ts", "/1"),
        ),
    )
    result = resolve_javascript_imports(partial)
    assert not result.links
    assert ResolutionIssueKind.PARTIAL_FILE in {issue.kind for issue in result.issues}


def test_comments_and_strings_do_not_create_imports_or_exports() -> None:
    result = resolve_javascript_imports(
        _bundle(
            {
                "a.ts": """
        // import { THIS } from "./missing";
        const text = 'export const THIS = "fake"';
        function f() { const THIS = "local"; }
    """
            }
        )
    )
    assert not result.links
    assert not result.issues


def test_duplicate_declarations_or_import_bindings_are_ambiguous() -> None:
    result = resolve_javascript_imports(
        _bundle(
            {
                "config.ts": "export const THIS = 1; const THIS = 2;",
                "database.ts": 'import { THIS } from "./config";',
            }
        )
    )
    assert not result.links
    assert result.issues[0].kind is ResolutionIssueKind.AMBIGUOUS_SYMBOL
    result = resolve_javascript_imports(
        _bundle(
            {
                "config.ts": "export const THIS = 1;",
                "database.ts": 'import { THIS } from "./config"; const THIS = 2;',
            }
        )
    )
    assert not result.links
    assert result.issues[0].kind is ResolutionIssueKind.AMBIGUOUS_SYMBOL


def test_direct_cycles_do_not_trigger_transitive_loading() -> None:
    result = resolve_javascript_imports(
        _bundle(
            {
                "a.ts": 'export const A = 1; import { B } from "./b";',
                "b.ts": 'export const B = 2; import { A } from "./a";',
            }
        )
    )
    assert not result.issues
    assert len(result.links) == 2


@pytest.mark.parametrize(
    "limits",
    [
        ResolutionLimits(max_documents=1),
        ResolutionLimits(max_characters=1),
        ResolutionLimits(max_nodes=1),
        ResolutionLimits(max_imports=1),
    ],
)
def test_exceeded_budgets_raise_instead_of_returning_partial_results(
    limits: ResolutionLimits,
) -> None:
    bundle = _bundle(
        {
            "config.ts": "export const A = 1, B = 2;",
            "database.ts": 'import { A, B } from "./config";',
        }
    )
    with pytest.raises(ValueError, match="limit exceeded"):
        resolve_javascript_imports(bundle, limits=limits)


def test_other_languages_are_reported_without_claiming_cross_file_support() -> None:
    result = resolve_javascript_imports(_bundle({"config.py": "THIS = 'opaque'"}))
    assert not result.links
    assert result.issues[0].kind is ResolutionIssueKind.UNSUPPORTED_LANGUAGE

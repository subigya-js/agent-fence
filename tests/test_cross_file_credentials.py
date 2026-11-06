"""Credential use must trace to the correct imported source value."""

import pytest

from codex_filter.analysis import (
    ResolutionIssueKind,
    detect_cross_file_credentials,
)
from codex_filter.detection import DetectionResult
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.policy import BuiltInPolicy
from codex_filter.sanitization import apply_replacements, verify_replacements
from codex_filter.sources import SourceBinding, SourceBundle, build_source_bundle


def _bundle(
    usage: str, origin: str = 'export const THIS = "opaque-secret";'
) -> SourceBundle:
    return build_source_bundle(
        [origin, 'import { THIS as value } from "./config";\n' + usage],
        (SourceBinding("src/config.ts", "/0"), SourceBinding("src/database.ts", "/1")),
    )


@pytest.mark.parametrize(
    "usage",
    [
        "connectDatabase({ password: value });",
        "const config = { clientSecret: value };",
        "config.password = value;",
        'config["apiKey"] = value;',
        'connect({ "access_token": value });',
        "function open() { connect({ password: value }); }",
        "const open = () => connect({ password: value });",
        "if (enabled) { config.password = value; }",
    ],
)
def test_direct_credential_use_reports_original_literal_only(usage: str) -> None:
    bundle = _bundle(usage)

    result = detect_cross_file_credentials(bundle)

    assert not result.issues
    assert not result.uncertainties
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.detector == "cross_file_credential_v1"
    assert finding.category == "credential"
    assert finding.json_pointer == "/0"
    assert bundle.fragments[0].text[finding.start : finding.end] == "opaque-secret"
    assert "opaque-secret" not in repr(result)


def test_import_and_export_aliases_preserve_origin_identity() -> None:
    bundle = build_source_bundle(
        [
            'const original = "opaque-secret"; export {original as tokenValue};',
            'import {tokenValue as password} from "./config"; connect({password});',
        ],
        (SourceBinding("config.ts", "/0"), SourceBinding("database.ts", "/1")),
    )

    result = detect_cross_file_credentials(bundle)

    assert not result.issues
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert bundle.fragments[0].text[finding.start : finding.end] == "opaque-secret"


@pytest.mark.parametrize(
    "usage",
    [
        "function f(value) { connect({password: value}); }",
        "const f = value => connect({password: value});",
        "const f = ({x: value}) => connect({password: value});",
        "const f = ([value]) => connect({password: value});",
        "function f(...value) { connect({password: value}); }",
        'function f(value = "local") { connect({password: value}); }',
        "function f(value: string) { connect({password: value}); }",
        'function f() { const value = "local"; connect({password: value}); }',
        '{ let value = "local"; connect({password: value}); }',
        "try {} catch (value) { connect({password: value}); }",
        "for (const value of list) { connect({password: value}); }",
        "for (let value = 0; value < 2; value++) { connect({password: value}); }",
        'function f() { connect({password: value}); {var value = "local";} }',
        "const f = function value() { connect({password: value}); };",
        "function f() { const {x: value} = local; connect({password: value}); }",
    ],
)
def test_shadowed_local_bindings_do_not_make_import_sensitive(usage: str) -> None:
    result = detect_cross_file_credentials(_bundle(usage))

    assert not result.findings
    assert not result.uncertainties
    assert not result.issues


def test_block_shadow_does_not_hide_import_use_outside_block() -> None:
    usage = (
        '{ const value = "local"; connect({password:value}); }\nconfig.password=value;'
    )

    result = detect_cross_file_credentials(_bundle(usage))

    assert len(result.findings) == 1
    assert not result.issues


@pytest.mark.parametrize(
    "usage",
    [
        "function value() {} connect({password: value});",
        "class value {} connect({password: value});",
        "for (var value of list) {} connect({password: value});",
    ],
)
def test_conflicting_module_bindings_are_reported_instead_of_appearing_clean(
    usage: str,
) -> None:
    result = detect_cross_file_credentials(_bundle(usage))

    assert not result.findings
    assert result.uncertainties
    assert ResolutionIssueKind.AMBIGUOUS_SYMBOL in {
        issue.kind for issue in result.issues
    }


def test_identical_export_names_in_different_files_keep_distinct_origins() -> None:
    bundle = build_source_bundle(
        [
            'export const THIS = "first-secret";',
            'export const THIS = "second-secret";',
            'import {THIS as first} from "./first"; '
            'import {THIS as second} from "./second"; '
            "connect({password: second});",
        ],
        (
            SourceBinding("first.ts", "/0"),
            SourceBinding("second.ts", "/1"),
            SourceBinding("client.ts", "/2"),
        ),
    )

    result = detect_cross_file_credentials(bundle)

    assert not result.issues
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.json_pointer == "/1"
    assert bundle.fragments[1].text[finding.start : finding.end] == "second-secret"


@pytest.mark.parametrize(
    "usage",
    [
        "const alias = value; connect({password: alias});",
        "connect(value);",
        "connect({password: transform(value)});",
        "config[propertyName] = value;",
        "config.password_label = value;",
        "connect({tokenCount: value});",
    ],
)
def test_unsupported_usage_remains_explicit_and_unresolved(usage: str) -> None:
    result = detect_cross_file_credentials(_bundle(usage))

    assert not result.findings
    assert result.issues[0].kind is ResolutionIssueKind.UNSUPPORTED_FLOW
    assert result.uncertainties[0].json_pointer == "/0"


@pytest.mark.parametrize(
    ("origin", "kind"),
    [
        ('export let THIS = "opaque-secret";', ResolutionIssueKind.MUTABLE_BINDING),
        ('export var THIS = "opaque-secret";', ResolutionIssueKind.MUTABLE_BINDING),
        ("export const THIS = readEnv();", ResolutionIssueKind.UNSUPPORTED_INITIALIZER),
        (
            "export const THIS = FIRST + SECOND;",
            ResolutionIssueKind.UNSUPPORTED_INITIALIZER,
        ),
        (
            "export const THIS = `value-${part}`;",
            ResolutionIssueKind.UNSUPPORTED_INITIALIZER,
        ),
    ],
)
def test_unsupported_origins_do_not_become_guessed_findings(
    origin: str, kind: ResolutionIssueKind
) -> None:
    result = detect_cross_file_credentials(
        _bundle("connect({password: value});", origin)
    )

    assert not result.findings
    assert result.issues[0].kind is kind
    assert result.uncertainties


@pytest.mark.parametrize("value", ["<credential>", "YOUR_TOKEN_HERE", ""])
def test_placeholder_and_empty_original_literals_are_not_secrets(value: str) -> None:
    result = detect_cross_file_credentials(
        _bundle("connect({password: value});", f'export const THIS = "{value}";')
    )

    assert not result.findings
    assert not result.issues
    assert not result.uncertainties


def test_comments_strings_and_type_queries_are_not_runtime_uses() -> None:
    result = detect_cross_file_credentials(
        _bundle("""
        // connect({password: value});
        const text = 'config.password = value';
        type T = typeof value;
    """)
    )

    assert not result.findings
    assert not result.issues


def test_missing_module_is_retained_as_request_uncertainty() -> None:
    bundle = build_source_bundle(
        ['import { THIS } from "./missing"; connect({password: THIS});'],
        (SourceBinding("database.ts", "/0"),),
    )

    result = detect_cross_file_credentials(bundle)

    assert not result.findings
    assert result.issues[0].kind is ResolutionIssueKind.MODULE_NOT_SUPPLIED
    assert result.uncertainties[0].json_pointer == "/0"


def test_cross_file_finding_flows_through_existing_replacement_and_verification() -> (
    None
):
    prefix = "File contents 😎\n"
    original = prefix + 'export const THIS = "opaque-secret";'
    importing = 'import { THIS as value } from "./config"; connect({password:value});'
    payload: JsonValue = {
        "files": [original, importing],
        "prompt": "Fix the connection",
    }
    bindings = (
        SourceBinding("src/config.ts", "/files/0", payload_start=len(prefix)),
        SourceBinding("src/database.ts", "/files/1"),
    )
    result = detect_cross_file_credentials(build_source_bundle(payload, bindings))
    assert not result.issues
    decisions = BuiltInPolicy().evaluate(
        DetectionResult(findings=result.findings, uncertainties=result.uncertainties)
    )
    assert not decisions.blocked

    transformed = apply_replacements(payload, decisions.decisions)
    verify_replacements(payload, transformed, decisions.decisions)

    assert transformed == {
        "files": [prefix + 'export const THIS = "<credential>";', importing],
        "prompt": "Fix the connection",
    }
    rescanned = detect_cross_file_credentials(
        build_source_bundle(transformed, bindings)
    )
    assert not rescanned.findings
    assert not rescanned.uncertainties
    assert not rescanned.issues

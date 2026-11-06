"""Source-aware analysis must participate in both enforcement scans."""

from codex_filter.analysis import ResolutionIssue, ResolutionIssueKind, ResolutionLimits
from codex_filter.detection import DetectionResult, build_default_pipeline
from codex_filter.enforcement import (
    EnforcementBlockReason,
    EnforcementStatus,
    PrivacyEnforcer,
)
from codex_filter.extraction.json_extractor import JsonValue
from codex_filter.models import ContentFragment
from codex_filter.semantic.base import SemanticInput, SemanticLabel, SemanticVerdict
from codex_filter.sources import SourceBinding, SourceBundle


class HarmlessClassifier:
    def __init__(self) -> None:
        self.values: list[str] = []

    def classify(self, sample: SemanticInput) -> SemanticVerdict:
        self.values.append(sample.value)
        return SemanticVerdict(SemanticLabel.NOT_SENSITIVE)


def test_cross_file_secret_is_automatically_sanitized_and_revalidated() -> None:
    classifier = HarmlessClassifier()
    pipeline = build_default_pipeline(classifier)
    payload: JsonValue = {
        "prompt": "Fix the connection",
        "files": [
            'export const THIS = "actual-secret";',
            'import {THIS as value} from "./config"; connect({password: value});',
        ],
    }
    bindings = (
        SourceBinding("src/config.ts", "/files/0"),
        SourceBinding("src/database.ts", "/files/1"),
    )

    result = PrivacyEnforcer(pipeline).enforce(payload, source_bindings=bindings)

    assert result.status is EnforcementStatus.SANITIZED
    assert result.can_forward
    assert result.payload == {
        "prompt": "Fix the connection",
        "files": [
            'export const THIS = "<credential>";',
            'import {THIS as value} from "./config"; connect({password: value});',
        ],
    }
    assert any(
        finding.detector == "cross_file_credential_v1"
        for finding in result.initial_detection.findings
    )
    assert "actual-secret" not in classifier.values
    assert "actual-secret" not in repr(result)
    assert result.validation_detection is not None
    assert result.validation_detection.is_clear
    assert result.block_reason is None


def test_missing_module_blocks_despite_harmless_semantic_verdict() -> None:
    result = PrivacyEnforcer(build_default_pipeline(HarmlessClassifier())).enforce(
        {"code": 'import {THIS} from "./absent"; connect({password:THIS});'},
        source_bindings=(SourceBinding("database.ts", "/code"),),
    )

    assert not result.can_forward
    assert result.payload is None
    assert result.block_reason is EnforcementBlockReason.POLICY_BLOCKED
    assert (
        result.initial_detection.analysis_issues[0].kind
        is ResolutionIssueKind.MODULE_NOT_SUPPLIED
    )


def test_empty_partial_file_issue_blocks_without_an_artificial_span() -> None:
    result = PrivacyEnforcer(build_default_pipeline(HarmlessClassifier())).enforce(
        {"code": ""},
        source_bindings=(SourceBinding("config.ts", "/code", is_complete=False),),
    )

    assert result.status is EnforcementStatus.BLOCKED
    assert result.payload is None
    assert not result.initial_detection.uncertainties
    assert not result.initial_detection.is_clear
    assert (
        result.initial_detection.analysis_issues[0].kind
        is ResolutionIssueKind.PARTIAL_FILE
    )


def test_resolution_budget_exhaustion_blocks_instead_of_falling_back() -> None:
    classifier = HarmlessClassifier()
    pipeline = build_default_pipeline(
        classifier, resolution_limits=ResolutionLimits(max_documents=1)
    )

    result = PrivacyEnforcer(pipeline).enforce(
        ["const first = 1;", "const second = 2;"],
        source_bindings=(
            SourceBinding("first.ts", "/0"),
            SourceBinding("second.ts", "/1"),
        ),
    )

    assert result.status is EnforcementStatus.BLOCKED
    assert result.block_reason is EnforcementBlockReason.DETECTION_FAILED
    assert result.payload is None
    assert not classifier.values


class RecordingSourceScanner:
    def __init__(self) -> None:
        self.pipeline = build_default_pipeline(HarmlessClassifier())
        self.bundles: list[SourceBundle] = []

    def scan(self, fragments: tuple[ContentFragment, ...]) -> DetectionResult:
        raise AssertionError("source-aware enforcement must not use text-only scan")

    def scan_sources(self, bundle: SourceBundle) -> DetectionResult:
        self.bundles.append(bundle)
        return self.pipeline.scan_sources(bundle)


def test_rebases_two_embedded_files_after_prefix_and_internal_edits() -> None:
    prefix = "PASSWORD=long-prefix-secret;\n// First file 😎\n"
    config = 'export const THIS = "long-database-secret";'
    between = "\n// Second file\n"
    client = 'import {THIS as value} from "./config"; connect({password:value});'
    suffix = "\n// Finished"
    second_start = len(prefix + config + between)
    bindings = (
        SourceBinding(
            "config.ts",
            "/output",
            payload_start=len(prefix),
            payload_end=len(prefix + config),
        ),
        SourceBinding(
            "client.ts",
            "/output",
            payload_start=second_start,
            payload_end=second_start + len(client),
        ),
    )
    scanner = RecordingSourceScanner()

    result = PrivacyEnforcer(scanner).enforce(
        {"output": prefix + config + between + client + suffix},
        source_bindings=bindings,
    )

    assert result.status is EnforcementStatus.SANITIZED
    assert result.can_forward
    assert len(scanner.bundles) == 2
    final = scanner.bundles[1]
    expected_prefix = "PASSWORD=<password>;\n// First file 😎\n"
    expected_config = 'export const THIS = "<credential>";'
    assert final.documents[0].text == expected_config
    assert final.documents[1].text == client
    assert final.documents[0].binding.payload_start == len(expected_prefix)
    assert final.documents[0].binding.payload_end == len(
        expected_prefix + expected_config
    )
    assert final.documents[1].binding.payload_start == len(
        expected_prefix + expected_config + between
    )
    assert result.payload == {
        "output": expected_prefix + expected_config + between + client + suffix
    }


def test_edit_crossing_source_boundary_blocks_validation() -> None:
    prefix = "// Header\n"
    code = 'const status = "ready";'
    result = PrivacyEnforcer(build_default_pipeline(HarmlessClassifier())).enforce(
        {"password": prefix + code + "\n// Footer"},
        source_bindings=(
            SourceBinding(
                "config.ts",
                "/password",
                payload_start=len(prefix),
                payload_end=len(prefix + code),
            ),
        ),
    )

    assert result.status is EnforcementStatus.BLOCKED
    assert result.payload is None
    assert result.block_reason is EnforcementBlockReason.TRANSFORMATION_FAILED


def test_source_scanning_cannot_silently_use_a_text_only_scanner() -> None:
    class TextOnlyScanner:
        def scan(self, fragments: tuple[ContentFragment, ...]) -> DetectionResult:
            raise AssertionError("must not fall back")

    result = PrivacyEnforcer(TextOnlyScanner()).enforce(
        {"code": "const value = 1;"},
        source_bindings=(SourceBinding("config.ts", "/code"),),
    )

    assert not result.can_forward
    assert result.block_reason is EnforcementBlockReason.SOURCE_SCANNING_UNAVAILABLE


def test_invalid_provenance_returns_no_payload() -> None:
    result = PrivacyEnforcer(build_default_pipeline(HarmlessClassifier())).enforce(
        {"code": "const value = 1;"},
        source_bindings=(SourceBinding("config.ts", "/missing"),),
    )

    assert result.status is EnforcementStatus.BLOCKED
    assert result.block_reason is EnforcementBlockReason.DETECTION_FAILED
    assert result.payload is None


def test_failed_source_revalidation_returns_safe_failure_code() -> None:
    class FailingValidationScanner(RecordingSourceScanner):
        def scan_sources(self, bundle: SourceBundle) -> DetectionResult:
            if self.bundles:
                raise RuntimeError("raw-private-content must not escape")
            return super().scan_sources(bundle)

    result = PrivacyEnforcer(FailingValidationScanner()).enforce(
        {"code": 'const status = "ready";'},
        source_bindings=(SourceBinding("config.ts", "/code"),),
    )

    assert not result.can_forward
    assert result.payload is None
    assert result.block_reason is EnforcementBlockReason.VALIDATION_FAILED
    assert "raw-private-content" not in repr(result)


def test_unbound_prompt_still_participates_in_detection() -> None:
    result = PrivacyEnforcer(build_default_pipeline(HarmlessClassifier())).enforce(
        {
            "prompt": "DATABASE_PASSWORD=prompt-secret",
            "code": 'const status = "ready";',
        },
        source_bindings=(SourceBinding("config.ts", "/code"),),
    )

    assert result.status is EnforcementStatus.SANITIZED
    assert result.payload == {
        "prompt": "DATABASE_PASSWORD=<password>",
        "code": 'const status = "ready";',
    }


def test_source_issues_found_only_during_validation_still_block() -> None:
    class NewlyUnresolvedScanner(RecordingSourceScanner):
        def scan_sources(self, bundle: SourceBundle) -> DetectionResult:
            if self.bundles:
                return DetectionResult(
                    analysis_issues=(
                        ResolutionIssue(
                            ResolutionIssueKind.PARSE_ERROR, "config.ts", 0, 0
                        ),
                    )
                )
            return super().scan_sources(bundle)

    result = PrivacyEnforcer(NewlyUnresolvedScanner()).enforce(
        {"code": 'const status = "ready";'},
        source_bindings=(SourceBinding("config.ts", "/code"),),
    )

    assert not result.can_forward
    assert result.payload is None
    assert result.validation_detection is not None
    assert result.validation_detection.analysis_issues
    assert result.block_reason is EnforcementBlockReason.VALIDATION_FAILED

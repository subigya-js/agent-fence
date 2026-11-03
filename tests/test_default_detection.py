"""Integration of built-in registration, selection, and detection."""

import base64
import json

from codex_filter.detection import DetectorRunner, build_default_selector
from codex_filter.extraction import extract_text_fragments
from codex_filter.extraction.json_extractor import JsonValue


def _encoded(value: dict[str, str]) -> str:
    data = json.dumps(value).encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_built_in_detectors_find_jwt_and_password_in_one_request() -> None:
    jwt = f"{_encoded({'alg': 'HS256'})}.{_encoded({'sub': 'user'})}.c2ln"
    request: JsonValue = {
        "input": [
            {"role": "user", "content": f"Check {jwt}"},
            {
                "type": "function_call_output",
                "output": "DATABASE_PASSWORD=demo-secret",
            },
        ]
    }

    findings = DetectorRunner(build_default_selector()).scan(
        extract_text_fragments(request)
    )

    assert [(item.category, item.json_pointer) for item in findings] == [
        ("jwt", "/input/0/content"),
        ("password", "/input/1/output"),
    ]
    assert jwt not in repr(findings)
    assert "demo-secret" not in repr(findings)


def test_selector_routes_password_json_field_but_not_ui_label() -> None:
    request: JsonValue = {
        "config": {"databasePassword": "opaque-value"},
        "ui": {"password_label": "Password"},
    }

    findings = DetectorRunner(build_default_selector()).scan(
        extract_text_fragments(request)
    )

    assert [(item.category, item.json_pointer) for item in findings] == [
        ("password", "/config/databasePassword")
    ]


def test_default_pipeline_finds_url_credential_value() -> None:
    content = "Call https://service.test/run?api_key=opaque-value"
    request: JsonValue = {"input": content}

    findings = DetectorRunner(build_default_selector()).scan(
        extract_text_fragments(request)
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding.category == "credential"
    assert content[finding.start : finding.end] == "opaque-value"

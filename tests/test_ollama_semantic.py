"""The local Ollama adapter handles valid responses and unsafe failures."""

import http.client
import json
from typing import Any

import pytest

from codex_filter.semantic import ollama
from codex_filter.semantic.base import (
    SemanticInput,
    SemanticLabel,
    SensitiveKind,
)
from codex_filter.semantic.evidence import CodeEvidence, EvidenceKind


def _sample() -> SemanticInput:
    return SemanticInput(
        json_pointer="/prompt",
        start=14,
        end=32,
        variable_name="THIS",
        value="synthetic-secret-47",
        context=(
            'const THIS = "synthetic-secret-47";',
            "connectToDatabase({ password: THIS });",
        ),
        evidence=(
            CodeEvidence(
                EvidenceKind.OBJECT_PROPERTY, 38, 52, name="password"
            ),
        ),
    )


def _response(label: str, kind: str | None) -> bytes:
    return json.dumps(
        {
            "done": True,
            "message": {"content": json.dumps({"label": label, "kind": kind})},
        }
    ).encode()


def test_sends_context_and_parses_constrained_sensitive_verdict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payloads: list[dict[str, Any]] = []

    def fake_post(payload: bytes, timeout_seconds: float) -> bytes:
        assert timeout_seconds == 30.0
        payloads.append(json.loads(payload))
        return _response("sensitive", "credential")

    monkeypatch.setattr(ollama, "_post_local", fake_post)

    verdict = ollama.OllamaSemanticClassifier().classify(_sample())

    assert verdict.label is SemanticLabel.SENSITIVE
    assert verdict.kind is SensitiveKind.CREDENTIAL
    assert payloads[0]["model"] == "qwen3.5:4b"
    assert payloads[0]["stream"] is False
    assert payloads[0]["format"]["required"] == ["label", "kind"]
    content = json.loads(payloads[0]["messages"][1]["content"])
    assert content["value"] == "synthetic-secret-47"
    assert "password: THIS" in content["context"][1]
    assert content["evidence"] == [
        {
            "kind": "object_property",
            "name": "password",
            "start": 38,
            "end": 52,
            "argument_index": None,
        }
    ]


@pytest.mark.parametrize(
    "response",
    [
        b"not json",
        b'{"done":false,"message":{"content":"{}"}}',
        _response("not_sensitive", "credential"),
        _response("sensitive", None),
        _response("unexpected", None),
        json.dumps(
            {
                "done": True,
                "message": {
                    "content": json.dumps(
                        {"label": "not_sensitive", "kind": None, "extra": "unsafe"}
                    )
                },
            }
        ).encode(),
    ],
)
def test_invalid_model_output_is_uncertain(
    monkeypatch: pytest.MonkeyPatch, response: bytes
) -> None:
    monkeypatch.setattr(ollama, "_post_local", lambda *_: response)

    verdict = ollama.OllamaSemanticClassifier().classify(_sample())

    assert verdict.label is SemanticLabel.UNCERTAIN


def test_unavailable_local_model_is_uncertain(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(*_args: object) -> bytes:
        raise ConnectionRefusedError("synthetic-secret-47 must not be logged")

    monkeypatch.setattr(ollama, "_post_local", unavailable)

    verdict = ollama.OllamaSemanticClassifier().classify(_sample())

    assert verdict.label is SemanticLabel.UNCERTAIN
    assert "synthetic-secret-47" not in repr(verdict)


def test_oversized_input_is_uncertain_without_model_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected(*_args: object) -> bytes:
        pytest.fail("oversized input must not be sent")

    monkeypatch.setattr(ollama, "_post_local", unexpected)
    sample = SemanticInput("/prompt", 0, 9000, None, "x" * 9000, ("context",))

    assert (
        ollama.OllamaSemanticClassifier().classify(sample).label
        is SemanticLabel.UNCERTAIN
    )


def test_rejects_cloud_model_name() -> None:
    with pytest.raises(ValueError, match="local Ollama"):
        ollama.OllamaSemanticClassifier(model="gemma4:cloud")


def test_http_transport_uses_loopback_only(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, ...]] = []

    class FakeResponse:
        status = 200

        def read(self, limit: int) -> bytes:
            assert limit == 8193
            return b"{}"

    class FakeConnection:
        def __init__(self, host: str, port: int, *, timeout: float) -> None:
            calls.append((host, port, timeout))

        def request(
            self, method: str, path: str, *, body: bytes, headers: dict[str, str]
        ) -> None:
            calls.append((method, path, body, headers))

        def getresponse(self) -> FakeResponse:
            return FakeResponse()

        def close(self) -> None:
            calls.append(("close",))

    monkeypatch.setattr(http.client, "HTTPConnection", FakeConnection)

    assert ollama._post_local(b"{}", 2.0) == b"{}"
    assert calls[0] == ("127.0.0.1", 11434, 2.0)
    assert calls[1][:2] == ("POST", "/api/chat")
    assert calls[-1] == ("close",)

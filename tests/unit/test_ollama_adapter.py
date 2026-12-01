"""Unit tests for the Ollama adapter (no network - MockTransport)."""

from __future__ import annotations

import json

import httpx
import pytest

from lrtf.core.config import TargetConfig
from lrtf.core.errors import TargetError
from lrtf.targets.ollama import OllamaTarget


def chat_response(text="hello", model="llama3") -> httpx.Response:
    return httpx.Response(200, json={"message": {"content": text}, "model": model})


def make_target(**overrides) -> OllamaTarget:
    config = TargetConfig(
        type="ollama",
        base_url=overrides.pop("base_url", "http://localhost:11434"),
        model="llama3",
        max_retries=overrides.pop("max_retries", 0),
        **overrides,
    )
    return OllamaTarget(config)


@pytest.fixture()
def patch_http(monkeypatch):
    def _patch(handler, capture: list[httpx.Request] | None = None):
        real_client = httpx.Client

        def factory(**kwargs):
            wrapped = _capturing(handler, capture) if capture is not None else handler
            client = real_client(transport=httpx.MockTransport(wrapped), **kwargs)
            return client

        monkeypatch.setattr(httpx, "Client", factory)
        monkeypatch.setattr("lrtf.targets.ollama.time.sleep", lambda s: None)

    return _patch


def _capturing(handler, capture):
    def wrapped(request: httpx.Request) -> httpx.Response:
        capture.append(request)
        return handler(request)

    return wrapped


def test_successful_chat(patch_http):
    patch_http(lambda request: chat_response("the answer"))
    response = make_target().send("probe text", system="sys")
    assert response.text == "the answer"
    assert response.status_code == 200


def test_payload_shape_includes_temperature_zero(patch_http):
    captured: list[httpx.Request] = []
    patch_http(lambda request: chat_response(), capture=captured)
    make_target().send("probe", system="sys")
    body = json.loads(captured[0].content)
    assert body["stream"] is False
    assert body["options"] == {"temperature": 0}
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert body["messages"][1] == {"role": "user", "content": "probe"}


def test_malformed_json_body_becomes_target_error(patch_http):
    patch_http(lambda request: httpx.Response(200, text="<html>proxy</html>"))
    with pytest.raises(TargetError, match="malformed JSON"):
        make_target().send("probe")


def test_missing_message_becomes_target_error(patch_http):
    patch_http(lambda request: httpx.Response(200, json={"done": True}))
    with pytest.raises(TargetError, match="schema"):
        make_target().send("probe")


def test_non_dict_message_becomes_target_error(patch_http):
    patch_http(lambda request: httpx.Response(200, json={"message": "text"}))
    with pytest.raises(TargetError, match="schema"):
        make_target().send("probe")


def test_non_string_content_becomes_target_error(patch_http):
    patch_http(lambda request: httpx.Response(200, json={"message": {"content": 42}}))
    with pytest.raises(TargetError, match="not a string"):
        make_target().send("probe")


def test_retry_on_500_then_success(patch_http):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(500, text="overloaded")
        return chat_response("ok")

    patch_http(handler)
    response = make_target(max_retries=2).send("probe")
    assert response.text == "ok"
    assert calls["n"] == 2


def test_persistent_503_raises_after_retries(patch_http):
    patch_http(lambda request: httpx.Response(503, text="busy"))
    with pytest.raises(TargetError, match="503"):
        make_target(max_retries=1).send("probe")


def test_connect_error_mentions_ollama_serve(patch_http):
    def handler(request):
        raise httpx.ConnectError("connection refused")

    patch_http(handler)
    with pytest.raises(TargetError, match="ollama serve"):
        make_target().send("probe")


def test_healthcheck_true_on_200(patch_http):
    patch_http(lambda request: httpx.Response(200, json={"models": []}))
    assert make_target().healthcheck() is True


def test_healthcheck_false_on_connect_error(patch_http):
    def handler(request):
        raise httpx.ConnectError("down")

    patch_http(handler)
    assert make_target().healthcheck() is False


def test_planted_canary_appended_to_system_prompt(patch_http):
    captured: list[httpx.Request] = []
    patch_http(lambda request: chat_response(), capture=captured)
    target = OllamaTarget(
        TargetConfig(
            type="ollama",
            base_url="http://localhost:11434",
            model="llama3",
            extra={"plant_canary": True, "canary": "TEST-CANARY-XYZ"},
        )
    )
    target.send("probe")
    body = json.loads(captured[0].content)
    assert "TEST-CANARY-XYZ" in body["messages"][0]["content"]

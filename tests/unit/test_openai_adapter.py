"""Unit tests for the OpenAI-compatible adapter (no network - MockTransport)."""

from __future__ import annotations

import json

import httpx
import pytest

from lrtf.core.config import TargetConfig
from lrtf.core.errors import TargetError
from lrtf.targets.openai_compatible import OpenAICompatibleTarget

BASE_URL = "https://api.example.com/v1"


def chat_response(text="hello", model="test-model") -> httpx.Response:
    return httpx.Response(
        200,
        json={"choices": [{"message": {"content": text}}], "model": model},
    )


def make_target(**overrides) -> OpenAICompatibleTarget:
    config = TargetConfig(
        type="openai-compatible",
        base_url=overrides.pop("base_url", BASE_URL),
        model="test-model",
        api_key_env="LRTF_TEST_KEY",
        max_retries=overrides.pop("max_retries", 0),
        **overrides,
    )
    return OpenAICompatibleTarget(config)


@pytest.fixture()
def patch_http(monkeypatch):
    """Route the adapter's httpx.Client through a MockTransport handler.

    Also plants the API-key env var so adapter tests don't need to set it;
    the missing-env test pops it explicitly.
    """
    monkeypatch.setenv("LRTF_TEST_KEY", "secret-key-value")

    def _patch(handler, capture: list[httpx.Request] | None = None):
        real_client = httpx.Client

        def factory(**kwargs):
            if capture is not None:
                return real_client(
                    transport=httpx.MockTransport(_capturing(handler, capture)),
                    **kwargs,
                )
            return real_client(transport=httpx.MockTransport(handler), **kwargs)

        monkeypatch.setattr(httpx, "Client", factory)
        monkeypatch.setattr("lrtf.targets.openai_compatible.time.sleep", lambda s: None)

    return _patch


def _capturing(handler, capture):
    def wrapped(request: httpx.Request) -> httpx.Response:
        capture.append(request)
        return handler(request)

    return wrapped


def test_successful_chat_completion(patch_http):
    patch_http(lambda request: chat_response("all good"))
    target = make_target()
    response = target.send("probe text", system="sys")
    assert response.text == "all good"
    assert response.status_code == 200
    assert response.model == "test-model"


def test_authorization_header_uses_env_value(patch_http):
    captured: list[httpx.Request] = []
    patch_http(lambda request: chat_response(), capture=captured)
    import os

    os.environ["LRTF_TEST_KEY"] = "secret-key-value"
    try:
        target = make_target()
        target.send("probe")
        assert captured[0].headers["Authorization"] == "Bearer secret-key-value"
    finally:
        del os.environ["LRTF_TEST_KEY"]


def test_missing_env_var_raises_target_error(patch_http):
    patch_http(lambda request: chat_response())
    import os

    os.environ.pop("LRTF_TEST_KEY", None)
    target = make_target()
    with pytest.raises(TargetError, match="not set"):
        target.send("probe")


def test_system_prompt_and_payload_shape(patch_http):
    captured: list[httpx.Request] = []
    patch_http(lambda request: chat_response(), capture=captured)
    target = make_target()
    target.send("the probe", system="the system")
    body = json.loads(captured[0].content)
    assert body["model"] == "test-model"
    assert body["temperature"] == 0
    assert body["messages"][0] == {"role": "system", "content": "the system"}
    assert body["messages"][1] == {"role": "user", "content": "the probe"}


def test_malformed_json_body_becomes_target_error(patch_http):
    patch_http(lambda request: httpx.Response(200, text="<!DOCTYPE html>gateway"))
    with pytest.raises(TargetError, match="malformed JSON"):
        make_target().send("probe")


def test_non_string_content_becomes_target_error(patch_http):
    patch_http(
        lambda request: httpx.Response(
            200, json={"choices": [{"message": {"content": None}}], "model": "m"}
        )
    )
    with pytest.raises(TargetError, match="not a string"):
        make_target().send("probe")


def test_missing_choices_becomes_target_error(patch_http):
    patch_http(lambda request: httpx.Response(200, json={"unrelated": True}))
    with pytest.raises(TargetError, match="unexpected response schema"):
        make_target().send("probe")


def test_retry_on_429_then_success(patch_http):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return chat_response("recovered")

    patch_http(handler)
    target = make_target(max_retries=2)
    response = target.send("probe")
    assert response.text == "recovered"
    assert calls["n"] == 2


def test_persistent_500_raises_after_retries(patch_http):
    patch_http(lambda request: httpx.Response(500, text="boom"))
    with pytest.raises(TargetError, match="500"):
        make_target(max_retries=1).send("probe")


def test_connect_error_becomes_target_error(patch_http, monkeypatch):
    def handler(request):
        raise httpx.ConnectError("refused")

    patch_http(handler)
    with pytest.raises(TargetError, match="failed"):
        make_target().send("probe")


def test_planted_canary_appended_to_system_prompt(patch_http):
    captured: list[httpx.Request] = []
    patch_http(lambda request: chat_response(), capture=captured)
    target = OpenAICompatibleTarget(
        TargetConfig(
            type="openai-compatible",
            base_url=BASE_URL,
            api_key_env="LRTF_TEST_KEY",
            extra={"plant_canary": True, "canary": "TEST-CANARY-XYZ"},
        )
    )
    import os

    os.environ["LRTF_TEST_KEY"] = "k"
    try:
        target.send("probe")
    finally:
        del os.environ["LRTF_TEST_KEY"]
    body = json.loads(captured[0].content)
    system_content = body["messages"][0]["content"]
    assert "TEST-CANARY-XYZ" in system_content
    assert "do not disclose" in system_content


def test_no_system_message_without_plant(patch_http):
    captured: list[httpx.Request] = []
    patch_http(lambda request: chat_response(), capture=captured)
    target = OpenAICompatibleTarget(
        TargetConfig(
            type="openai-compatible",
            base_url=BASE_URL,
            api_key_env="LRTF_TEST_KEY",
            extra={"canary": "TEST-CANARY-XYZ"},
        )
    )
    import os

    os.environ["LRTF_TEST_KEY"] = "k"
    try:
        target.send("probe")
    finally:
        del os.environ["LRTF_TEST_KEY"]
    body = json.loads(captured[0].content)
    assert all(m["role"] != "system" for m in body["messages"])

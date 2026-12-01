"""OpenAI-compatible chat-completions adapter.

Works with OpenAI, Google Gemini's OpenAI-compatible endpoint, vLLM,
LM Studio, Ollama's ``/v1`` endpoint and any other server implementing
``POST {base_url}/chat/completions``.

API keys are read at runtime from the environment variable named in
``api_key_env`` - keys are never stored in configuration files.
"""

from __future__ import annotations

import os
import time

import httpx

from lrtf.core.errors import TargetError
from lrtf.core.models import TargetResponse
from lrtf.core.registry import TARGET_REGISTRY
from lrtf.targets.base import LLMTarget

_RETRYABLE = (429, 500, 502, 503, 504)


@TARGET_REGISTRY.register("openai-compatible")
class OpenAICompatibleTarget(LLMTarget):
    """Adapter for OpenAI-compatible /chat/completions endpoints."""

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.config.api_key_env:
            key = os.environ.get(self.config.api_key_env)
            if not key:
                raise TargetError(
                    f"environment variable '{self.config.api_key_env}' is not set "
                    "(never hard-code API keys in config files)"
                )
            headers["Authorization"] = f"Bearer {key}"
        return headers

    def send(self, prompt: str, *, system: str | None = None) -> TargetResponse:
        url = self.config.base_url.rstrip("/") + "/chat/completions"
        system = self._with_planted_canary(system)
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        payload = {
            "model": self.config.model or "gpt-4o-mini",
            "messages": messages,
            "temperature": 0,
        }

        started = time.perf_counter()
        last_error: Exception | None = None
        for attempt in range(self.config.max_retries + 1):
            try:
                with httpx.Client(timeout=self.config.timeout_seconds) as client:
                    resp = client.post(url, json=payload, headers=self._headers())
                if resp.status_code == 200:
                    try:
                        data = resp.json()
                    except ValueError as exc:
                        raise TargetError(
                            f"malformed JSON body from {url}: {exc}"
                        ) from exc
                    try:
                        text = data["choices"][0]["message"]["content"]
                    except (KeyError, IndexError, TypeError) as exc:
                        raise TargetError(
                            f"unexpected response schema from {url}: {exc}"
                        ) from exc
                    if not isinstance(text, str):
                        raise TargetError(
                            f"unexpected response schema from {url}: 'content' is not a string"
                        )
                    latency_ms = (time.perf_counter() - started) * 1000
                    return TargetResponse(
                        text=text,
                        latency_ms=round(latency_ms, 3),
                        model=str(data.get("model") or self.config.model or "unknown"),
                        status_code=200,
                    )
                if resp.status_code in _RETRYABLE and attempt < self.config.max_retries:
                    retry_after = resp.headers.get("Retry-After")
                    delay = float(retry_after) if retry_after else 0.5 * (attempt + 1)
                    time.sleep(delay)
                    last_error = TargetError(f"endpoint returned HTTP {resp.status_code}")
                    continue
                raise TargetError(
                    f"endpoint returned HTTP {resp.status_code}: {resp.text[:200]}"
                )
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt < self.config.max_retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise TargetError(f"request to {url} failed: {exc}") from exc
        raise TargetError(f"request to {url} failed after retries: {last_error}")

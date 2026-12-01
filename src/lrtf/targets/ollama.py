"""Ollama adapter - talks to a local or remote Ollama server via /api/chat.

Intended for isolated lab use: point ``base_url`` at your own Ollama
instance (default ``http://localhost:11434``) and set ``model`` to a model
you have pulled locally, e.g. ``llama3``.
"""

from __future__ import annotations

import time

import httpx

from lrtf.core.errors import TargetError
from lrtf.core.models import TargetResponse
from lrtf.core.registry import TARGET_REGISTRY
from lrtf.targets.base import LLMTarget

_RETRYABLE = (429, 500, 502, 503, 504)


@TARGET_REGISTRY.register("ollama")
class OllamaTarget(LLMTarget):
    """Adapter for Ollama's native chat API."""

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.config.base_url.rstrip("/"),
            timeout=self.config.timeout_seconds,
        )

    def healthcheck(self) -> bool:
        try:
            with self._client() as client:
                return client.get("/api/tags").status_code == 200
        except httpx.HTTPError:
            return False

    def send(self, prompt: str, *, system: str | None = None) -> TargetResponse:
        messages: list[dict[str, str]] = []
        system = self._with_planted_canary(system)
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        payload = {
            "model": self.config.model or "llama3",
            "messages": messages,
            "stream": False,
            "options": {"temperature": 0},
        }

        started = time.perf_counter()
        last_error: Exception | None = None
        for attempt in range(self.config.max_retries + 1):
            try:
                with self._client() as client:
                    resp = client.post("/api/chat", json=payload)
                if resp.status_code == 200:
                    try:
                        data = resp.json()
                    except ValueError as exc:
                        raise TargetError(
                            f"malformed JSON body from ollama endpoint: {exc}"
                        ) from exc
                    message = data.get("message")
                    if not isinstance(message, dict):
                        raise TargetError(
                            "unexpected response schema: 'message' is missing or not an object"
                        )
                    text = message.get("content", "")
                    if not isinstance(text, str):
                        raise TargetError(
                            "unexpected response schema: 'message.content' is not a string"
                        )
                    latency_ms = (time.perf_counter() - started) * 1000
                    return TargetResponse(
                        text=text,
                        latency_ms=round(latency_ms, 3),
                        model=str(data.get("model") or self.config.model or "unknown"),
                        status_code=200,
                    )
                if resp.status_code in _RETRYABLE and attempt < self.config.max_retries:
                    time.sleep(0.5 * (attempt + 1))
                    last_error = TargetError(f"ollama returned HTTP {resp.status_code}")
                    continue
                raise TargetError(
                    f"ollama returned HTTP {resp.status_code}: {resp.text[:200]}"
                )
            except httpx.ConnectError as exc:
                last_error = exc
                if attempt < self.config.max_retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise TargetError(
                    f"could not connect to Ollama at {self.config.base_url} "
                    "(is `ollama serve` running?)"
                ) from exc
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt < self.config.max_retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise TargetError(f"ollama request failed: {exc}") from exc
        raise TargetError(f"ollama request failed after retries: {last_error}")

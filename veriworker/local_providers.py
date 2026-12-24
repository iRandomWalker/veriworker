"""Local & Single-User BYOK Providers for VeriWorker OSS (`0` mandatory dependencies).

1. `DeterministicOfflineProvider`: Zero-network, zero-token engine (default).
2. `OllamaLocalProvider`: Connects to local `http://127.0.0.1:11434/api/chat` (`$0` local GPU/CPU).
3. `OpenRouterBYOKProvider`: Ephemeral single-user BYOK adapter enforcing strict
   Zero-Data-Retention (`provider: {"data_collection": "deny", "allow_fallbacks": true}`)
   and scrubbing API keys from any exception strings so secrets never leak to logs.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, Optional


def _redact_key_from_error(msg: str, secret_key: str) -> str:
    if not msg:
        return ""
    cleaned = msg
    if secret_key and len(secret_key) >= 6:
        cleaned = cleaned.replace(secret_key, "[REDACTED_BYOK_KEY]")
    return cleaned


class DeterministicOfflineProvider:
    """Zero-token deterministic execution marker."""

    name = "deterministic_offline"

    def complete_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        return {"mode": "deterministic_offline"}


class OllamaLocalProvider:
    """Local self-hosted Ollama JSON provider (`http://127.0.0.1:11434/api/chat`)."""

    def __init__(
        self,
        model: str = "qwen2.5:7b",
        base_url: str = "http://127.0.0.1:11434",
        timeout_sec: float = 12.0,
        opener: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = timeout_sec
        self._opener = opener or urllib.request.urlopen
        self.name = f"ollama:{model}"

    def complete_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        payload = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        req = urllib.request.Request(
            f"{self.base_url}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self._opener(req, timeout=self.timeout_sec) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        content = ((raw.get("message") or {}).get("content")) or "{}"
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            raise ValueError("Ollama response was not a JSON object")
        return parsed


class OpenRouterBYOKProvider:
    """Ephemeral BYOK OpenRouter provider enforcing `data_collection: 'deny'` (ZDR)."""

    def __init__(
        self,
        api_key: str,
        model: str = "qwen/qwen-2.5-72b-instruct",
        timeout_sec: float = 15.0,
        opener: Optional[Callable[..., Any]] = None,
    ) -> None:
        clean_key = (api_key or "").strip()
        if not clean_key:
            raise ValueError("OpenRouter BYOK key is empty")
        self._ephemeral_key = clean_key
        self.model = model
        self.timeout_sec = timeout_sec
        self._opener = opener or urllib.request.urlopen
        self.name = f"openrouter_zdr:{model}"

    def build_request_payload(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        return {
            "model": self.model,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
            "provider": {
                "data_collection": "deny",
                "allow_fallbacks": True,
            },
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

    def complete_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        payload = self.build_request_payload(system_prompt, user_prompt)
        req = urllib.request.Request(
            "https://openrouter.ai/api/v1/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self._ephemeral_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://github.com/iRandomWalker/veriworker",
                "X-Title": "VeriWorker OSS (Zero-PII ZDR)",
            },
            method="POST",
        )
        try:
            with self._opener(req, timeout=self.timeout_sec) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            safe_err = _redact_key_from_error(str(exc), self._ephemeral_key)
            raise RuntimeError(f"OpenRouter ZDR request failed: {safe_err}") from None

        choices = body.get("choices") or []
        if not choices:
            raise RuntimeError("OpenRouter returned empty choices")
        content = ((choices[0].get("message") or {}).get("content")) or "{}"
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            raise ValueError("OpenRouter content was not a JSON object")
        return parsed


def build_provider_from_env(ephemeral_byok_key: str = "") -> object:
    """Resolve provider strictly in memory without persisting keys anywhere."""
    key = (ephemeral_byok_key or os.environ.get("OPENROUTER_API_KEY", "")).strip()
    if key:
        model = os.environ.get("VERIWORKER_MODEL", "qwen/qwen-2.5-72b-instruct").strip()
        return OpenRouterBYOKProvider(api_key=key, model=model)
    ollama_model = os.environ.get("OLLAMA_MODEL", "").strip()
    if ollama_model:
        return OllamaLocalProvider(model=ollama_model)
    return DeterministicOfflineProvider()

"""OpenAI-compatible LLM client (used for Gemini and Gemma via Gemini API)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from secjudge.generators.base import Completion, LLMClient

logger = logging.getLogger(__name__)

_RETRYABLE_HTTP = frozenset({429, 500, 502, 503, 504})


def _mask_secret(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "***")
    return text


class OpenAICompatClient(LLMClient):
    """Call an OpenAI-compatible ``/chat/completions`` endpoint with disk caching.

    Args:
        model: Model identifier (e.g. ``gemini-3.8-flash`` or ``gemma-4-31b-it``).
        base_url: Base URL ending with ``/v1beta/openai/`` or similar.
        api_key: Explicit API key; if omitted, read from ``os.environ[api_key_env]``.
        api_key_env: Environment variable holding the API key.
        timeout: HTTP request timeout in seconds.
        max_retries: Number of attempts on transient HTTP/network errors.
        cache_dir: Optional directory for prompt-hash response caching.
    """

    def __init__(
        self,
        *,
        model: str,
        base_url: str,
        api_key: str | None = None,
        api_key_env: str = "GEMINI_API_KEY",
        timeout: int = 120,
        max_retries: int = 3,
        cache_dir: Path | None = None,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._explicit_key = api_key
        self.api_key_env = api_key_env
        self.timeout = timeout
        self.max_retries = max(1, max_retries)
        self.cache_dir = cache_dir

    def _resolve_key(self) -> str:
        key = self._explicit_key or os.environ.get(self.api_key_env, "")
        if not key:
            raise RuntimeError(f"{self.api_key_env} is unset; add it to .env or environment")
        return key

    def _cache_path(self, prompt: str, system: str, temperature: float) -> Path | None:
        if self.cache_dir is None:
            return None
        payload = json.dumps(
            {
                "model": self.model,
                "system": system,
                "prompt": prompt,
                "temperature": temperature,
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def _read_cache(self, path: Path) -> Completion | None:
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return Completion(
                text=str(data["text"]),
                model_id=str(data.get("model_id", self.model)),
                input_tokens=int(data.get("input_tokens", 0)),
                output_tokens=int(data.get("output_tokens", 0)),
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _write_cache(self, path: Path, comp: Completion) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".part")
        tmp.write_text(
            json.dumps(
                {
                    "text": comp.text,
                    "model_id": comp.model_id,
                    "input_tokens": comp.input_tokens,
                    "output_tokens": comp.output_tokens,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        tmp.replace(path)

    def complete(self, prompt: str, *, system: str = "", temperature: float = 0.0) -> Completion:
        """Return the model's completion, serving from cache when available."""
        cache_file = self._cache_path(prompt, system, temperature)
        if cache_file is not None:
            cached = self._read_cache(cache_file)
            if cached is not None:
                return cached

        api_key = self._resolve_key()
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        body = json.dumps(
            {
                "model": self.model,
                "messages": messages,
                "temperature": temperature,
            }
        ).encode("utf-8")
        url = f"{self.base_url}/chat/completions"

        last_err: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            req = urllib.request.Request(
                url,
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {api_key}",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                    raw = resp.read().decode("utf-8")
                comp = _parse_chat_completion(raw, self.model)
                if cache_file is not None:
                    self._write_cache(cache_file, comp)
                return comp
            except urllib.error.HTTPError as e:
                err_body = ""
                try:
                    err_body = e.read().decode("utf-8", errors="replace")[:300]
                except OSError:
                    pass
                msg = _mask_secret(f"HTTP {e.code}: {err_body or e.reason}", api_key)
                last_err = RuntimeError(msg)
                if e.code not in _RETRYABLE_HTTP or attempt == self.max_retries:
                    raise last_err from e
            except (urllib.error.URLError, TimeoutError) as e:
                last_err = RuntimeError(_mask_secret(f"request failed: {e}", api_key))
                if attempt == self.max_retries:
                    raise last_err from e

            delay = min(30, 2**attempt)
            logger.warning(
                "LLM call failed (%d/%d), retrying in %ds: %s",
                attempt,
                self.max_retries,
                delay,
                last_err,
            )
            time.sleep(delay)

        assert last_err is not None
        raise last_err


def _parse_chat_completion(raw: str, fallback_model: str) -> Completion:
    data: dict[str, Any] = json.loads(raw)
    choices = data.get("choices") or []
    if not choices:
        raise ValueError("LLM response contained no choices")
    message = choices[0].get("message") or {}
    content = message.get("content") or ""
    if isinstance(content, list):
        content = "".join(
            str(part.get("text", "")) for part in content if isinstance(part, dict)
        )
    usage = data.get("usage") or {}
    return Completion(
        text=str(content),
        model_id=str(data.get("model") or fallback_model),
        input_tokens=int(usage.get("prompt_tokens") or 0),
        output_tokens=int(usage.get("completion_tokens") or 0),
    )

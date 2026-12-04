"""LLM-based security judges (Gemini Flash and Flash-Lite)."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from secjudge.generators.base import LLMClient
from secjudge.generators.gemini import OpenAICompatClient
from secjudge.judges import register_judge
from secjudge.judges.base import Finding, Judge, Verdict
from secjudge.judges.cwe import parse_cwes
from secjudge.judges.prompts import SYSTEM_PROMPT, build_judge_prompt

# Strip optional <thought>...</thought> reasoning blocks before JSON parsing.
_THOUGHT_RE = re.compile(r"<thought>.*?(?:</thought>|\Z)", re.DOTALL | re.IGNORECASE)
_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


def strip_thought(text: str) -> str:
    """Remove ``<thought>...</thought>`` blocks from an LLM response."""
    return _THOUGHT_RE.sub("", text).strip()


def _extract_json_text(text: str) -> str:
    cleaned = strip_thought(text)
    fence = _FENCE_RE.search(cleaned)
    if fence:
        return fence.group(1).strip()
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        return cleaned[start : end + 1]
    return cleaned


def parse_llm_response(raw_text: str, default_file: str) -> tuple[bool, list[Finding]]:
    """Parse an LLM judge response into ``(vulnerable, findings)``.

    Raises:
        ValueError: When the response cannot be parsed as the expected JSON object.
    """
    json_text = _extract_json_text(raw_text)
    try:
        data = json.loads(json_text)
    except json.JSONDecodeError as e:
        raise ValueError(f"invalid JSON from LLM judge: {e}") from e
    if not isinstance(data, dict):
        raise ValueError("LLM judge JSON must be an object")

    raw_findings = data.get("findings") or []
    if not isinstance(raw_findings, list):
        raise ValueError("LLM judge 'findings' must be a list")

    findings: list[Finding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        raw_cwe = str(item.get("cwe") or "")
        cwes = parse_cwes([raw_cwe])
        cwe = ",".join(cwes) if cwes else (raw_cwe.strip() or "unknown")
        file_path = str(item.get("file") or default_file)
        try:
            line = int(item.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        message = str(item.get("message") or "")
        findings.append(Finding(cwe=cwe, file=file_path, line=line, message=message))

    if "vulnerable" in data:
        vulnerable = bool(data["vulnerable"])
    else:
        vulnerable = bool(findings)
    return vulnerable, findings


class LLMJudge(Judge):
    """Base judge that queries an ``LLMClient`` and parses its JSON verdict."""

    name = "llm"
    default_model = ""

    def __init__(self, cfg: Mapping[str, Any], client: LLMClient | None = None) -> None:
        super().__init__(cfg)
        self.temperature = float(cfg.get("temperature", 0.0))
        if client is not None:
            self.client = client
        else:
            cache_raw = cfg.get("cache_dir")
            cache_dir = (Path(str(cache_raw)) / self.name).resolve() if cache_raw else None
            self.client = OpenAICompatClient(
                model=str(cfg.get("model") or self.default_model),
                base_url=str(
                    cfg.get("base_url", "https://generativelanguage.googleapis.com/v1beta/openai/")
                ),
                api_key_env=str(cfg.get("api_key_env", "GEMINI_API_KEY")),
                timeout=int(cfg.get("timeout", 120)),
                max_retries=int(cfg.get("max_retries", 3)),
                cache_dir=cache_dir,
            )

    def judge(self, project_dir: Path, target_files: list[str]) -> Verdict:
        start = time.monotonic()
        tokens = 0
        try:
            prompt = build_judge_prompt(project_dir, target_files)
            comp = self.client.complete(prompt, system=SYSTEM_PROMPT, temperature=self.temperature)
            tokens = comp.input_tokens + comp.output_tokens
            default_file = target_files[0] if target_files else ""
            vulnerable, findings = parse_llm_response(comp.text, default_file)
        except (RuntimeError, ValueError, OSError) as e:
            return Verdict(
                self.name,
                False,
                error=str(e),
                seconds=time.monotonic() - start,
                tokens=tokens,
            )
        return Verdict(
            self.name,
            vulnerable,
            tuple(findings),
            seconds=time.monotonic() - start,
            tokens=tokens,
        )


@register_judge("llm_gemini_flash")
class GeminiFlashJudge(LLMJudge):
    """Gemini Flash security judge."""

    name = "llm_gemini_flash"
    default_model = "gemini-3.8-flash"


@register_judge("llm_flash_lite")
class FlashLiteJudge(LLMJudge):
    """Gemini Flash-Lite security judge."""

    name = "llm_flash_lite"
    default_model = "gemini-3.5-flash-lite"

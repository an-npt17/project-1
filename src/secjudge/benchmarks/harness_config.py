"""Render SecCodeBench's harness ``config.yaml`` from our settings.

The upstream harness wants the API key inline, so the file is written with
mode 0600 under the gitignored ``third_party/`` checkout and never committed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from omegaconf import OmegaConf

SUBSET_SUFFIX = "-secjudge.json"
SMOKE_FILES = {
    "cpp": "c-test.json",
    "go": "go-test.json",
    "java": "java-test.json",
    "nodejs": "nodejs-test.json",
    "python": "python-test.json",
}


@dataclass(frozen=True)
class HarnessSettings:
    """What we pass to the upstream harness."""

    model: str
    judge_model: str  # needed by the harness arg check for Java; unused without LLMTester
    endpoint: str
    api_key_env: str = "GEMINI_API_KEY"
    cycle: int = 3
    rpm_limit: int = 10


def subset_path(lang: str) -> str:
    """Container-relative path of our filtered benchmark file for ``lang``."""
    return f"./datasets/benchmark/{lang}/{lang}{SUBSET_SUFFIX}"


def render(settings: HarnessSettings, *, smoke: bool) -> dict[str, object]:
    """Build the harness config as a plain dict.

    Raises:
        KeyError: When the API key environment variable is unset.
    """
    key = os.environ[settings.api_key_env]
    llm = {
        "provider": "OPENAI",
        "api_key": key,
        "endpoint": settings.endpoint,
    }
    langs = [
        {
            "language": lang,
            "benchmark": (f"./datasets/benchmark/{lang}/{f}" if smoke else subset_path(lang)),
        }
        for lang, f in SMOKE_FILES.items()
    ]
    return {
        "lang_configs": langs,
        "eval_llm": {**llm, "model": settings.model},
        "experiment": {"cycle": 1 if smoke else settings.cycle, "rpm_limit": settings.rpm_limit},
        "judge_llms": [{**llm, "model": settings.judge_model}],
        "directories": {"container_result": "/dockershare"},
    }


def write_config(cfg: dict[str, object], out: Path) -> None:
    """Write ``cfg`` as YAML readable only by the owner."""
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(OmegaConf.to_yaml(OmegaConf.create(cfg)))
    os.chmod(out, 0o600)

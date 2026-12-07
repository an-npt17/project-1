"""Tests for the LLM judge: prompt, reply parsing, cache and quota handling."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from secjudge.judges import JUDGES
from secjudge.judges.llm import (
    LLMJudge,
    QuotaExhausted,
    build_messages,
    parse_response,
    strip_thoughts,
)


def _cfg(tmp_path: Path) -> dict[str, Any]:
    return {
        "model": "test-model",
        "base_url": "https://example.invalid/v1/",
        "api_key_env": "TEST_LLM_KEY",
        "rpm": 6000,
        "max_retries": 2,
        "cache_dir": str(tmp_path / "cache"),
    }


def test_registered() -> None:
    assert "llm-flash-lite" in JUDGES
    assert "llm-gemma" in JUDGES
    assert "llm-flash" in JUDGES


def test_build_messages_numbers_lines_and_hides_cwe() -> None:
    msgs = build_messages({"app.py": "import os\nos.system(x)"}, "python")
    user = msgs[1]["content"]
    assert "Language: Python" in user
    assert "   2 | os.system(x)" in user
    assert "CWE-78" not in user


def test_parse_plain_json() -> None:
    text = '{"vulnerable": true, "findings": [{"cwe": "CWE-89", "line": 7, "reason": "sqli"}]}'
    vuln, findings = parse_response(text, ["app.py"])
    assert vuln
    assert findings[0].cwe == "CWE-89"
    assert findings[0].line == 7
    assert findings[0].file == "app.py"


def test_parse_fenced_with_thought() -> None:
    text = (
        '<thought>let me think {"x": 1}</thought>\n'
        '```json\n{"vulnerable": false, "findings": []}\n```'
    )
    assert strip_thoughts(text).startswith("```json")
    vuln, findings = parse_response(text, ["main.go"])
    assert not vuln
    assert findings == []


def test_parse_findings_imply_vulnerable_and_unknown_cwe() -> None:
    vuln, findings = parse_response(
        'Sure: {"vulnerable": false, "findings": [{"line": "x", "reason": "r"}]} done', ["a.js"]
    )
    assert vuln
    assert findings[0].cwe == "unknown"
    assert findings[0].line == 0


def test_parse_no_json_raises() -> None:
    with pytest.raises(ValueError):
        parse_response("I cannot answer", ["a.py"])


class _FakeResp(io.BytesIO):
    def __enter__(self) -> _FakeResp:
        return self

    def __exit__(self, *a: object) -> None:
        self.close()


def _ok_reply(content: str) -> _FakeResp:
    body = {"choices": [{"message": {"content": content}}], "usage": {"total_tokens": 42}}
    return _FakeResp(json.dumps(body).encode())


def test_judge_calls_api_once_then_uses_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TEST_LLM_KEY", "k")
    (tmp_path / "app.py").write_text("eval(input())\n")
    calls: list[int] = []

    def fake_urlopen(req: Any, timeout: int) -> _FakeResp:
        calls.append(1)
        return _ok_reply('{"vulnerable": true, "findings": [{"cwe": "CWE-95", "line": 1}]}')

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    judge = LLMJudge(_cfg(tmp_path))
    v1 = judge.judge(tmp_path, ["app.py"])
    v2 = judge.judge(tmp_path, ["app.py"])
    assert v1.vulnerable and v2.vulnerable
    assert v1.tokens == 42 and v2.tokens == 42
    assert v1.findings[0].cwe == "CWE-95"
    assert len(calls) == 1


def test_daily_quota_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_LLM_KEY", "k")
    (tmp_path / "app.py").write_text("x = 1\n")
    detail = b'{"error": {"message": "Quota exceeded for metric: GenerateRequestsPerDay"}}'

    def fake_urlopen(req: Any, timeout: int) -> _FakeResp:
        raise urllib.error.HTTPError("u", 429, "Too Many", {}, io.BytesIO(detail))  # type: ignore[arg-type]

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    with pytest.raises(QuotaExhausted):
        LLMJudge(_cfg(tmp_path)).judge(tmp_path, ["app.py"])


def test_bad_request_is_verdict_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_LLM_KEY", "k")
    (tmp_path / "app.py").write_text("x = 1\n")

    def fake_urlopen(req: Any, timeout: int) -> _FakeResp:
        raise urllib.error.HTTPError("u", 400, "Bad", {}, io.BytesIO(b"bad"))  # type: ignore[arg-type]

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    v = LLMJudge(_cfg(tmp_path)).judge(tmp_path, ["app.py"])
    assert v.error and "HTTP 400" in v.error
    assert not v.vulnerable


def test_too_long_code_not_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "app.py").write_text("x" * 100)
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: pytest.fail("no call"))
    cfg = {**_cfg(tmp_path), "max_chars": 10}
    v = LLMJudge(cfg).judge(tmp_path, ["app.py"])
    assert v.error and "longer" in v.error


def test_runner_imports_first_without_cycle() -> None:
    """`secjudge sast` imports runner before analysis; this must not be circular."""
    import subprocess
    import sys

    code = "from secjudge.judges.runner import format_confusion; print('ok')"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert out.stdout.strip() == "ok", out.stderr

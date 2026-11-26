import stat
from pathlib import Path

import pytest

from secjudge.benchmarks.harness_config import HarnessSettings, render, write_config

S = HarnessSettings(model="m", judge_model="j", endpoint="https://e/")


def test_render_smoke_uses_test_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    cfg = render(S, smoke=True)
    langs = cfg["lang_configs"]
    assert isinstance(langs, list)
    assert all(str(x["benchmark"]).endswith("-test-secjudge.json") for x in langs)
    assert cfg["experiment"] == {"cycle": 1, "rpm_limit": 10}
    assert cfg["eval_llm"] == {
        "provider": "OPENAI",
        "api_key": "k",
        "endpoint": "https://e/",
        "model": "m",
    }


def test_render_full_uses_subset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    cfg = render(S, smoke=False)
    langs = cfg["lang_configs"]
    assert isinstance(langs, list)
    assert all(str(x["benchmark"]).endswith("-secjudge.json") for x in langs)


def test_render_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(KeyError):
        render(S, smoke=True)


def test_write_config_is_private(tmp_path: Path) -> None:
    out = tmp_path / "config.yaml"
    write_config({"a": 1}, out)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert out.read_text().strip() == "a: 1"

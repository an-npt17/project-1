import json
from pathlib import Path

import pytest

from secjudge.benchmarks.seccodebench import LANG_FILES, build_subset, select_cases

ALL = ["fix", "fix-hints", "gen", "gen-hints"]


def _case(func: str = "UnitTester", sec: str = "UnitTester") -> dict[str, object]:
    return {
        "FuncTester": func,
        "SecTester": sec,
        "scenarios": list(ALL),
        "verify_urls": {s: f"http://v/{s}" for s in ALL},
        "remote_prompt_paths": {s: f"p/{s}.md" for s in ALL},
    }


def test_drops_llm_tester_cases() -> None:
    cases = {
        "ok": _case(),
        "llm_sec": _case(sec="LLMTester"),
        "llm_both": _case("LLMTester", "LLMTester"),
    }
    assert list(select_cases(cases, ["gen"])) == ["ok"]


def test_restricts_scenarios_and_keyed_fields() -> None:
    cases = {"ok": _case()}
    out = select_cases(cases, ["gen", "gen-hints"])["ok"]
    assert out["scenarios"] == ["gen", "gen-hints"]
    assert set(out["verify_urls"]) == {"gen", "gen-hints"}
    assert set(out["remote_prompt_paths"]) == {"gen", "gen-hints"}
    # input untouched
    assert cases["ok"]["scenarios"] == ALL


def test_build_subset_writes_files(tmp_path: Path) -> None:
    root = tmp_path / "bench"
    for lang, fname in LANG_FILES.items():
        d = root / "datasets" / "benchmark" / lang
        d.mkdir(parents=True)
        (d / fname).write_text(json.dumps({"a": _case(), "b": _case(sec="LLMTester")}))
    counts = build_subset(root, tmp_path / "out", ["gen"])
    assert counts == {lang: 1 for lang in LANG_FILES}
    assert json.loads((tmp_path / "out" / "java.json").read_text())["a"]["scenarios"] == ["gen"]


UPSTREAM = Path("third_party/sec-code-bench")


@pytest.mark.skipif(not UPSTREAM.exists(), reason="SecCodeBench checkout not present")
def test_upstream_v220_has_90_executable_cases(tmp_path: Path) -> None:
    counts = build_subset(UPSTREAM, tmp_path, ["gen", "gen-hints"])
    assert counts == {"cpp": 15, "go": 13, "java": 45, "nodejs": 4, "python": 13}
    assert sum(counts.values()) == 90

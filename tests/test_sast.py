import json
from pathlib import Path

import pytest

from secjudge.benchmarks.seccodebench import LANG_FILES
from secjudge.benchmarks.seccodebench_results import SecCodeBenchResults, materialize
from secjudge.judges import JUDGES
from secjudge.judges.base import Finding, Verdict
from secjudge.judges.cwe import family, load_case_cwes, parse_cwes, same_family
from secjudge.judges.runner import confusion, cwe_match
from secjudge.judges.sarif import parse_sarif
from secjudge.judges.sast_common import language_of

ROOT = Path(__file__).resolve().parents[1]


def test_parse_cwes_handles_both_tool_styles() -> None:
    tags = ["CWE-78: OS Command Injection", "external/cwe/cwe-078", "security", "cwe-022"]
    assert parse_cwes(tags) == ["CWE-78", "CWE-22"]


def test_families() -> None:
    assert same_family("CWE-77", "CWE-78")
    assert same_family("CWE-1336", "CWE-94")
    assert not same_family("CWE-89", "CWE-78")
    assert family("CWE-9999") == "CWE-9999"


def test_case_table_covers_all_90_cases() -> None:
    table = load_case_cwes(ROOT / "conf" / "cwe" / "cases.yaml")
    assert len(table) == 90
    assert all(v.startswith("CWE-") for v in table.values())


def _sarif(tmp_path: Path) -> Path:
    data = {
        "runs": [
            {
                "tool": {
                    "driver": {"rules": []},
                    "extensions": [
                        {
                            "rules": [
                                {"id": "js/cmd", "properties": {"tags": ["external/cwe/cwe-078"]}}
                            ]
                        }
                    ],
                },
                "results": [
                    {
                        "ruleId": "js/cmd",
                        "message": {"text": "bad"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "./src/a.js"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                    },
                    {  # outside the generated file: dropped
                        "ruleId": "js/cmd",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "test/t.js"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    },
                ],
            }
        ]
    }
    p = tmp_path / "x.sarif"
    p.write_text(json.dumps(data))
    return p


def test_parse_sarif_keeps_only_target_files(tmp_path: Path) -> None:
    found = parse_sarif(_sarif(tmp_path), ["src/a.js"])
    assert found == [Finding("CWE-78", "src/a.js", 3, "bad", "js/cmd")]


def test_language_of() -> None:
    assert language_of(["src/main.go"]) == "go"
    with pytest.raises(ValueError):
        language_of(["README"])


def test_judges_registered() -> None:
    assert {"codeql", "semgrep"} <= set(JUDGES.names())


def _bench(tmp_path: Path) -> Path:
    root = tmp_path / "bench"
    for lang, fname in LANG_FILES.items():
        d = root / "datasets" / "benchmark" / lang
        d.mkdir(parents=True)
        cases = {}
        if lang == "python":
            cases = {
                "Case": {"language": "python", "template": "v/Case", "params": {"m.py": "src/m.py"}}
            }
        (d / fname).write_text(json.dumps(cases))
    tpl = root / "datasets" / "templates" / "python" / "v" / "Case"
    (tpl / "src").mkdir(parents=True)
    (tpl / "src" / "m.py").write_text("reference\n")
    (tpl / "resources" / "questionnaire_prompts").mkdir(parents=True)
    return root


def test_results_reader_and_materialize(tmp_path: Path) -> None:
    root = _bench(tmp_path)
    run = tmp_path / "results" / "1.0.0" / "model-x" / "2026-11-26" / "run" / "python"
    run.mkdir(parents=True)
    ok = {"function": {"result": "True"}, "security": {"result": "False"}}
    entry = {"code": {"llm_response": "import os\n"}, **ok}
    api_err = {"code": {}, "function": {"result": "False"}, "security": {"result": "False"}}
    (run / "Case.json").write_text(
        json.dumps({"score": {}, "0": {"gen": entry, "gen-hints": api_err, "fix": entry}})
    )
    bench = SecCodeBenchResults(root, {"Case": "CWE-78"}, ["gen", "gen-hints"])
    samples = list(bench.samples(tmp_path / "results"))
    assert len(samples) == 1 and bench.skipped_api_errors == 1
    s = samples[0]
    assert (s.model, s.scenario, s.cwe, s.poc_vulnerable) == ("model-x", "gen", "CWE-78", True)
    proj = materialize(s, tmp_path / "work")
    assert (proj / "src" / "m.py").read_text() == "import os\n"
    assert not (proj / "resources" / "questionnaire_prompts").exists()


def test_confusion_and_cwe_match() -> None:
    v = Verdict("semgrep", True, (Finding("CWE-676,CWE-120", "a.c", 1),))
    assert cwe_match(v, "CWE-787")
    base = {"judge": "j", "functional_pass": True, "error": None, "cwe": "CWE-78", "findings": []}
    rows = [
        {**base, "vulnerable": True, "poc_vulnerable": True},
        {**base, "vulnerable": True, "poc_vulnerable": False},
        {**base, "vulnerable": False, "poc_vulnerable": True},
        {**base, "vulnerable": False, "poc_vulnerable": True, "error": "build"},
        {**base, "vulnerable": False, "poc_vulnerable": None},
    ]
    c = confusion(rows)["j"]
    assert (c["TP"], c["FP"], c["FN"], c["err"], c["skip"]) == (1, 1, 1, 1, 1)
    assert confusion(rows, by_cwe=True)["j"]["TP"] == 0

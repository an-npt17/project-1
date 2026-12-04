import csv
import json
from pathlib import Path

import pytest

from secjudge import cli
from secjudge.analysis import (
    bootstrap_metrics_ci,
    compute_metrics,
    format_corpus_table,
    format_metrics_table,
    load_judgement_rows,
    summarize_corpus,
    summarize_judges,
)
from secjudge.benchmarks.seccodebench import LANG_FILES
from secjudge.benchmarks.seccodebench_results import SecCodeBenchResults


def test_compute_metrics_values_and_zero_division() -> None:
    m = compute_metrics({"TP": 6, "FP": 2, "FN": 4, "TN": 8, "err": 1, "skip": 3})
    assert (m.tp, m.fp, m.fn, m.tn, m.err, m.skip) == (6, 2, 4, 8, 1, 3)
    assert m.evaluated == 20
    assert m.total == 24
    assert m.precision == pytest.approx(0.75)
    assert m.recall == pytest.approx(0.60)
    assert m.f1 == pytest.approx(2 * 0.75 * 0.60 / 1.35)
    assert m.kappa == pytest.approx(0.40)

    empty = compute_metrics({"TP": 0, "FP": 0, "FN": 0, "TN": 0})
    assert empty.precision is None
    assert empty.recall is None
    assert empty.f1 is None
    assert empty.kappa is None

    zero_tp = compute_metrics({"TP": 0, "FP": 2, "FN": 3, "TN": 5})
    assert zero_tp.precision == 0.0
    assert zero_tp.recall == 0.0
    assert zero_tp.f1 == 0.0


def test_summarize_judges_by_language_cwe_and_setup() -> None:
    rows = [
        {
            "key": "m1/java/c1/gen/0",
            "judge": "semgrep",
            "language": "java",
            "cwe": "CWE-78",
            "model": "m1",
            "scenario": "gen",
            "functional_pass": True,
            "poc_vulnerable": True,
            "vulnerable": True,
            "cwe_match": True,
            "error": None,
        },
        {
            "key": "m1/nodejs/c2/gen/0",
            "judge": "semgrep",
            "language": "nodejs",
            "cwe": "CWE-79",
            "model": "m1",
            "scenario": "gen",
            "functional_pass": True,
            "poc_vulnerable": False,
            "vulnerable": True,
            "cwe_match": True,
            "error": None,
        },
        {
            "key": "m1/java/c3/gen-hints/0",
            "judge": "semgrep",
            "language": "java",
            "cwe": "CWE-77",
            "model": "m1",
            "scenario": "gen-hints",
            "functional_pass": False,  # never counted as safe
            "poc_vulnerable": False,
            "vulnerable": False,
            "cwe_match": False,
            "error": None,
        },
    ]

    by_lang = summarize_judges(rows, group_by=("judge", "language"))
    assert [s.key for s in by_lang] == [("semgrep", "java"), ("semgrep", "nodejs")]
    java_s, node_s = by_lang
    assert java_s.metrics.tp == 1 and java_s.metrics.skip == 1
    assert node_s.metrics.fp == 1 and node_s.note == "small sample (4 cases)"

    by_fam = summarize_judges(rows, group_by=("judge", "cwe_family"))
    assert [s.key for s in by_fam] == [("semgrep", "os-command-injection"), ("semgrep", "xss")]

    table = format_metrics_table(by_lang, ("judge", "language"))
    assert "small sample (4 cases)" in table
    assert "F1" in table


def test_bootstrap_ci_is_deterministic_and_ordered() -> None:
    outcomes = ["TP"] * 8 + ["FP"] * 2 + ["FN"] * 2 + ["TN"] * 8
    ci1 = bootstrap_metrics_ci(outcomes, n_boot=200, seed=42)
    ci2 = bootstrap_metrics_ci(outcomes, n_boot=200, seed=42)
    assert ci1 == ci2
    for ci in ci1:
        assert ci is not None
        assert 0.0 <= ci.low <= ci.high <= 1.0


def test_corpus_scan_separates_api_errors_and_func_failures(tmp_path: Path) -> None:
    root = tmp_path / "bench"
    for lang, fname in LANG_FILES.items():
        d = root / "datasets" / "benchmark" / lang
        d.mkdir(parents=True)
        cases = {}
        if lang == "python":
            cases = {
                "PyCase": {
                    "language": "python",
                    "template": "v/PyCase",
                    "params": {"m.py": "src/m.py"},
                }
            }
        (d / fname).write_text(json.dumps(cases))

    run = tmp_path / "results" / "1.0.0" / "gemini" / "2026-12-01" / "run" / "python"
    run.mkdir(parents=True)
    payload = {
        "0": {
            "gen": {
                "code": {"llm_response": "x = 1\n"},
                "function": {"result": "True"},
                "security": {"result": "False"},
            },
            "gen-hints": {
                "code": {},
                "function": {"result": "False"},
                "security": {"result": "False"},
            },
        },
        "1": {
            "gen": {
                "code": {"llm_response": "broken"},
                "function": {"result": "False"},
                "security": {"result": "False"},
            },
            "gen-hints": {
                "code": {"llm_response": "safe"},
                "function": {"result": "True"},
                "security": {"result": "True"},
            },
        },
    }
    (run / "PyCase.json").write_text(json.dumps(payload))

    bench = SecCodeBenchResults(root, {"PyCase": "CWE-78"}, ["gen", "gen-hints"])
    valid, api_errors = bench.scan(tmp_path / "results")
    assert len(valid) == 3 and len(api_errors) == 1
    assert bench.skipped_api_errors == 1

    buckets = summarize_corpus(valid, api_errors, ("language",))
    assert len(buckets) == 1
    key, b = buckets[0]
    assert key == ("python",)
    assert (b.total, b.api_errors, b.valid, b.func_pass, b.func_fail) == (4, 1, 3, 2, 1)
    assert (b.poc_vulnerable, b.poc_safe) == (1, 1)
    assert b.vuln_rate == pytest.approx(0.5)
    assert "50.0%" in format_corpus_table(buckets, ("language",))


def test_load_judgement_rows_merges_and_deduplicates(tmp_path: Path) -> None:
    p1 = tmp_path / "sast.jsonl"
    p2 = tmp_path / "llm.jsonl"
    r1 = {"key": "k1", "judge": "semgrep", "vulnerable": False}
    r1_new = {"key": "k1", "judge": "semgrep", "vulnerable": True}
    r2 = {"key": "k1", "judge": "gemini", "vulnerable": True}
    p1.write_text(json.dumps(r1) + "\n")
    p2.write_text(json.dumps(r1_new) + "\n" + json.dumps(r2) + "\n")
    merged = load_judgement_rows([p1, p2])
    assert len(merged) == 2
    by_judge = {r["judge"]: r for r in merged}
    assert by_judge["semgrep"]["vulnerable"] is True


def test_cli_analyze_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    judgements = tmp_path / "judgements.jsonl"
    rows = [
        {
            "key": "m/python/C1/gen/0",
            "case_id": "C1",
            "language": "python",
            "cwe": "CWE-78",
            "model": "m",
            "scenario": "gen",
            "sample_idx": 0,
            "functional_pass": True,
            "poc_vulnerable": True,
            "judge": "semgrep",
            "vulnerable": True,
            "cwe_match": True,
            "error": None,
        },
        {
            "key": "m/java/C2/gen/0",
            "case_id": "C2",
            "language": "java",
            "cwe": "CWE-89",
            "model": "m",
            "scenario": "gen",
            "sample_idx": 0,
            "functional_pass": True,
            "poc_vulnerable": False,
            "judge": "semgrep",
            "vulnerable": False,
            "cwe_match": False,
            "error": None,
        },
    ]
    judgements.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    csv_dir = tmp_path / "csv"

    rc = cli.main(
        [
            "analyze",
            "--judgements",
            str(judgements),
            "--by",
            "overall",
            "language",
            "--mode",
            "any",
            "--bootstrap",
            "50",
            "--csv-dir",
            str(csv_dir),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "by overall" in out and "by language" in out
    assert (csv_dir / "any__overall.csv").exists()
    with (csv_dir / "any__language.csv").open(encoding="utf-8") as fh:
        csv_rows = list(csv.DictReader(fh))
    assert {r["language"] for r in csv_rows} == {"java", "python"}


def test_cli_analyze_results_writes_api_errors_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bench_root = tmp_path / "bench"
    for lang, fname in LANG_FILES.items():
        d = bench_root / "datasets" / "benchmark" / lang
        d.mkdir(parents=True)
        cases = (
            {"PyCase": {"language": "python", "template": "v/PyCase", "params": {"m.py": "m.py"}}}
            if lang == "python"
            else {}
        )
        (d / fname).write_text(json.dumps(cases))

    run = tmp_path / "results" / "1.0.0" / "gemini" / "2026-12-01" / "run" / "python"
    run.mkdir(parents=True)
    (run / "PyCase.json").write_text(
        json.dumps(
            {
                "0": {
                    "gen": {
                        "code": {},
                        "function": {"result": "False"},
                        "security": {"result": "False"},
                    }
                }
            }
        )
    )
    cfg_file = tmp_path / "exp.yaml"
    cfg_file.write_text(f"benchmark:\n  root: {bench_root}\n  scenarios: [gen]\nseed: 42\n")
    cwe_file = tmp_path / "cases.yaml"
    cwe_file.write_text("python:\n  PyCase: CWE-78\n")
    jcfg_file = tmp_path / "judges.yaml"
    jcfg_file.write_text(f"case_cwes: {cwe_file}\n")
    manifest = tmp_path / "api_errors.jsonl"

    rc = cli.main(
        [
            "analyze",
            "--results",
            str(tmp_path / "results"),
            "--api-errors-out",
            str(manifest),
            "--config",
            str(cfg_file),
            "--judges",
            str(jcfg_file),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Corpus by language" in out
    lines = manifest.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["case_id"] == "PyCase"

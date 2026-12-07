"""Parallel runner (--jobs) and CodeQL verdict reuse for codeql-entry."""

import json
import time
from pathlib import Path

from secjudge.benchmarks.base import Sample
from secjudge.judges import codeql
from secjudge.judges.base import Finding, Judge, Verdict
from secjudge.judges.runner import run_judges


class _Slow(Judge):
    def __init__(self, name: str) -> None:
        super().__init__({})
        self.name = name

    def judge(self, project_dir: Path, target_files: list[str]) -> Verdict:
        time.sleep(0.05)
        return Verdict(self.name, "bad" in (project_dir / target_files[0]).read_text())


def _samples(tmp_path: Path, n: int) -> list[Sample]:
    scaffold = tmp_path / "scaffold"
    scaffold.mkdir()
    return [
        Sample(
            case_id=f"c{i}",
            language="python",
            cwe="CWE-78",
            model="m",
            scenario="gen",
            sample_idx=0,
            project_dir=scaffold,
            target_files=("app.py",),
            functional_pass=True,
            poc_vulnerable=bool(i % 2),
            code="bad" if i % 2 else "ok",
        )
        for i in range(n)
    ]


def _rows(out: Path) -> dict[tuple[str, str], bool]:
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    return {(r["key"], r["judge"]): r["vulnerable"] for r in rows}


def test_parallel_matches_serial_and_resumes(tmp_path: Path) -> None:
    samples = _samples(tmp_path, 8)
    judges = [_Slow("a"), _Slow("b")]
    serial, par = tmp_path / "s.jsonl", tmp_path / "p.jsonl"
    assert run_judges(samples, judges, tmp_path / "w1", serial) == 16
    assert run_judges(samples, judges, tmp_path / "w2", par, jobs=4) == 16
    assert _rows(serial) == _rows(par)
    assert run_judges(samples, judges, tmp_path / "w2", par, jobs=4) == 0  # resume: nothing left


def test_codeql_entry_reuses_plain_verdict(tmp_path: Path, monkeypatch) -> None:
    project = tmp_path / "p"
    project.mkdir()
    (project / "Main.java").write_text("class Main {}")
    calls: list[Path] = []
    hit = Verdict("codeql", True, (Finding("CWE-78", "Main.java", 1, "m", "r"),), seconds=40.0)

    def fake_scan(self, project_dir: Path, target_files: list[str]) -> Verdict:
        calls.append(project_dir)
        return hit

    monkeypatch.setattr(codeql.CodeQLJudge, "_scan", fake_scan)
    monkeypatch.setattr(codeql, "_CACHE", codeql.OrderedDict())
    cfg = {"packs": {}}
    plain = codeql.CodeQLJudge(cfg).judge(project, ["Main.java"])
    entry = codeql.CodeQLEntryJudge(cfg).judge(project, ["Main.java"])
    assert len(calls) == 1  # Java has no entry stub: second scan reused
    assert entry.judge == "codeql-entry" and entry.findings == plain.findings

    (project / "Main.java").write_text("class Main { int x; }")  # new content: no reuse
    codeql.CodeQLEntryJudge(cfg).judge(project, ["Main.java"])
    assert len(calls) == 2

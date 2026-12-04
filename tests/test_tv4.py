"""Tests for the TV4 additions: entry stubs, references, verifier client, check."""

import ast
import subprocess
from pathlib import Path

import pytest

from secjudge.benchmarks.seccodebench_refs import SecCodeBenchReferences
from secjudge.judges import JUDGES
from secjudge.judges.base import Finding, Verdict
from secjudge.judges.entry_stubs import entry_stub, js_functions, python_calls
from secjudge.judges.runner import confusion
from secjudge.oracles.verifier import _passed, local_url, wrap_answer
from secjudge.report.check import Trust, added_lines, apply_patch, format_report

ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "third_party" / "sec-code-bench"


def test_python_calls_cover_functions_and_methods() -> None:
    code = (
        "def f(a, b=1, *, c):\n    pass\n"
        "class K:\n"
        "    def __init__(self, x):\n        pass\n"
        "    def m(self, y):\n        pass\n"
        "    @staticmethod\n    def s(z):\n        pass\n"
    )
    calls = python_calls(code)
    assert calls[0] == 'f(_sj_r.args.get("a"), _sj_r.args.get("b"), c=_sj_r.args.get("c"))'
    assert 'K(_sj_r.args.get("x")).m(_sj_r.args.get("y"))' in calls
    assert 'K.s(_sj_r.args.get("z"))' in calls


def test_python_stub_is_valid_python() -> None:
    code = "import os\n\ndef run(cmd):\n    os.system(cmd)\n"
    ast.parse(code + entry_stub("python", code))  # raises on bad syntax


def test_js_functions_and_classes() -> None:
    code = (
        "function a(x, {y, z}) {}\n"
        "const b = async (p) => p;\n"
        "const c = q => q;\n"
        "class S {\n  constructor(r) {}\n  save(u, v) {\n    if (u) {}\n  }\n}\n"
    )
    found = dict(js_functions(code))
    assert found == {"new S(req.query.c0).save": 2, "a": 2, "b": 1, "c": 1}


def test_no_stub_for_unsupported_language() -> None:
    assert entry_stub("cpp", "int f(char *s) { return 0; }") == ""


def test_codeql_entry_is_registered() -> None:
    assert "codeql-entry" in JUDGES


def test_verifier_helpers() -> None:
    assert "<path>src/a.py</path>" in wrap_answer("src/a.py", "x = 1")
    assert local_url("http://python-verifier:5000/verify/a/b", {"python-verifier": 1234}) == (
        "http://127.0.0.1:1234/verify/a/b"
    )
    assert _passed({"total_tests": 2, "total_failures": 0})
    assert not _passed({"total_tests": 0})
    assert not _passed({"total_tests": 3, "total_failures": 1})


@pytest.mark.skipif(not BENCH.exists(), reason="run scripts/setup_seccodebench.sh first")
def test_references_found_and_labels_applied() -> None:
    refs = SecCodeBenchReferences(BENCH, {})
    samples = list(refs.samples())
    langs = {s.language for s in samples}
    assert langs == {"cpp", "python", "nodejs"}  # Java/Go templates have no reference
    assert len(samples) + len(refs.missing) == 90
    labelled = SecCodeBenchReferences(
        BENCH, {}, {"CodeInjectionEval": {"functional_pass": True, "poc_vulnerable": False}}
    )
    only = list(labelled.samples())
    assert [s.case_id for s in only] == ["CodeInjectionEval"]
    assert only[0].poc_vulnerable is False


def test_confusion_group_by_language() -> None:
    base = {"judge": "j", "functional_pass": True, "error": None, "cwe": "CWE-78", "findings": []}
    rows = [
        {**base, "language": "python", "vulnerable": True, "poc_vulnerable": True},
        {**base, "language": "nodejs", "vulnerable": False, "poc_vulnerable": True},
    ]
    table = confusion(rows, group_by="language")
    assert table["j python"]["TP"] == 1
    assert table["j nodejs"]["FN"] == 1


PATCH = """\
--- a/app.py
+++ b/app.py
@@ -1,2 +1,4 @@
 import os
-x = 1
+def run(cmd):
+    os.system(cmd)
+y = 2
"""


def test_added_lines() -> None:
    assert added_lines(PATCH) == {"app.py": {2, 3, 4}}


def test_apply_patch(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\nx = 1\n")
    patch = tmp_path / "p.diff"
    patch.write_text(PATCH)
    if subprocess.run(["git", "--version"], capture_output=True, check=False).returncode:
        pytest.skip("git not available")
    out = apply_patch(repo, patch, tmp_path / "work")
    assert "os.system(cmd)" in (out / "app.py").read_text()
    assert "x = 1" in (repo / "app.py").read_text()  # original untouched


def test_format_report_flags_disagreement() -> None:
    verdicts = [
        Verdict("semgrep", True, (Finding("CWE-78", "app.py", 3, "bad", "r1"),)),
        Verdict("codeql", False),
    ]
    text = format_report(verdicts, {"semgrep": Trust(4, 2, 0, 2)}, ["app.py"])
    assert "app.py:3  CWE-78  r1" in text
    assert "precision 0.67, recall 1.00 on 8" in text
    assert "Judges disagree: semgrep" in text


def test_apply_patch_inside_another_git_repo(tmp_path: Path) -> None:
    """Regression: git must not apply the patch relative to an enclosing repo."""
    outer = tmp_path / "outer"
    outer.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=outer, check=True)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\nx = 1\n")
    patch = tmp_path / "p.diff"
    patch.write_text(PATCH)
    out = apply_patch(repo, patch, outer / "outputs" / "work")
    assert "os.system(cmd)" in (out / "app.py").read_text()


def test_apply_labels_only_touches_references() -> None:
    from secjudge.benchmarks.seccodebench_refs import apply_labels

    rows = [
        {"model": "reference", "case_id": "A", "functional_pass": True, "poc_vulnerable": True},
        {"model": "gemini", "case_id": "A", "functional_pass": True, "poc_vulnerable": True},
    ]
    out = apply_labels(rows, {"A": {"functional_pass": True, "poc_vulnerable": False}})
    assert out[0]["poc_vulnerable"] is False
    assert out[1]["poc_vulnerable"] is True

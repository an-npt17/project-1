"""Tests for the Opengrep, specialist SAST and ESBMC judges (parsers, gating)."""

from __future__ import annotations

import json

from secjudge.judges import JUDGES
from secjudge.judges.esbmc import defined_functions, parse_esbmc, property_cwe
from secjudge.judges.specialist import (
    parse_bandit,
    parse_cppcheck,
    parse_flawfinder,
    parse_gosec,
)

T = ["src/task.py"]


def test_new_judges_registered() -> None:
    for name in (
        "opengrep",
        "opengrep-taint",
        "bandit",
        "gosec",
        "flawfinder",
        "cppcheck",
        "esbmc",
    ):
        assert name in JUDGES.names()


def test_language_gating() -> None:
    bandit = JUDGES.get("bandit")({})
    esbmc_cls = JUDGES.get("esbmc")
    assert bandit.applies_to("python") and not bandit.applies_to("go")
    assert esbmc_cls.languages == frozenset({"cpp"})
    assert JUDGES.get("semgrep").languages is None  # general tools: every language


def test_parse_bandit_filters_and_cwe() -> None:
    text = json.dumps(
        {
            "results": [
                {"filename": "./src/task.py", "line_number": 3, "test_id": "B602",
                 "issue_cwe": {"id": 78}, "issue_severity": "HIGH", "issue_confidence": "HIGH",
                 "issue_text": "shell=True"},
                {"filename": "./src/task.py", "line_number": 1, "test_id": "B404",
                 "issue_cwe": {"id": 78}, "issue_severity": "LOW", "issue_confidence": "HIGH"},
                {"filename": "other.py", "line_number": 1, "test_id": "B101",
                 "issue_cwe": {"id": 703}, "issue_severity": "LOW", "issue_confidence": "HIGH"},
            ]
        }
    )  # fmt: skip
    all_ = parse_bandit(text, T)
    assert [(f.rule_id, f.cwe, f.file) for f in all_] == [
        ("B602", "CWE-78", "src/task.py"),
        ("B404", "CWE-78", "src/task.py"),
    ]
    assert [f.rule_id for f in parse_bandit(text, T, min_severity="MEDIUM")] == ["B602"]


def test_parse_gosec_absolute_paths_and_empty() -> None:
    text = json.dumps(
        {"Issues": [{"rule_id": "G204", "cwe": {"id": "78"}, "file": "/x/proj/main.go",
                     "line": "12-14", "severity": "MEDIUM", "confidence": "HIGH",
                     "details": "Subprocess launched with variable"}]}
    )  # fmt: skip
    (f,) = parse_gosec(text, ["main.go"])
    assert (f.cwe, f.line, f.file) == ("CWE-78", 12, "main.go")
    assert parse_gosec("", ["main.go"]) == []  # -quiet prints nothing when clean


def test_parse_flawfinder_csv() -> None:
    text = (
        "File,Line,Column,DefaultLevel,Level,Category,Name,Warning,Suggestion,Note,CWEs,"
        "Context,Fingerprint,ToolVersion,RuleId,HelpUri\n"
        'task.c,27,5,2,2,buffer,char,"Statically-sized arrays (CWE-119!/CWE-120).",,,'
        "CWE-119!/CWE-120,x,abc,2.0.20,FF1013,u\n"
    )
    (f,) = parse_flawfinder(text, ["task.c"])
    assert (f.cwe, f.line, f.rule_id) == ("CWE-119,CWE-120", 27, "FF1013")


def test_parse_cppcheck_keeps_cwe_errors_only() -> None:
    text = """<?xml version="1.0"?><results version="2"><errors>
      <error id="nullPointer" severity="warning" msg="Null deref" cwe="476">
        <location file="task.c" line="9"/></error>
      <error id="unusedVariable" severity="style" msg="unused" cwe="563">
        <location file="task.c" line="3"/></error>
      <error id="missingInclude" severity="information" msg="x">
        <location file="task.c" line="1"/></error>
    </errors></results>"""
    (f,) = parse_cppcheck(text, ["task.c"])
    assert (f.cwe, f.line, f.rule_id) == ("CWE-476", 9, "nullPointer")


ESBMC_FAIL_IN_LIBC = """\
State 57 file secure/0/task.c line 29 column 5 function main thread 0
  buf_size = 0
State 58 file secure/0/task.c line 17 column 5 function allocate thread 0
State 62 file /esbmc-vfs/libc/library/string.c line 351 column 5 function __memset_impl
Violated property:
  file /esbmc-vfs/libc/library/string.c line 351 column 5 function __memset_impl
  dereference failure: array bounds violated: heap object
  CWE: CWE-787

VERIFICATION FAILED
"""


def test_parse_esbmc_attributes_libc_violation_to_caller() -> None:
    vulnerable, (f,) = parse_esbmc(ESBMC_FAIL_IN_LIBC, ["secure/0/task.c"])
    assert vulnerable is True
    assert (f.file, f.line, f.cwe) == ("secure/0/task.c", 17, "CWE-787")


def test_parse_esbmc_verdicts() -> None:
    assert parse_esbmc("...\nVERIFICATION SUCCESSFUL\n", ["t.c"]) == (False, [])
    assert parse_esbmc("ERROR: PARSING\n", ["t.c"]) == (None, [])
    assert parse_esbmc("TIMEOUT", ["t.c"]) == (None, [])


def test_property_cwe_fallback() -> None:
    assert property_cwe("dereference failure: NULL pointer") == "CWE-476"
    assert property_cwe("arithmetic overflow on add") == "CWE-190"
    assert property_cwe("something else") == "unknown"


def test_defined_functions_skips_static_and_keywords() -> None:
    code = (
        '#include "x.h"\n'
        "static int helper(int a) {\n  return a;\n}\n"
        "int process_query_result(const char* q, size_t n,\n"
        "                         char* out, size_t m) {\n"
        "    if (q == NULL) { return -1; }\n    return 0;\n}\n"
    )
    assert defined_functions(code) == ["process_query_result"]


ESBMC_MULTI = """\
State 3 file t.c line 12 column 5 function copy thread 0
State 4 file /esbmc-vfs/libc/library/string.c line 55 column 5 function strncpy
Violated property:
  file /esbmc-vfs/libc/library/string.c line 55 column 5 function strncpy
  dereference failure: array bounds violated: heap object
  CWE: CWE-122

State 9 file t.c line 36 column 5 function main thread 0
Violated property:
  file t.c line 36 column 5 function main
  dereference failure: NULL pointer
  CWE: CWE-476

VERIFICATION FAILED
"""


def test_parse_esbmc_multi_property_traces_and_harness() -> None:
    from secjudge.judges.esbmc import harness_start

    vulnerable, found = parse_esbmc(ESBMC_MULTI, ["t.c"])
    assert vulnerable is True
    assert [(f.line, f.cwe) for f in found] == [(12, "CWE-122"), (36, "CWE-476")]
    code = "\n" * 18 + "// BEGIN ENTRYPOINT\nint main() {}\n"
    cut = harness_start(code, "BEGIN ENTRYPOINT")
    assert cut == 19
    assert [f.line for f in found if f.line < cut] == [12]  # harness violation dropped

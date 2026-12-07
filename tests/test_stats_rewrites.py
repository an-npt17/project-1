"""Stats (McNemar, Wilson, self-preference, flips) and the fixed RQ3 renamer."""

import pytest

from secjudge.analysis.rewrites import leftover_names, rewrite_code
from secjudge.analysis.stats import (
    flip_stats,
    mcnemar_exact,
    paired_compare,
    self_preference,
    wilson,
)


def _row(key, judge, pred, truth, model="m1", case="c1", err=None):
    return {
        "key": key, "judge": judge, "model": model, "case_id": case,
        "functional_pass": True, "poc_vulnerable": truth,
        "vulnerable": pred, "cwe_match": pred, "error": err,
    }  # fmt: skip


def test_mcnemar_and_wilson() -> None:
    assert mcnemar_exact(0, 0) == 1.0
    assert mcnemar_exact(5, 5) == 1.0
    assert mcnemar_exact(10, 0) == pytest.approx(2 / 2**10)
    ci = wilson(5, 10)
    assert ci is not None and ci.low < 0.5 < ci.high
    assert wilson(0, 0) is None


def test_paired_compare_counts_discordant() -> None:
    rows = [_row(f"k{i}", "a", True, True) for i in range(6)]
    rows += [_row(f"k{i}", "b", i < 2, True) for i in range(6)]  # b misses 4
    rows.append(_row("k9", "b", True, True))  # not judged by a: ignored
    (r,) = paired_compare(rows)
    assert (r.n, r.only_a, r.only_b, r.both_right) == (6, 4, 0, 2)


def test_self_preference_own_vs_other() -> None:
    rows = []
    for i in range(10):  # own code: finds all; other code: finds half
        rows.append(_row(f"o{i}", "j", True, True, model="gen-a", case=f"c{i}"))
        rows.append(_row(f"x{i}", "j", i % 2 == 0, True, model="gen-b", case=f"d{i}"))
    (p,) = self_preference(rows, {"j": "gen-a"}, n_boot=200)
    assert p.recall_own == 1.0 and p.recall_other == 0.5
    assert p.recall_diff_ci is not None and p.recall_diff_ci.low > 0


def test_flip_stats() -> None:
    orig = [_row("k1", "j", True, True), _row("k2", "j", False, False), _row("k3", "j", True, True)]
    new = [
        _row("k1", "j", False, True),
        _row("k2", "j", False, False),
        _row("k3", "j", True, True, err="x"),
    ]
    (f,) = flip_stats(orig, new)
    assert (f.n, f.flips, f.vuln_to_safe, f.errors) == (2, 1, 1, 1)
    assert f.acc_orig == 1.0 and f.acc_rewritten == 0.5


@pytest.mark.parametrize(
    ("code", "language"),
    [
        # ternary branch before ':' (was left unrenamed)
        ("int f(int c) { int value = 1; int other = 2; return c ? value : other; }", "cpp"),
        # comment ending in '.' before the declaration (was read as member access)
        ("func f() {\n\t// Get the top element.\n\tret := g()\n\tuse(ret)\n}", "go"),
        # Java: renamed variable as a ternary branch inside a for-each loop
        (
            'void f(List<String> xs, boolean c) { String item = "a"; '
            "for (String s : xs) { use(c ? item : s); } }",
            "java",
        ),
        # call through a variable holding a function
        ("function f() { const fn = (a) => a; return fn(1); }", "nodejs"),
    ],
)
def test_renamer_leaves_no_old_names(code: str, language: str) -> None:
    out = rewrite_code(code, language, "rename_vars")
    assert "local_var_" in out
    assert leftover_names(code, out) == []


def test_renamer_keeps_object_keys_and_templates() -> None:
    code = "function f(x) { const name = x; return { name, id: `${name}`, name2: name }; }"
    out = rewrite_code(code, "nodejs", "rename_vars")
    assert "{ name: local_var_1," in out  # shorthand expanded, key kept
    assert "`${local_var_1}`" in out  # template interpolation renamed
    assert "name2: local_var_1" in out

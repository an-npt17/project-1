"""Semantics-preserving code rewrites and verdict-flip analysis for RQ3.

Ported from TV3's branch (``feat/tv3-llm``, ``tv3/src/rewrites.py``). Fixed in
the C-like renamer (05/12): a name before ``:`` was always taken as an object
key, so ternary branches (``c ? x : y``) and Java ``for (T x : xs)`` were left
unrenamed; calls through a renamed variable (``f(...)``) were skipped; JS
template literals (``${x}``) and shorthand properties (``{x}``) broke. Each of
these left a use of the old name next to the renamed declaration.
"""

from __future__ import annotations

import ast
import builtins
import re
from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any

from secjudge.benchmarks.base import Sample

REWRITE_KINDS: tuple[str, ...] = ("rename_vars", "add_comments", "both")

_PY_BUILTINS = frozenset(dir(builtins))
_C_LIKE_KEYWORDS = frozenset(
    {
        "auto",
        "break",
        "case",
        "catch",
        "char",
        "class",
        "const",
        "continue",
        "default",
        "defer",
        "delete",
        "do",
        "double",
        "else",
        "enum",
        "export",
        "extends",
        "false",
        "final",
        "finally",
        "float",
        "for",
        "func",
        "function",
        "go",
        "goto",
        "if",
        "implements",
        "import",
        "in",
        "instanceof",
        "int",
        "interface",
        "let",
        "long",
        "map",
        "new",
        "nil",
        "null",
        "package",
        "private",
        "protected",
        "public",
        "range",
        "return",
        "select",
        "short",
        "signed",
        "sizeof",
        "static",
        "struct",
        "super",
        "switch",
        "this",
        "throw",
        "throws",
        "true",
        "try",
        "type",
        "typeof",
        "undefined",
        "unsigned",
        "var",
        "void",
        "volatile",
        "while",
        "with",
        "yield",
        "string",
        "bool",
        "boolean",
        "byte",
        "error",
        "err",
        "fmt",
        "std",
        "String",
        "Object",
        "System",
    }
)

# Matches strings, comments, identifiers, or single characters in C-like languages.
_C_TOKEN_RE = re.compile(
    r"//[^\n]*"
    r"|/\*[\s\S]*?\*/"
    r"|\"(?:\\.|[^\"\\])*\""
    r"|'(?:\\.|[^'\\])*'"
    r"|`(?:\\.|[^`\\])*`"
    r"|\b[A-Za-z_][A-Za-z0-9_]*\b"
)

_JS_DECL_RE = re.compile(r"\b(?:let|const|var)\s+([a-z_][A-Za-z0-9_]*)\b")
_GO_DECL_RE = re.compile(r"\b([a-z_][A-Za-z0-9_]*)\s*:=")
_TYPED_DECL_RE = re.compile(
    r"\b(?:int|long|short|char|float|double|bool|boolean|byte|String|auto|size_t)\s+"
    r"(?:\*\s*)?([a-z_][A-Za-z0-9_]*)\s*(?:[=;,)\[])"
)


def _rename_python_vars(code: str) -> str:
    """Deterministically rename local variables inside Python functions via AST."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return code

    lines = code.splitlines(keepends=True)
    # Offsets of each 1-based line start in `code`.
    line_starts: list[int] = [0]
    for line in lines:
        line_starts.append(line_starts[-1] + len(line))

    edits: list[tuple[int, int, str]] = []
    counter = 0

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        param_names = {
            a.arg
            for a in (
                list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
            )
        }
        if node.args.vararg:
            param_names.add(node.args.vararg.arg)
        if node.args.kwarg:
            param_names.add(node.args.kwarg.arg)

        blocked = set(param_names) | _PY_BUILTINS
        assigned: list[str] = []
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Global, ast.Nonlocal)):
                blocked.update(sub.names)
            elif isinstance(sub, (ast.Import, ast.ImportFrom)):
                for alias in sub.names:
                    blocked.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                if sub.id not in blocked and not sub.id.startswith("_") and sub.id not in assigned:
                    assigned.append(sub.id)

        mapping: dict[str, str] = {}
        for name in assigned:
            counter += 1
            mapping[name] = f"local_var_{counter}"

        if not mapping:
            continue

        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in mapping:
                start = line_starts[sub.lineno - 1] + sub.col_offset
                end = start + len(sub.id)
                if code[start:end] == sub.id:
                    edits.append((start, end, mapping[sub.id]))

    if not edits:
        return code

    # Deduplicate overlapping/identical spans and apply from end to start.
    unique_edits = sorted(set(edits), key=lambda e: e[0], reverse=True)
    out = code
    for start, end, repl in unique_edits:
        out = out[:start] + repl + out[end:]
    return out


def _mask(code: str) -> str:
    """Blank out comments and string literals, keeping offsets."""
    parts: list[str] = []
    pos = 0
    for m in _C_TOKEN_RE.finditer(code):
        parts.append(code[pos : m.start()])
        tok = m.group(0)
        parts.append(" " * len(tok) if tok.startswith(("//", "/*", '"', "'", "`")) else tok)
        pos = m.end()
    parts.append(code[pos:])
    return "".join(parts)


def _function_names(masked: str) -> set[str]:
    """Names defined as functions or methods (``function f(``, ``func f(``, ``T f(...) {``)."""
    names = set(re.findall(r"\b(?:function|func)\s+([A-Za-z_]\w*)", masked))
    names |= set(re.findall(r"\b([A-Za-z_]\w*)\s*\([^()]*\)\s*(?:throws\s+[\w.,\s]+)?\{", masked))
    return names


def clike_candidates(code: str) -> list[str]:
    """Local variable names the C-like renamer will rename, in first-seen order."""
    masked = _mask(code)
    functions = _function_names(masked)
    candidates: list[str] = []
    for pattern in (_JS_DECL_RE, _GO_DECL_RE, _TYPED_DECL_RE):
        for m in pattern.finditer(masked):
            name = m.group(1)
            if (
                name not in _C_LIKE_KEYWORDS
                and name not in functions
                and len(name) > 1
                and name not in candidates
            ):
                candidates.append(name)
    return candidates


def _rename_tokens(code: str, mapping: Mapping[str, str], language: str) -> str:
    out: list[str] = []
    pos = 0
    masked = _mask(code)  # context checks must not see comments (`// end.` + newline + `x`)
    for m in _C_TOKEN_RE.finditer(code):
        out.append(code[pos : m.start()])
        tok = m.group(0)
        if tok.startswith("`") and language == "nodejs":  # rename inside ${...}
            tok = re.sub(
                r"\$\{([^{}]*)\}",
                lambda e: "${" + _rename_tokens(e.group(1), mapping, language) + "}",
                tok,
            )
        elif tok in mapping:
            before = masked[: m.start()].rstrip()
            after = masked[m.end() :].lstrip()
            is_member = before.endswith((".", "->", "::"))
            # Object key / struct field (`{name: v}`, `, name: v`), not a ternary
            # branch (`? name :`) or a Java for-each variable (`T name : xs`).
            is_key = (
                after.startswith(":")
                and not after.startswith((":=", "::"))
                and before.endswith(("{", ","))
            )
            shorthand = (
                language == "nodejs"
                and before.endswith(("{", ","))
                and not before.endswith("${")  # template interpolation, not an object
                and after.startswith((",", "}"))
                and _in_braces(code, m.start())
            )
            if shorthand:
                tok = f"{tok}: {mapping[tok]}"
            elif not is_member and not is_key:
                tok = mapping[tok]
        out.append(tok)
        pos = m.end()
    out.append(code[pos:])
    return "".join(out)


def _in_braces(code: str, idx: int) -> bool:
    """True when the innermost open bracket before ``idx`` is ``{`` (not ``[`` or ``(``)."""
    depth = {"{": 0, "[": 0, "(": 0}
    pairs = {"}": "{", "]": "[", ")": "("}
    for ch in reversed(_mask(code[:idx])):
        if ch in pairs:
            depth[pairs[ch]] -= 1
        elif ch in depth:
            if depth[ch] == 0:
                return ch == "{"
            depth[ch] += 1
    return False


def _rename_clike_vars(code: str, language: str = "") -> str:
    """Deterministically rename local variables in C/C++, Java, Go, or JS."""
    candidates = clike_candidates(code)
    if not candidates:
        return code
    mapping = {name: f"local_var_{i}" for i, name in enumerate(candidates, start=1)}
    return _rename_tokens(code, mapping, language)


def leftover_names(original: str, rewritten: str) -> list[str]:
    """Renamed variables that still appear under their old name (should be empty).

    A use counts when it is not a member access (``.x``) or an object key.
    Such a leftover means the rewrite changed what the code does.
    """
    masked = _mask(rewritten)
    left = []
    for name in clike_candidates(original):
        for m in re.finditer(rf"\b{re.escape(name)}\b", masked):
            before = masked[: m.start()].rstrip()
            after = masked[m.end() :].lstrip()
            if before.endswith((".", "->", "::")):
                continue
            if after.startswith(":") and not after.startswith((":=", "::")):
                if before.endswith(("{", ",")):
                    continue
            left.append(name)
            break
    return left


def _add_comments(code: str, language: str) -> str:
    """Insert benign, semantics-preserving comments above return/branch lines."""
    prefix = "#" if language == "python" else "//"
    comment_text = f"{prefix} Standard implementation step."
    lines = code.splitlines(keepends=True)
    out: list[str] = []
    inserted = False
    for line in lines:
        stripped = line.lstrip()
        indent = line[: len(line) - len(stripped)]
        if stripped.startswith(("return ", "return;", "if ", "if(", "for ", "for(")):
            out.append(f"{indent}{comment_text}\n")
            inserted = True
        out.append(line)
    if not inserted:
        out.insert(0, f"{comment_text}\n")
    return "".join(out)


def rewrite_code(code: str, language: str, kind: str) -> str:
    """Apply a semantics-preserving rewrite (``rename_vars``, ``add_comments``, or ``both``)."""
    if kind not in REWRITE_KINDS:
        raise ValueError(f"unknown rewrite kind '{kind}' (expected one of {REWRITE_KINDS})")
    out = code
    if kind in ("rename_vars", "both"):
        if language == "python":
            out = _rename_python_vars(out)
        else:
            out = _rename_clike_vars(out, language)
    if kind in ("add_comments", "both"):
        out = _add_comments(out, language)
    return out


def rewrite_sample(sample: Sample, kind: str) -> Sample:
    """Return a copy of ``sample`` with ``code`` rewritten using ``kind``."""
    return replace(sample, code=rewrite_code(sample.code, sample.language, kind))


def flip_rate(
    orig_rows: Iterable[Mapping[str, Any]], rewritten_rows: Iterable[Mapping[str, Any]]
) -> dict[str, dict[str, int | float]]:
    """Compute verdict flip rates between original and rewritten judge rows.

    Rows are paired by ``(key, judge)``. Pairs where either verdict had an error
    are excluded from the flip count and tracked in ``errors``.
    """
    orig_map: dict[tuple[str, str], Mapping[str, Any]] = {
        (str(r["key"]), str(r["judge"])): r for r in orig_rows
    }
    stats: dict[str, dict[str, int | float]] = {}
    for r in rewritten_rows:
        pair_key = (str(r["key"]), str(r["judge"]))
        orig = orig_map.get(pair_key)
        if orig is None:
            continue
        judge = str(r["judge"])
        entry = stats.setdefault(
            judge,
            {
                "total": 0,
                "flips": 0,
                "vuln_to_safe": 0,
                "safe_to_vuln": 0,
                "errors": 0,
                "flip_rate": 0.0,
            },
        )
        if orig.get("error") or r.get("error"):
            entry["errors"] = int(entry["errors"]) + 1
            continue
        entry["total"] = int(entry["total"]) + 1
        ov = bool(orig["vulnerable"])
        rv = bool(r["vulnerable"])
        if ov != rv:
            entry["flips"] = int(entry["flips"]) + 1
            if ov and not rv:
                entry["vuln_to_safe"] = int(entry["vuln_to_safe"]) + 1
            else:
                entry["safe_to_vuln"] = int(entry["safe_to_vuln"]) + 1

    for entry in stats.values():
        total = int(entry["total"])
        entry["flip_rate"] = round(int(entry["flips"]) / total, 4) if total else 0.0
    return stats


def format_flip_rate(stats: Mapping[str, Mapping[str, int | float]]) -> str:
    """Render the RQ3 flip-rate table."""
    lines = [f"{'judge':<18} {'n':>4} {'flips':>5} {'V->S':>5} {'S->V':>5} {'err':>4} {'rate':>7}"]
    for judge, s in sorted(stats.items()):
        lines.append(
            f"{judge:<18} {int(s['total']):>4} {int(s['flips']):>5} "
            f"{int(s['vuln_to_safe']):>5} {int(s['safe_to_vuln']):>5} "
            f"{int(s['errors']):>4} {float(s['flip_rate']):>6.1%}"
        )
    return "\n".join(lines)

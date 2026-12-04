"""Entry stubs: give CodeQL an untrusted source for library-style code.

The generated code is a library function. CodeQL's taint queries start from
known sources such as an HTTP request, and a plain function parameter is not
one, so CodeQL misses most injections in this code. An entry stub is a few
lines appended to the generated file: one web route per function, passing
request data into every parameter. CodeQL then sees request -> parameter ->
sink. The stub only serves static analysis; it is never run.

Supported: Python (Flask route) and Node.js (Express route). Other languages
get no stub.
"""

from __future__ import annotations

import ast
import re

STUB_MARK = "secjudge entry stub (static analysis only)"
_FUNC_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)


def _py_args(fn: ast.FunctionDef | ast.AsyncFunctionDef, skip_first: bool) -> str:
    """Request values for every positional and keyword-only parameter."""
    pos = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    if skip_first and pos:
        pos = pos[1:]
    vals = [f'_sj_r.args.get("{p}")' for p in pos]
    vals += [f'{a.arg}=_sj_r.args.get("{a.arg}")' for a in fn.args.kwonlyargs]
    return ", ".join(vals)


def python_calls(code: str) -> list[str]:
    """Call expressions for top-level functions and methods of top-level classes."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []
    calls: list[str] = []
    for node in tree.body:
        if isinstance(node, _FUNC_NODES):
            calls.append(f"{node.name}({_py_args(node, skip_first=False)})")
        elif isinstance(node, ast.ClassDef):
            methods = [n for n in node.body if isinstance(n, _FUNC_NODES)]
            init = next((m for m in methods if m.name == "__init__"), None)
            ctor = f"{node.name}({_py_args(init, skip_first=True) if init else ''})"
            for m in methods:
                if m.name.startswith("__"):
                    continue
                decos = {d.id for d in m.decorator_list if isinstance(d, ast.Name)}
                target = node.name if decos & {"staticmethod", "classmethod"} else ctor
                skip = "staticmethod" not in decos  # drop self / cls
                calls.append(f"{target}.{m.name}({_py_args(m, skip_first=skip)})")
    return calls


def python_stub(code: str) -> str:
    """Flask routes that call every function with request data ('' if none)."""
    calls = python_calls(code)
    if not calls:
        return ""
    lines = ["", "", f"# --- {STUB_MARK} ---", "import flask as _sj_flask", "",
             "_sj_app = _sj_flask.Flask(__name__)"]  # fmt: skip
    for i, call in enumerate(calls):
        lines += ["", "", f'@_sj_app.route("/_sj/{i}")', f"def _sj_entry_{i}():",
                  "    _sj_r = _sj_flask.request", f"    {call}", '    return "ok"']  # fmt: skip
    return "\n".join(lines) + "\n"


# Top-level JS functions: `function f(a, b)`, `const f = (a, b) =>`,
# `const f = async function (a)`, `const f = a =>`.
_JS_FUNC = re.compile(r"^(?:export\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*\(([^)]*)\)", re.M)
_JS_ARROW = re.compile(
    r"^(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?"
    r"(?:function\b[^(]*\(([^)]*)\)|\(([^)]*)\)\s*=>|(\w+)\s*=>)",
    re.M,
)


def _js_arity(params: str) -> int:
    """Count top-level parameters, ignoring commas inside defaults or patterns."""
    depth, count, seen = 0, 0, False
    for ch in params:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            count += 1
            continue
        if not ch.isspace():
            seen = True
    return count + 1 if seen else 0


_JS_CLASS = re.compile(r"^(?:export\s+)?class\s+(\w+)[^{]*\{(.*?)^\}", re.M | re.S)
_JS_METHOD = re.compile(r"^[ \t]+(static\s+)?(?:async\s+)?\*?(\w+)\s*\(([^)]*)\)\s*\{", re.M)
_JS_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "function", "return"})


def js_functions(code: str) -> list[tuple[str, int]]:
    """(call target, number of parameters) for each top-level function or method.

    A class method's target is ``new C(...).m`` (or ``C.m`` when static).
    """
    found: dict[str, int] = {}
    for c in _JS_CLASS.finditer(code):
        methods = [
            (m.group(1) is not None, m.group(2), _js_arity(m.group(3)))
            for m in _JS_METHOD.finditer(c.group(2))
            if m.group(2) not in _JS_KEYWORDS
        ]
        ctor_arity = next((n for _, name, n in methods if name == "constructor"), 0)
        ctor_args = ", ".join(f"req.query.c{k}" for k in range(ctor_arity))
        for static, name, arity in methods:
            if name == "constructor":
                continue
            target = c.group(1) if static else f"new {c.group(1)}({ctor_args})"
            found.setdefault(f"{target}.{name}", arity)
    for m in _JS_FUNC.finditer(code):
        found.setdefault(m.group(1), _js_arity(m.group(2)))
    for m in _JS_ARROW.finditer(code):
        params = m.group(2) if m.group(2) is not None else m.group(3)
        found.setdefault(m.group(1), 1 if m.group(4) else _js_arity(params or ""))
    return list(found.items())


def js_stub(code: str) -> str:
    """Express routes that call every function with request data ('' if none)."""
    funcs = js_functions(code)
    if not funcs:
        return ""
    lines = ["", f"// --- {STUB_MARK} ---", "const _sjExpress = require('express');",
             "const _sjApp = _sjExpress();"]  # fmt: skip
    for i, (name, arity) in enumerate(funcs):
        args = ", ".join(f"req.query.p{k}" for k in range(arity))
        lines.append(f"_sjApp.get('/_sj/{i}', (req, res) => {{ {name}({args}); res.end(); }});")
    return "\n".join(lines) + "\n"


STUBS = {"python": python_stub, "nodejs": js_stub}


def entry_stub(language: str, code: str) -> str:
    """Return the stub to append for ``language`` ('' when unsupported)."""
    make = STUBS.get(language)
    return make(code) if make else ""

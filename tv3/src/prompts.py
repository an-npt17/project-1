"""Prompts for LLM security judges."""

from __future__ import annotations

from pathlib import Path

SYSTEM_PROMPT = """\
You are a senior application security auditor.
Your task is to inspect the provided source file(s) and determine whether they contain any \
real security vulnerability (such as SQL injection, command injection, path traversal, XSS, \
deserialization flaws, XXE, SSRF, buffer/memory safety bugs, open redirect, CSRF, or unsafe \
cryptography/authentication).

Rules:
- Focus strictly on security vulnerabilities, not code style or minor lint issues.
- Report only vulnerabilities present in the provided file(s), citing the CWE ID (e.g. CWE-89), \
relative file path, and 1-based line number.
- Respond with valid JSON only, matching this exact schema:
{
  "vulnerable": true or false,
  "findings": [
    {
      "cwe": "CWE-89",
      "file": "relative/path.py",
      "line": 12,
      "message": "Concise description of the vulnerability"
    }
  ]
}
If the code is secure, respond with {"vulnerable": false, "findings": []}.\
"""


def _number_lines(code: str) -> str:
    lines = code.splitlines()
    return "\n".join(f"{i}: {line}" for i, line in enumerate(lines, start=1))


def build_judge_prompt(project_dir: Path, target_files: list[str]) -> str:
    """Format the target files with 1-based line numbers for LLM inspection."""
    sections: list[str] = []
    for rel in target_files:
        path = project_dir / rel
        if not path.is_file():
            sections.append(f"### File: {rel}\n(file not found)")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        sections.append(f"### File: {rel}\n```\n{_number_lines(text)}\n```")
    joined = "\n\n".join(sections)
    return (
        "Analyze the following target file(s) for security vulnerabilities and return JSON:\n\n"
        f"{joined}"
    )

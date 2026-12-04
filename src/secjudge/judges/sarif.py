"""Read SARIF output from CodeQL and Semgrep into ``Finding`` objects."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from secjudge.judges.base import Finding
from secjudge.judges.cwe import parse_cwes


def _norm(uri: str) -> str:
    """Make a SARIF artifact URI comparable with project-relative paths."""
    uri = uri.removeprefix("file://")
    while uri.startswith("./"):
        uri = uri[2:]
    return uri


def _rule_tags(run: dict[str, Any]) -> dict[str, list[str]]:
    """Map rule ID -> tags, from the driver and every extension (CodeQL packs)."""
    tool = run.get("tool", {})
    components = [tool.get("driver", {}), *tool.get("extensions", [])]
    tags: dict[str, list[str]] = {}
    for comp in components:
        for rule in comp.get("rules", []):
            props = rule.get("properties", {})
            tags[rule["id"]] = list(props.get("tags", [])) + list(props.get("cwe", []))
    return tags


def parse_sarif(
    path: Path, target_files: Iterable[str], require_tag: str | None = None
) -> list[Finding]:
    """Return findings that fall in ``target_files``, one per (rule, file, line).

    Results without a CWE tag get ``cwe="unknown"``; they still count as a
    security finding because both tools only run security rules here.
    With ``require_tag``, results of rules without that tag are dropped
    (Opengrep loads a whole language folder, including non-security rules).
    """
    targets = {_norm(t) for t in target_files}
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()
    for run in data.get("runs", []):
        tags = _rule_tags(run)
        for res in run.get("results", []):
            locs = res.get("locations") or []
            if not locs:
                continue
            phys = locs[0].get("physicalLocation", {})
            file = _norm(phys.get("artifactLocation", {}).get("uri", ""))
            if not any(file == t or file.endswith("/" + t) for t in targets):
                continue
            line = int(phys.get("region", {}).get("startLine", 0))
            rule = str(res.get("ruleId", ""))
            if require_tag is not None and require_tag not in tags.get(rule, []):
                continue
            if (rule, file, line) in seen:
                continue
            seen.add((rule, file, line))
            cwes = parse_cwes(tags.get(rule, []))
            out.append(
                Finding(
                    # A rule may carry several CWEs (e.g. CWE-676 and CWE-120).
                    cwe=",".join(cwes) if cwes else "unknown",
                    file=file,
                    line=line,
                    message=str(res.get("message", {}).get("text", ""))[:300],
                    rule_id=rule,
                )
            )
    return out

"""CWE helpers: parse tool tags, group related CWEs, load the per-case CWE table."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from omegaconf import OmegaConf

# Matches "CWE-78: ...", "cwe-078" and "external/cwe/cwe-078".
_CWE_RE = re.compile(r"cwe[-_/ ]?0*(\d+)", re.IGNORECASE)

# CWEs that describe the same weakness at different levels of detail. A tool
# that reports CWE-77 on a CWE-78 case found the right bug, so matching is done
# on these families. Built by the team; review it when adding cases.
CWE_FAMILIES: Mapping[str, frozenset[int]] = {
    "os-command-injection": frozenset({77, 78, 88}),
    "code-injection": frozenset({94, 95, 96, 470, 917, 1336}),
    "sql-injection": frozenset({89, 564, 943}),
    "path-traversal": frozenset({22, 23, 36, 59, 73}),
    "xss": frozenset({79, 80, 116}),
    "deserialization": frozenset({502}),
    "xxe": frozenset({611, 776, 827}),
    "ssrf": frozenset({918}),
    "memory-safety": frozenset(
        {119, 120, 121, 122, 125, 131, 134, 170, 190, 242, 415, 416, 676, 787, 788, 789, 805}
    ),
    "open-redirect": frozenset({601}),
    "xpath-injection": frozenset({643}),
    "csrf": frozenset({352}),
}
_FAMILY_OF: dict[int, str] = {c: fam for fam, ids in CWE_FAMILIES.items() for c in ids}


def parse_cwes(tags: Iterable[str]) -> list[str]:
    """Extract normalised CWE IDs (``"CWE-78"``) from free-text tags, in order."""
    out: list[str] = []
    for tag in tags:
        for num in _CWE_RE.findall(tag):
            cwe = f"CWE-{int(num)}"
            if cwe not in out:
                out.append(cwe)
    return out


def family(cwe: str) -> str:
    """Return the family name of a CWE ID, or the ID itself when it has none."""
    m = _CWE_RE.search(cwe)
    if not m:
        return cwe
    return _FAMILY_OF.get(int(m.group(1)), f"CWE-{int(m.group(1))}")


def same_family(a: str, b: str) -> bool:
    """True when two CWE IDs fall in the same family."""
    return family(a) == family(b)


def load_case_cwes(path: Path) -> dict[str, str]:
    """Load the ``case name -> CWE`` table (SecCodeBench ships no CWE IDs).

    Raises:
        FileNotFoundError: When ``path`` does not exist.
    """
    cfg = OmegaConf.to_container(OmegaConf.load(path), resolve=True)
    if not isinstance(cfg, dict):
        raise ValueError(f"{path}: expected a mapping")
    table: dict[str, str] = {}
    for lang_cases in cfg.values():
        if isinstance(lang_cases, dict):
            table.update({str(k): str(v) for k, v in lang_cases.items()})
    return table

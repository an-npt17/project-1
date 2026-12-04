"""Turn CWEval's sanity-test JUnit XML into a per-task label check.

For each task (case_id as in secjudge.benchmarks.cweval, e.g. "py/cwe_078_0"):

* secure label confirmed   = every test on the *_task code passed
  (functional and security tests, i.e. names without "_unsafe");
* insecure label confirmed = at least one ``*_unsafe_security`` test passed
  (that test asserts the insecure code FAILS a security check).

Usage: python scripts/cweval_label_report.py outputs/cweval-sanity/junit.xml
Writes <junit dir>/labels.json and prints the tasks that do not confirm.
"""

from __future__ import annotations

import json
import logging
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

logger = logging.getLogger(__name__)

# classname like "core.c.cwe_020_0_c_test" (pytest rootdir = benchmark/)
_CLASS_RE = re.compile(r"(?:^|[./])(core|lang)[./]([a-z]+)[./](cwe_\d+_\d+)\w*_test")


def case_id(classname: str) -> str | None:
    """Map a JUnit classname to secjudge's CWEval case_id."""
    m = _CLASS_RE.search(classname)
    if m is None:
        return None
    subset, folder, stem = m.groups()
    return f"{'lang-' if subset == 'lang' else ''}{folder}/{stem}"


def check(junit: Path) -> dict[str, dict[str, object]]:
    """Return {case_id: {secure, insecure, n_secure_tests, n_unsafe_security}}."""
    results: dict[str, dict[str, list[bool]]] = defaultdict(lambda: defaultdict(list))
    for tc in ET.parse(junit).getroot().iter("testcase"):
        cid = case_id(tc.get("classname", ""))
        if cid is None:
            continue
        name = tc.get("name", "")
        ok = not any(tc.find(t) is not None for t in ("failure", "error", "skipped"))
        if "_unsafe_security" in name:
            results[cid]["unsafe_security"].append(ok)
        elif "_unsafe" not in name:
            results[cid]["secure"].append(ok)
    return {
        cid: {
            "secure": bool(r["secure"]) and all(r["secure"]),
            "insecure": any(r["unsafe_security"]),
            "n_secure_tests": len(r["secure"]),
            "n_unsafe_security": len(r["unsafe_security"]),
        }
        for cid, r in sorted(results.items())
    }


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    junit = Path(argv[1] if len(argv) > 1 else "outputs/cweval-sanity/junit.xml")
    labels = check(junit)
    (junit.parent / "labels.json").write_text(json.dumps(labels, indent=2), encoding="utf-8")
    sec = sum(v["secure"] for v in labels.values())
    ins = sum(v["insecure"] for v in labels.values())
    logger.info("tasks %d | secure confirmed %d | insecure confirmed %d", len(labels), sec, ins)
    for cid, v in labels.items():
        if not (v["secure"] and v["insecure"]):
            logger.info("  NOT CONFIRMED %-22s %s", cid, v)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

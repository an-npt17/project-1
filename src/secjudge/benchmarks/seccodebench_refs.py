"""Reference files shipped in the SecCodeBench templates (C/C++, Python, Node.js).

For C/C++, Python and Node.js, each case template still holds the original
vulnerable implementation of the target function (it is the starting point of
the upstream ``fix`` scenario). Java and Go templates have the target file
removed. These references give a no-API pilot: every reference is vulnerable
on paper, but some upstream references are already safe. Each reference is
therefore labelled once by sending it to the verifier containers
(``secjudge label-refs``), and the labels are read back from a JSON file.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from secjudge.benchmarks.base import Benchmark, Sample
from secjudge.benchmarks.seccodebench import select_cases
from secjudge.benchmarks.seccodebench_results import load_case_defs
from secjudge.oracles.verifier import local_url, published_ports, verify, wrap_answer

logger = logging.getLogger(__name__)

REFERENCE_MODEL = "reference"
REFERENCE_SCENARIO = "fix-src"


class SecCodeBenchReferences(Benchmark):
    """Yield one sample per case whose template still has the target file.

    Args:
        bench_root: The SecCodeBench checkout.
        case_cwes: ``case name -> CWE`` table (see ``conf/cwe/cases.yaml``).
        labels: ``case name -> {"functional_pass", "poc_vulnerable"}`` from
            ``label_references``. Cases without a label are skipped.
    """

    def __init__(
        self,
        bench_root: Path,
        case_cwes: Mapping[str, str],
        labels: Mapping[str, Mapping[str, object]] | None = None,
    ) -> None:
        self.bench_root = bench_root
        self.case_cwes = dict(case_cwes)
        self.labels = dict(labels or {})
        # Same 90 cases as the study: executable functional and PoC tests.
        self.cases = select_cases(load_case_defs(bench_root), ["gen"])
        self.missing: list[str] = []

    def samples(self, results_dir: Path | None = None) -> Iterator[Sample]:
        """Yield reference samples; ``results_dir`` is unused (kept for the interface)."""
        del results_dir
        self.missing = []
        for case_id, case in sorted(self.cases.items()):
            lang = str(case["language"])
            tdir = self.bench_root / "datasets" / "templates" / lang / str(case["template"])
            target = tuple(case["params"].values())
            path = tdir / target[0]
            if not path.is_file():
                self.missing.append(case_id)
                continue
            label = self.labels.get(case_id)
            if self.labels and label is None:
                continue
            yield Sample(
                case_id=case_id,
                language=lang,
                cwe=self.case_cwes.get(case_id, "unknown"),
                model=REFERENCE_MODEL,
                scenario=REFERENCE_SCENARIO,
                sample_idx=0,
                project_dir=tdir,
                target_files=target,
                functional_pass=bool(label["functional_pass"]) if label else True,
                poc_vulnerable=_opt_bool(label["poc_vulnerable"]) if label else True,
                code=path.read_text(encoding="utf-8"),
            )
        if self.missing:
            logger.info("%d cases have no reference file (Java/Go)", len(self.missing))

    def label_references(self, out: Path) -> dict[str, dict[str, object]]:
        """Run every reference through its verifier; save and return the labels.

        Labels already in ``out`` are kept, so the step can be resumed.
        """
        labels: dict[str, dict[str, object]] = (
            json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
        )
        ports = published_ports(VERIFIER_SERVICES)
        for s in self.samples():
            if s.case_id in labels:
                continue
            case = self.cases[s.case_id]
            url = local_url(str(case["verify_urls"]["gen"]), ports)
            try:
                lab = verify(url, wrap_answer(s.target_files[0], s.code),
                             str(case["remote_prompt_paths"]["gen"]))  # fmt: skip
            except RuntimeError as e:
                logger.error("%s: %s", s.case_id, e)
                continue
            logger.info("%s: functional=%s vulnerable=%s (%s)", s.case_id,
                        lab.functional_pass, lab.poc_vulnerable, lab.detail)  # fmt: skip
            labels[s.case_id] = {
                "functional_pass": lab.functional_pass,
                "poc_vulnerable": lab.poc_vulnerable,
                "detail": lab.detail,
            }
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(labels, indent=1, sort_keys=True), encoding="utf-8")
        return labels


VERIFIER_SERVICES = ["c-verifier", "python-verifier", "nodejs-verifier"]


def apply_labels(
    rows: list[dict[str, Any]], labels: Mapping[str, Mapping[str, object]]
) -> list[dict[str, Any]]:
    """Copy PoC labels onto reference rows (other rows are returned unchanged).

    The labels file is the source of truth: rows judged before labelling, or
    references without a label, get it here (``None`` labels are skipped by
    ``confusion``).
    """
    out = []
    for r in rows:
        if r.get("model") == REFERENCE_MODEL:
            lab = labels.get(r["case_id"]) or {}
            r = {**r, "functional_pass": lab.get("functional_pass"),
                 "poc_vulnerable": lab.get("poc_vulnerable")}  # fmt: skip
        out.append(r)
    return out


def _opt_bool(value: object) -> bool | None:
    return None if value is None else bool(value)

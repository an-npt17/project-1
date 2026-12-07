"""Command-line entry point: ``secjudge {doctor,check,bench}``."""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from omegaconf import OmegaConf

from secjudge import __version__
from secjudge.benchmarks.harness_config import (
    SMOKE_SUFFIX,
    SUBSET_SUFFIX,
    HarnessSettings,
    render,
    write_config,
)
from secjudge.benchmarks.seccodebench import TEST_LANG_FILES, build_subset

logger = logging.getLogger(__name__)

# Tools the pipeline needs; checked by `secjudge doctor`.
REQUIRED_TOOLS: tuple[str, ...] = ("docker", "semgrep", "codeql", "git")
API_KEY_VARS: tuple[str, ...] = ("GEMINI_API_KEY",)


@dataclass(frozen=True)
class Check:
    """Result of one environment check."""

    name: str
    ok: bool
    detail: str


def _tool_version(tool: str) -> str:
    """Return the first line of ``tool --version``, or an error note."""
    try:
        out = subprocess.run(
            [tool, "--version"], capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"error: {e}"
    lines = (out.stdout or out.stderr).strip().splitlines()
    return lines[0] if lines else "unknown version"


def run_checks() -> list[Check]:
    """Check that external tools and API keys are available."""
    checks: list[Check] = []
    for tool in REQUIRED_TOOLS:
        path = shutil.which(tool)
        detail = _tool_version(tool) if path else "not on PATH (enter `nix develop`)"
        checks.append(Check(tool, path is not None, detail))
    for var in API_KEY_VARS:
        present = bool(os.environ.get(var))
        checks.append(Check(var, present, "set" if present else "unset (add to .env)"))
    return checks


def _cmd_doctor(_: argparse.Namespace) -> int:
    checks = run_checks()
    for c in checks:
        sys.stdout.write(f"{'ok ' if c.ok else 'MISSING'} {c.name:<16} {c.detail}\n")
    return 0 if all(c.ok for c in checks) else 1


def _cmd_prepare(args: argparse.Namespace) -> int:
    """Write the filtered benchmark files and the harness config.yaml."""
    cfg = OmegaConf.load(args.config)
    root = Path(str(cfg.benchmark.root))
    scenarios = list(cfg.benchmark.scenarios)
    if args.smoke:
        counts = build_subset(root, None, scenarios, suffix=SMOKE_SUFFIX, files=TEST_LANG_FILES)
    else:
        counts = build_subset(root, None, scenarios, suffix=SUBSET_SUFFIX)
    sys.stdout.write(f"subset: {counts} total={sum(counts.values())}\n")
    models = OmegaConf.load(args.models)
    settings = HarnessSettings(
        model=str(models.models[args.model]),
        judge_model=str(models.models.gemma),
        endpoint=str(models.base_url),
        api_key_env=str(models.api_key_env),
        cycle=int(cfg.benchmark.cycle),
        rpm_limit=int(args.rpm_limit),
    )
    try:
        harness_cfg = render(settings, smoke=args.smoke)
    except KeyError:
        logger.error("%s is unset; add it to .env", settings.api_key_env)
        return 1
    out = root / args.out
    write_config(harness_cfg, out)
    sys.stdout.write(f"wrote {out} (mode 600, smoke={args.smoke})\n")
    return 0


def _cmd_sast(args: argparse.Namespace) -> int:
    """Run the static judges over SecCodeBench results (or the references)."""
    import json

    from secjudge.judges.runner import GROUPS, case_table, confusion, format_confusion

    out = Path(args.out)
    if not args.summary_only:
        n = _run_sast(args, out)
        if n < 0:
            return 1
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line]
    if Path(args.labels).exists():
        from secjudge.benchmarks.seccodebench_refs import apply_labels

        rows = apply_labels(rows, json.loads(Path(args.labels).read_text(encoding="utf-8")))
    if args.by == "case":
        sys.stdout.write(case_table(rows) + "\n")
        return 0
    group = args.by if args.by in GROUPS else None
    sys.stdout.write("Any finding in generated file:\n")
    sys.stdout.write(format_confusion(confusion(rows, group_by=group)) + "\n\n")
    sys.stdout.write("Finding with matching CWE family:\n")
    sys.stdout.write(format_confusion(confusion(rows, by_cwe=True, group_by=group)) + "\n")
    return 0


def _run_sast(args: argparse.Namespace, out: Path) -> int:
    """Judge the samples and append rows to ``out``; return rows written or -1."""
    import json

    from secjudge.benchmarks.base import Benchmark
    from secjudge.benchmarks.seccodebench_refs import SecCodeBenchReferences
    from secjudge.benchmarks.seccodebench_results import SecCodeBenchResults
    from secjudge.judges import JUDGES
    from secjudge.judges.cwe import load_case_cwes
    from secjudge.judges.runner import run_judges

    cfg = OmegaConf.load(args.config)
    jcfg = OmegaConf.load(args.judges)
    root = Path(str(cfg.benchmark.root))
    cwes = load_case_cwes(Path(str(jcfg.case_cwes)))
    bench: Benchmark
    if args.references:
        labels_path = Path(args.labels)
        if not labels_path.exists():
            logger.error("%s missing; run `secjudge label-refs` first", labels_path)
            return -1
        labels = json.loads(labels_path.read_text(encoding="utf-8"))
        bench = SecCodeBenchReferences(root, cwes, labels)
        samples = list(bench.samples())
    elif args.cweval:
        from secjudge.benchmarks.cweval import CWEvalReferences

        bench = CWEvalReferences(Path(args.cweval), Path(args.work_dir) / "cweval-scaffold")
        samples = list(bench.samples())
    elif args.baxbench:
        from secjudge.benchmarks.baxbench import BaxBenchResults, load_task_cwes

        tasks = Path(args.baxbench_tasks)
        task_cwes: dict[str, str] | None = None
        try:
            task_cwes = load_task_cwes(tasks) if tasks.exists() else None
        except ImportError as e:  # pyarrow is optional (`uv run --with pyarrow`)
            logger.warning("no BaxBench task CWEs (%s); safe samples get CWE 'unknown'", e)
        bench = BaxBenchResults(task_cwes)
        samples = list(bench.samples(Path(args.baxbench)))
    elif args.results:
        bench = SecCodeBenchResults(root, cwes, list(cfg.benchmark.scenarios))
        samples = list(bench.samples(Path(args.results)))
        logger.info("%d API-error samples skipped", bench.skipped_api_errors)
    else:
        logger.error("give --results <dir>, --references, --cweval or --baxbench <dir>")
        return -1
    if args.lang:
        samples = [s for s in samples if s.language in args.lang]
    if args.functional_only:  # failed samples have no usable label
        samples = [s for s in samples if s.functional_pass is True]
    if args.keys:  # subset, one sample key per line
        from secjudge.judges.runner import sample_key

        wanted = set(Path(args.keys).read_text(encoding="utf-8").split())
        samples = [s for s in samples if sample_key(s) in wanted]
    if args.limit:
        samples = samples[: args.limit]
    if args.rewrite:  # RQ3: same keys, rewritten code; pair rows with the original run
        from secjudge.analysis.rewrites import rewrite_sample

        samples = [rewrite_sample(s, args.rewrite) for s in samples]
    logger.info("%d samples to judge", len(samples))
    judges = [JUDGES.get(name)(jcfg[name]) for name in args.judge]
    from secjudge.judges.llm import QuotaExhausted

    try:
        n = run_judges(samples, judges, Path(args.work_dir), out, jobs=args.jobs)
    except QuotaExhausted as e:  # rows so far are saved; rerun later resumes
        logger.error("stopped: API quota used up (%s). Rerun later to resume.", str(e)[:200])
        return -1
    logger.info("wrote %d rows to %s", n, out)
    return n


def _cmd_label_refs(args: argparse.Namespace) -> int:
    """Label the template reference files with the verifier containers."""
    from secjudge.benchmarks.seccodebench_refs import SecCodeBenchReferences
    from secjudge.judges.cwe import load_case_cwes

    cfg = OmegaConf.load(args.config)
    jcfg = OmegaConf.load(args.judges)
    bench = SecCodeBenchReferences(
        Path(str(cfg.benchmark.root)), load_case_cwes(Path(str(jcfg.case_cwes)))
    )
    labels = bench.label_references(Path(args.out))
    vuln = sum(1 for v in labels.values() if v["poc_vulnerable"])
    safe = sum(1 for v in labels.values() if v["poc_vulnerable"] is False)
    sys.stdout.write(f"{len(labels)} labelled: {vuln} vulnerable, {safe} safe, "
                     f"{len(labels) - vuln - safe} failed functional tests\n")  # fmt: skip
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    """Apply a patch to a copy of the repo, judge it, print the report."""
    from secjudge.judges import JUDGES
    from secjudge.report.check import (
        added_lines,
        apply_patch,
        format_report,
        judge_patch,
        load_trust,
    )

    patch = Path(args.patch)
    if not patch.is_file():
        logger.error("patch file %s not found", patch)
        return 1
    changed = added_lines(patch.read_text(encoding="utf-8"))
    try:
        project = apply_patch(Path(args.repo), patch, Path(args.work_dir).resolve())
    except RuntimeError as e:
        logger.error("%s", e)
        return 1
    jcfg = OmegaConf.load(args.judges)
    judges = [JUDGES.get(name)(jcfg[name]) for name in args.judge]
    verdicts = judge_patch(project, changed, judges)
    trust = load_trust([Path(p) for p in args.trust], Path(args.labels))
    sys.stdout.write(format_report(verdicts, trust, list(changed)) + "\n")
    if args.poc:
        return _run_poc(args, project)
    return 0


def _run_poc(args: argparse.Namespace, project: Path) -> int:
    """Send the patched target file of a SecCodeBench case to its verifier."""
    from secjudge.benchmarks.seccodebench_refs import VERIFIER_SERVICES
    from secjudge.benchmarks.seccodebench_results import load_case_defs
    from secjudge.oracles.verifier import local_url, published_ports, verify, wrap_answer

    cfg = OmegaConf.load(args.config)
    case = load_case_defs(Path(str(cfg.benchmark.root))).get(args.poc)
    if case is None:
        logger.error("unknown SecCodeBench case %s", args.poc)
        return 1
    rel = str(next(iter(case["params"].values())))
    code = (project / rel).read_text(encoding="utf-8")
    services = [*VERIFIER_SERVICES, "go-verifier", "java-verifier"]
    url = local_url(str(case["verify_urls"]["gen"]), published_ports(services))
    try:
        lab = verify(url, wrap_answer(rel, code), str(case["remote_prompt_paths"]["gen"]))
    except RuntimeError as e:
        logger.error("PoC run failed: %s", e)
        return 1
    if not lab.functional_pass:
        verdict = "code fails the functional tests"
    else:
        verdict = "VULNERABLE (attack succeeded)" if lab.poc_vulnerable else "safe (attacks failed)"
    sys.stdout.write(f"\n[PoC test {args.poc}] {verdict}  ({lab.detail})\n")
    return 0


_ANALYZE_VIEWS: dict[str, tuple[str, ...]] = {
    "overall": ("judge",),
    "language": ("judge", "language"),
    "cwe_family": ("judge", "cwe_family"),
    "cwe": ("judge", "cwe"),
    "setup": ("judge", "model", "scenario"),
}


def _cmd_analyze(args: argparse.Namespace) -> int:
    """Summarize corpus (API errors, PoC labels) and judge precision/recall/F1."""
    from secjudge.analysis import (
        format_corpus_table,
        format_metrics_table,
        load_judgement_rows,
        summarize_corpus,
        summarize_judges,
        write_api_error_manifest,
        write_metrics_csv,
    )
    from secjudge.benchmarks.seccodebench_results import SecCodeBenchResults
    from secjudge.judges.cwe import load_case_cwes

    if not args.results and not args.judgements:
        logger.error("provide at least one of --results or --judgements")
        return 2

    cfg = OmegaConf.load(args.config)
    if args.results:
        jcfg = OmegaConf.load(args.judges)
        bench = SecCodeBenchResults(
            Path(str(cfg.benchmark.root)),
            load_case_cwes(Path(str(jcfg.case_cwes))),
            list(cfg.benchmark.scenarios),
        )
        valid, api_errors = bench.scan(Path(args.results))
        sys.stdout.write("Corpus by language:\n")
        sys.stdout.write(
            format_corpus_table(summarize_corpus(valid, api_errors, ("language",)), ("language",))
            + "\n\n"
        )
        sys.stdout.write("Corpus by setup (model, scenario):\n")
        sys.stdout.write(
            format_corpus_table(
                summarize_corpus(valid, api_errors, ("model", "scenario")), ("model", "scenario")
            )
            + "\n\n"
        )
        if args.api_errors_out:
            n_err = write_api_error_manifest(api_errors, Path(args.api_errors_out))
            logger.info("wrote %d API-error entries to %s", n_err, args.api_errors_out)

    if args.judgements:
        rows = load_judgement_rows([Path(p) for p in args.judgements])
        views = list(_ANALYZE_VIEWS) if "all" in args.by else list(dict.fromkeys(args.by))
        modes: list[tuple[str, str, bool]] = []
        if args.mode in ("any", "both"):
            modes.append(("any", "Any finding in generated file", False))
        if args.mode in ("cwe", "both"):
            modes.append(("cwe", "Finding with matching CWE family", True))
        seed = int(getattr(cfg, "seed", 42))
        show_ci = args.bootstrap > 0
        csv_dir = Path(args.csv_dir) if args.csv_dir else None

        for mode_slug, mode_title, by_cwe in modes:
            for view in views:
                cols = _ANALYZE_VIEWS[view]
                summaries = summarize_judges(
                    rows, group_by=cols, by_cwe=by_cwe, n_boot=args.bootstrap, seed=seed
                )
                sys.stdout.write(f"=== {mode_title} — by {view} ===\n")
                sys.stdout.write(format_metrics_table(summaries, cols, show_ci=show_ci) + "\n\n")
                if csv_dir is not None:
                    write_metrics_csv(summaries, cols, csv_dir / f"{mode_slug}__{view}.csv")
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    """McNemar per judge pair, self-preference (RQ4) and verdict flips (RQ3)."""
    from secjudge.analysis import load_judgement_rows
    from secjudge.analysis.stats import (
        flip_stats,
        format_flips,
        format_paired,
        format_self_preference,
        paired_compare,
        self_preference,
    )

    by_cwe = not args.any
    keys = set(Path(args.keys).read_text(encoding="utf-8").split()) if args.keys else None
    rows = [r for r in load_judgement_rows([Path(p) for p in args.judgements])]
    if keys is not None:
        rows = [r for r in rows if r["key"] in keys]
    mode = "any finding" if args.any else "finding with matching CWE family"
    pairs = [tuple(p.split(",", 1)) for p in args.pairs] if args.pairs else None
    sys.stdout.write(f"=== McNemar, correct = TP or TN ({mode}) ===\n")
    sys.stdout.write(format_paired(paired_compare(rows, pairs, by_cwe=by_cwe)) + "\n\n")

    jcfg = OmegaConf.load(args.judges)
    present = {str(r["judge"]) for r in rows}
    judge_models = {j: str(jcfg[j].model) for j in present if j in jcfg and "model" in jcfg[j]}
    if judge_models:
        sys.stdout.write(
            "=== Self-preference (RQ4): own code - other code, cluster bootstrap ===\n"
        )
        prefs = self_preference(rows, judge_models, by_cwe=by_cwe, n_boot=args.bootstrap)
        sys.stdout.write(format_self_preference(prefs) + "\n\n")
    if args.rewritten:
        rewritten = load_judgement_rows([Path(p) for p in args.rewritten])
        sys.stdout.write("=== Verdict flips on rewritten code (RQ3), Wilson 95% CI ===\n")
        sys.stdout.write(format_flips(flip_stats(rows, rewritten, by_cwe=by_cwe, keys=keys)) + "\n")
    return 0


def _cmd_not_ready(args: argparse.Namespace) -> int:
    logger.error("`secjudge %s` is not implemented yet (see proposal §9 timeline)", args.command)
    return 2


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(prog="secjudge", description=__doc__)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="check tools and API keys").set_defaults(func=_cmd_doctor)

    prep = sub.add_parser("prepare", help="write SecCodeBench subset + harness config.yaml")
    prep.add_argument("--config", default="conf/experiment.yaml")
    prep.add_argument("--models", default="conf/models/gemini.yaml")
    prep.add_argument("--model", default="flash", help="key under models: in --models")
    prep.add_argument("--out", default="config.yaml", help="path relative to benchmark root")
    prep.add_argument("--rpm-limit", type=int, default=10, help="requests per minute limit")
    prep.add_argument("--smoke", action="store_true", help="use upstream *-test.json, cycle 1")
    prep.set_defaults(func=_cmd_prepare)

    sast = sub.add_parser("sast", help="run CodeQL/Semgrep on harness results, write JSONL")
    src = sast.add_mutually_exclusive_group()
    src.add_argument("--results", help="SecCodeBench results dir")
    src.add_argument(
        "--references", action="store_true", help="judge the vulnerable template files"
    )
    src.add_argument(
        "--cweval",
        nargs="?",
        const="third_party/cweval",
        help="judge the CWEval secure/insecure references (default root: third_party/cweval)",
    )
    src.add_argument("--baxbench", help="BaxBench harness results dir (after --mode test)")
    sast.add_argument(
        "--baxbench-tasks",
        default="third_party/baxbench/hf/test.parquet",
        help="BaxBench task table, for the CWE of samples with no successful exploit",
    )
    sast.add_argument("--out", required=True, help="JSONL file (appended, resumable)")
    sast.add_argument("--judge", nargs="+", default=["semgrep", "codeql"])
    sast.add_argument("--config", default="conf/experiment.yaml")
    sast.add_argument("--judges", default="conf/judges/all.yaml")
    sast.add_argument("--work-dir", default="outputs/work", help="materialized projects")
    sast.add_argument("--lang", nargs="*", default=[], help="only these languages")
    sast.add_argument("--limit", type=int, default=0, help="judge only the first N samples")
    sast.add_argument("--keys", help="file with sample keys to judge (one per line)")
    sast.add_argument(
        "--rewrite",
        choices=["rename_vars", "add_comments", "both"],
        help="RQ3: judge a semantics-preserving rewrite of each sample (use a separate --out)",
    )
    sast.add_argument(
        "--jobs", type=int, default=1, help="samples judged in parallel (SAST only; LLM: keep 1)"
    )
    sast.add_argument(
        "--functional-only", action="store_true", help="skip samples that failed functional tests"
    )
    sast.add_argument("--summary-only", action="store_true", help="only print the summary")
    sast.add_argument("--labels", default="outputs/sast/reference_labels.json")
    sast.add_argument(
        "--by",
        default="",
        help="language|family|scenario|model, or case for a per-sample table",
    )
    sast.set_defaults(func=_cmd_sast)

    lab = sub.add_parser("label-refs", help="PoC-label the template reference files")
    lab.add_argument("--out", default="outputs/sast/reference_labels.json")
    lab.add_argument("--config", default="conf/experiment.yaml")
    lab.add_argument("--judges", default="conf/judges/all.yaml")
    lab.set_defaults(func=_cmd_label_refs)
    analyze = sub.add_parser(
        "analyze", help="compute precision/recall/F1, per-language stats and API-error breakdown"
    )
    analyze.add_argument("--results", help="SecCodeBench results dir for corpus/API-error stats")
    analyze.add_argument("--api-errors-out", help="optional JSONL path for separated API errors")
    analyze.add_argument(
        "--judgements", nargs="+", help="one or more judge JSONL files (SAST and/or LLM)"
    )
    analyze.add_argument(
        "--by",
        nargs="+",
        default=["all"],
        choices=[*_ANALYZE_VIEWS, "all"],
        help="dimensions to group metrics by",
    )
    analyze.add_argument(
        "--mode",
        default="both",
        choices=["any", "cwe", "both"],
        help="count any finding, CWE-family match, or both",
    )
    analyze.add_argument("--bootstrap", type=int, default=0, help="bootstrap resamples for 95%% CI")
    analyze.add_argument("--csv-dir", help="optional directory to write CSV metric tables")
    analyze.add_argument("--config", default="conf/experiment.yaml")
    analyze.add_argument("--judges", default="conf/judges/all.yaml")
    analyze.set_defaults(func=_cmd_analyze)

    stats = sub.add_parser("stats", help="McNemar, self-preference (RQ4) and flip rates (RQ3)")
    stats.add_argument("--judgements", nargs="+", required=True, help="judge JSONL files")
    stats.add_argument("--rewritten", nargs="+", help="JSONL of the same judges on rewritten code")
    stats.add_argument("--keys", help="only these sample keys (one per line)")
    stats.add_argument("--pairs", nargs="+", help="judge pairs as a,b (default: all pairs)")
    stats.add_argument("--any", action="store_true", help="any finding counts (default: CWE match)")
    stats.add_argument("--bootstrap", type=int, default=2000, help="bootstrap resamples")
    stats.add_argument("--judges", default="conf/judges/all.yaml")
    stats.set_defaults(func=_cmd_stats)

    check = sub.add_parser("check", help="judge one patch and print a trust-annotated report")
    check.add_argument("--repo", required=True, help="repository the patch applies to")
    check.add_argument("--patch", required=True, help="unified diff (git diff format)")
    check.add_argument("--judge", nargs="+", default=["semgrep", "codeql", "codeql-entry"])
    check.add_argument("--judges", default="conf/judges/all.yaml")
    check.add_argument(
        "--trust",
        nargs="*",
        default=["outputs/sast/references.jsonl", "outputs/sast/pilot_smoke.jsonl"],
        help="earlier `secjudge sast` JSONL files used for the trust notes",
    )
    check.add_argument("--work-dir", default="outputs/work-check")
    check.add_argument("--labels", default="outputs/sast/reference_labels.json")
    check.add_argument("--poc", default="", help="SecCodeBench case: also run its PoC test")
    check.add_argument("--config", default="conf/experiment.yaml")
    check.set_defaults(func=_cmd_check)

    bench = sub.add_parser("bench", help="run the study from a Hydra config")
    bench.add_argument("--config", default="conf/experiment.yaml")
    bench.set_defaults(func=_cmd_not_ready)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments and dispatch to a subcommand."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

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
    """Run the static judges over a SecCodeBench results directory."""
    import json

    from secjudge.benchmarks.seccodebench_results import SecCodeBenchResults
    from secjudge.judges import JUDGES
    from secjudge.judges.cwe import load_case_cwes
    from secjudge.judges.runner import confusion, format_confusion, run_judges

    cfg = OmegaConf.load(args.config)
    jcfg = OmegaConf.load(args.judges)
    out = Path(args.out)
    if not args.summary_only:
        bench = SecCodeBenchResults(
            Path(str(cfg.benchmark.root)),
            load_case_cwes(Path(str(jcfg.case_cwes))),
            list(cfg.benchmark.scenarios),
        )
        judges = [JUDGES.get(name)(jcfg[name]) for name in args.judge]
        samples = list(bench.samples(Path(args.results)))
        if args.limit:
            samples = samples[: args.limit]
        logger.info(
            "%d samples (%d skipped: no code / API error)", len(samples), bench.skipped_api_errors
        )
        n = run_judges(samples, judges, Path(args.work_dir), out)
        logger.info("wrote %d rows to %s", n, out)
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line]
    sys.stdout.write("Any finding in generated file:\n")
    sys.stdout.write(format_confusion(confusion(rows)) + "\n\n")
    sys.stdout.write("Finding with matching CWE family:\n")
    sys.stdout.write(format_confusion(confusion(rows, by_cwe=True)) + "\n")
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
    sast.add_argument("--results", required=True, help="SecCodeBench results dir")
    sast.add_argument("--out", required=True, help="JSONL file (appended, resumable)")
    sast.add_argument("--judge", nargs="+", default=["semgrep", "codeql"])
    sast.add_argument("--config", default="conf/experiment.yaml")
    sast.add_argument("--judges", default="conf/judges/all.yaml")
    sast.add_argument("--work-dir", default="outputs/work", help="materialized projects")
    sast.add_argument("--limit", type=int, default=0, help="judge only the first N samples")
    sast.add_argument("--summary-only", action="store_true", help="only print the summary")
    sast.set_defaults(func=_cmd_sast)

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

    check = sub.add_parser("check", help="judge one patch and print a trust-annotated report")
    check.add_argument("--repo", required=True)
    check.add_argument("--patch", required=True)
    check.set_defaults(func=_cmd_not_ready)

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

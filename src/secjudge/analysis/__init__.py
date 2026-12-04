"""Analysis helpers: corpus accounting, metrics (precision/recall/F1/kappa), and CIs."""

from secjudge.analysis.corpus import (
    CorpusBucket,
    format_corpus_table,
    load_judgement_rows,
    summarize_corpus,
    write_api_error_manifest,
)
from secjudge.analysis.metrics import (
    GroupSummary,
    Interval,
    Metrics,
    bootstrap_metrics_ci,
    classify_row,
    compute_metrics,
    format_metrics_table,
    grouped_confusion,
    summarize_judges,
    write_metrics_csv,
)

__all__ = [
    "CorpusBucket",
    "GroupSummary",
    "Interval",
    "Metrics",
    "bootstrap_metrics_ci",
    "classify_row",
    "compute_metrics",
    "format_corpus_table",
    "format_metrics_table",
    "grouped_confusion",
    "load_judgement_rows",
    "summarize_corpus",
    "summarize_judges",
    "write_api_error_manifest",
    "write_metrics_csv",
]

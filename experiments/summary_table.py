"""Build the cross-incident evaluation summary table from experiments/results/.

Reads per-incident JSON result files produced by ``experiments/run_all_incidents.py``
and builds Markdown, CSV, and console summary tables for Reviews 3 & 4.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

if __package__ in (None, ""):
    _ROOT = str(Path(__file__).resolve().parent.parent)
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)


def load_incident_results(results_dir: str = "experiments/results") -> List[Dict[str, Any]]:
    """Load all per-incident result JSONs from ``results_dir`` in sorted order."""
    base = Path(results_dir)
    if not base.exists():
        return []

    results: List[Dict[str, Any]] = []
    for path in sorted(base.glob("*.json")):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and "incident_id" in data and "correlation" in data:
            results.append(data)
    return results


def _fmt_float(val: Optional[float]) -> str:
    return f"{val:.3f}" if val is not None else "n/a"


def _mean_numeric(values: List[Optional[float]]) -> Optional[float]:
    nums = [v for v in values if v is not None]
    return round(sum(nums) / len(nums), 3) if nums else None


def build_summary_rows(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Extract normalized table rows from per-incident evaluation results."""
    rows: List[Dict[str, Any]] = []

    for res in results:
        corr = res.get("correlation", {})
        breakdown = corr.get("breakdown", {})
        verifiers = res.get("verifiers", {})
        claim_ver = verifiers.get("claim_verifier", {})
        lex_ver = verifiers.get("semantic_lexical", {})
        sem_ver = verifiers.get("semantic_embedding", {})
        probe_claim = (res.get("verifier_probe") or {}).get("claim_verifier", {})

        counts = claim_ver.get("verdict_counts", {})
        verdict_gmu = (
            f"{counts.get('grounded', 0)}/"
            f"{counts.get('mismatched', 0)}/"
            f"{counts.get('unsupported', 0)}"
        )

        sem_avail = sem_ver.get("semantic_available")
        sem_score_str = _fmt_float(sem_ver.get("grounding_score"))
        if sem_avail is False:
            sem_score_str += " (fallback)"

        detected_count = len(corr.get("detected_techniques", []))
        expected_count = (
            len(corr.get("expected_techniques", []))
            if corr.get("ground_truth_available")
            else None
        )

        rows.append({
            "incident_id": res.get("incident_id", "unknown"),
            "architecture": res.get("architecture", "sequential_pipeline"),
            "events": res.get("pipeline_stats", {}).get("total_events", breakdown.get("total_events", 0)),
            "detected_vs_expected": (
                f"{detected_count}/{expected_count}" if expected_count is not None else f"{detected_count}/n/a"
            ),
            "precision": corr.get("precision"),
            "recall": corr.get("recall"),
            "f1_score": corr.get("f1_score"),
            "rag_only_hits": len(breakdown.get("retrieval_only_techniques", [])),
            "claim_grounding": claim_ver.get("grounding_score"),
            "lexical_grounding": lex_ver.get("grounding_score"),
            "semantic_grounding": sem_ver.get("grounding_score"),
            "semantic_display": sem_score_str,
            "semantic_available": sem_avail,
            "verdicts_gmu": verdict_gmu,
            "probe_accuracy": probe_claim.get("verifier_accuracy"),
            "probe_catch_rate": probe_claim.get("catch_rate"),
        })

    return rows


def render_markdown_table(results: List[Dict[str, Any]]) -> str:
    """Render a cross-incident Markdown evaluation table and detailed notes."""
    rows = build_summary_rows(results)
    lines = [
        "# Cross-Incident Evaluation Summary",
        "",
    ]

    if not rows:
        lines.append("No incident result JSONs found.")
        return "\n".join(lines)

    headers = [
        "Incident",
        "Events",
        "Tech (Det/Exp)",
        "Precision",
        "Recall",
        "F1",
        "RAG-Only",
        "Claim Grounding",
        "Lexical",
        "Semantic",
        "Verdicts (G/M/U)",
        "Probe Acc",
        "Probe Catch",
    ]
    lines.append("| " + " | ".join(headers) + " |")
    lines.append("|" + "|".join(["---"] * len(headers)) + "|")

    for r in rows:
        lines.append(
            "| "
            + " | ".join([
                r["incident_id"],
                str(r["events"]),
                r["detected_vs_expected"],
                _fmt_float(r["precision"]),
                _fmt_float(r["recall"]),
                _fmt_float(r["f1_score"]),
                str(r["rag_only_hits"]),
                _fmt_float(r["claim_grounding"]),
                _fmt_float(r["lexical_grounding"]),
                r["semantic_display"],
                r["verdicts_gmu"],
                _fmt_float(r["probe_accuracy"]),
                _fmt_float(r["probe_catch_rate"]),
            ])
            + " |"
        )

    # Mean summary row across numeric values (never treats n/a as 0)
    mean_p = _mean_numeric([r["precision"] for r in rows])
    mean_r = _mean_numeric([r["recall"] for r in rows])
    mean_f1 = _mean_numeric([r["f1_score"] for r in rows])
    mean_cg = _mean_numeric([r["claim_grounding"] for r in rows])
    mean_lg = _mean_numeric([r["lexical_grounding"] for r in rows])
    mean_sg = _mean_numeric([r["semantic_grounding"] for r in rows])
    mean_pa = _mean_numeric([r["probe_accuracy"] for r in rows])
    mean_pc = _mean_numeric([r["probe_catch_rate"] for r in rows])

    lines.append(
        "| **Mean** | — | — | "
        + " | ".join([
            f"**{_fmt_float(mean_p)}**",
            f"**{_fmt_float(mean_r)}**",
            f"**{_fmt_float(mean_f1)}**",
            "—",
            f"**{_fmt_float(mean_cg)}**",
            f"**{_fmt_float(mean_lg)}**",
            f"**{_fmt_float(mean_sg)}**",
            "—",
            f"**{_fmt_float(mean_pa)}**",
            f"**{_fmt_float(mean_pc)}**",
        ])
        + " |"
    )

    lines.extend(["", "## Per-Incident Notes", ""])
    for res in results:
        inc_id = res.get("incident_id", "unknown")
        corr = res.get("correlation", {})
        sem = res.get("verifiers", {}).get("semantic_embedding", {})
        fp = corr.get("fp_techniques", [])
        fn = corr.get("fn_techniques", [])
        note_parts = [f"architecture={res.get('architecture', 'unknown')}"]
        if not corr.get("ground_truth_available"):
            note_parts.append("ground_truth=missing (P/R/F1 omitted)")
        else:
            note_parts.append(f"TP={corr.get('true_positives')}, FP={len(fp)}, FN={len(fn)}")
        if sem.get("semantic_available") is False:
            note_parts.append("Ollama embeddings unavailable during run (lexical fallback used)")
        lines.append(f"- **{inc_id}**: " + "; ".join(note_parts))

    return "\n".join(lines)


def render_console_table(results: List[Dict[str, Any]]) -> str:
    """Render a compact ASCII table for terminal inspection."""
    rows = build_summary_rows(results)
    if not rows:
        return "No incident result JSONs found."

    header = (
        f"{'Incident':<14} {'Evts':>4} {'P':>6} {'R':>6} {'F1':>6} "
        f"{'Claim':>6} {'Lex':>6} {'Sem':>17} {'G/M/U':>7} {'ProbeAcc':>8}"
    )
    sep = "-" * len(header)
    lines = [header, sep]
    for r in rows:
        lines.append(
            f"{r['incident_id']:<14} {r['events']:>4} "
            f"{_fmt_float(r['precision']):>6} {_fmt_float(r['recall']):>6} {_fmt_float(r['f1_score']):>6} "
            f"{_fmt_float(r['claim_grounding']):>6} {_fmt_float(r['lexical_grounding']):>6} "
            f"{r['semantic_display']:>17} {r['verdicts_gmu']:>7} {_fmt_float(r['probe_accuracy']):>8}"
        )
    return "\n".join(lines)


def write_csv(results: List[Dict[str, Any]], out_path: str) -> None:
    """Export cross-incident summary rows as CSV."""
    rows = build_summary_rows(results)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    fieldnames = [
        "incident_id",
        "architecture",
        "events",
        "detected_vs_expected",
        "precision",
        "recall",
        "f1_score",
        "rag_only_hits",
        "claim_grounding",
        "lexical_grounding",
        "semantic_grounding",
        "semantic_available",
        "verdicts_gmu",
        "probe_accuracy",
        "probe_catch_rate",
    ]
    with open(out_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k) for k in fieldnames})


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build cross-incident evaluation table from experiments/results/."
    )
    parser.add_argument("--results-dir", default="experiments/results", help="Folder with per-incident JSONs")
    parser.add_argument("--out-md", default="experiments/results/summary.md", help="Output Markdown table path")
    parser.add_argument("--out-csv", default=None, help="Optional output CSV path")
    args = parser.parse_args()

    results = load_incident_results(args.results_dir)
    print(render_console_table(results))

    md = render_markdown_table(results)
    if args.out_md:
        os.makedirs(os.path.dirname(os.path.abspath(args.out_md)), exist_ok=True)
        with open(args.out_md, "w", encoding="utf-8") as f:
            f.write(md + "\n")
        print(f"\nSaved Markdown summary -> {args.out_md}")

    if args.out_csv:
        write_csv(results, args.out_csv)
        print(f"Saved CSV summary      -> {args.out_csv}")


if __name__ == "__main__":
    main()

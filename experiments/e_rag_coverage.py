"""
e_rag_coverage.py -- Phase 2, RAG-based correlation (Mohamad Nahal)

Measures MITRE correlation coverage with vs without the retrieval fallback,
on every incident in data/samples/ that has a ground-truth file.

Incidents are discovered automatically: incident NN needs
  data/samples/incident_NN_ground_truth.json            (expected_techniques)
and an events file, the first that exists of
  data/samples/canonical_events_incident_NN.json
  data/samples/correlations_incident_NN.json

Per-event labels (used ONLY for scoring, never given to retrieval) come from an
event's "gold_technique_id" field if present, otherwise from the technique ID
recorded in its raw log line. Events with neither are scored only at incident
level.

Scenarios, for each retrieval backend available (tfidf always; hybrid when the
local Ollama embedding model answers):

  A. full_rules       rules only vs rules + retrieval fallback.
  B. leave_one_out    for each labelled technique T, delete every fixed rule
                      for T (simulating a technique outside the curated set)
                      and check whether the fallback recovers T on T's events.
                      This is the scenario the fallback exists for.
  C. retrieval_only   no rules: top-1/3/5 accuracy of retrieval per event.
  D. benign_probes    false-positive rate of the fallback on synthetic benign
                      events (data/samples/rag_benign_probes.json), and a
                      threshold sweep of recovery vs false positives.

Honesty notes (also written to the result JSON):
  * The retrieval configuration (query format, embedding text, hybrid
    scoring) and the default threshold were chosen while looking at
    incident_01, so incident_01 numbers are optimistic. Incidents added later
    are the unbiased test.
  * "parent" accuracy counts a prediction in the right technique family
    (T1560.001 for gold T1560) -- reported separately, never merged.

Run:
    python experiments/e_rag_coverage.py
Writes experiments/results/e_rag_coverage.json
"""
import json
import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.ai.embed_provider import is_available  # noqa: E402
from src.detect.detect import correlate_event, load_rules  # noqa: E402
from src.rag.fallback import DEFAULT_THRESHOLDS, Retriever  # noqa: E402
from src.rag.technique_index import DEFAULT_MODEL, load_index  # noqa: E402

SAMPLES = ROOT / "data" / "samples"
BENIGN_PATH = SAMPLES / "rag_benign_probes.json"
TECHNIQUES_PATH = ROOT / "data" / "mitre" / "techniques.json"
OUT_PATH = ROOT / "experiments" / "results" / "e_rag_coverage.json"

K = 5
SWEEP = [round(x, 2) for x in (0.0, 0.2, 0.25, 0.3, 0.35, 0.4, 0.6, 0.7, 0.72, 0.75, 0.8, 0.85, 0.9, 0.95, 1.0)]
_TID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


# ---------------------------------------------------------------- data

def discover_incidents():
    incidents = []
    for gt_path in sorted(SAMPLES.glob("incident_*_ground_truth.json")):
        num = gt_path.name.split("_")[1]
        events_path = next(
            (p for p in (SAMPLES / f"canonical_events_incident_{num}.json",
                         SAMPLES / f"correlations_incident_{num}.json") if p.exists()),
            None,
        )
        if events_path is None:
            print(f"[skip] incident_{num}: ground truth but no events file")
            continue
        with open(gt_path, encoding="utf-8") as f:
            gt = json.load(f)
        with open(events_path, encoding="utf-8") as f:
            data = json.load(f)
        events = data.get("events", []) if isinstance(data, dict) else data
        incidents.append({
            "case_id": gt.get("case_id", f"incident_{num}"),
            "events_file": str(events_path.relative_to(ROOT)),
            "expected": sorted({t["technique_id"] for t in gt.get("expected_techniques", [])}),
            "events": events,
        })
    return incidents


def gold_label(event):
    if event.get("gold_technique_id"):
        return event["gold_technique_id"]
    found = _TID_RE.findall(str(event.get("raw", "")))
    return found[-1] if found else None


def family(tid):
    return (tid or "").split(".")[0]


def strip_labels(event):
    """Copy of the event without fields that carry labels or earlier verdicts.

    Rules and retrieval see only observable evidence: correlate_event copies
    unknown keys through, and a pre-filled technique_id would otherwise leak.
    """
    drop = {"technique_id", "technique_name", "tactic", "mitre", "reason", "confidence",
            "suspicious", "gold_technique_id", "ioc"}
    return {k: v for k, v in event.items() if k not in drop}


class CachedRetriever(Retriever):
    """Retriever that remembers results per event, so sweeps don't re-embed."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._cache = {}

    def __call__(self, event):
        key = json.dumps(event, sort_keys=True, default=str)
        if key not in self._cache:
            self._cache[key] = super().__call__(event)
        return self._cache[key]

    def with_threshold(self, threshold):
        clone = CachedRetriever.__new__(CachedRetriever)
        clone.__dict__.update(self.__dict__)
        clone.threshold = threshold
        return clone


# ------------------------------------------------------------- metrics

def run_correlation(events, rules, retriever=None):
    return [correlate_event(strip_labels(e), rules, retriever=retriever) for e in events]


def score_events(events, correlated, expected):
    labelled = [(gold_label(e), c) for e, c in zip(events, correlated) if gold_label(e)]
    assigned = [c for c in correlated if c.get("technique_id")]
    # Incident-level: every technique the stage reports, not only each event's
    # primary one (rules often attach several matches to one event).
    predicted = {c["technique_id"] for c in assigned} | {
        m["technique_id"] for c in correlated for m in c.get("mitre", [])
    }
    expected = set(expected)
    tp = len(predicted & expected)
    return {
        "events": len(events),
        "events_with_technique": len(assigned),
        "event_coverage": round(len(assigned) / len(events), 3) if events else 0.0,
        "labelled_events": len(labelled),
        "event_exact": sum(c.get("technique_id") == g for g, c in labelled),
        "event_parent": sum(family(c.get("technique_id")) == family(g) for g, c in labelled if c.get("technique_id")),
        "retrieval_assigned": sum(c.get("technique_source") == "retrieval" for c in correlated),
        "retrieval_assigned_correct": sum(
            c.get("technique_source") == "retrieval" and c.get("technique_id") == g for g, c in labelled
        ),
        "technique_precision": round(tp / len(predicted), 3) if predicted else 0.0,
        "technique_recall": round(tp / len(expected), 3) if expected else 0.0,
        "techniques_found": sorted(predicted & expected),
        "techniques_missed": sorted(expected - predicted),
        "techniques_extra": sorted(predicted - expected),
    }


def full_rules(incident, rules, retriever):
    ev = incident["events"]
    return {
        "rules_only": score_events(ev, run_correlation(ev, rules), incident["expected"]),
        "rules_plus_rag": score_events(ev, run_correlation(ev, rules, retriever), incident["expected"]),
    }


def leave_one_out(incident, rules, retriever):
    """Delete the rules for one technique at a time; does retrieval recover it?"""
    ev = incident["events"]
    golds = sorted({gold_label(e) for e in ev if gold_label(e)})
    per_technique = []
    for tid in golds:
        ablated = {**rules, "techniques": [r for r in rules["techniques"] if r["technique_id"] != tid]}
        idx = [i for i, e in enumerate(ev) if gold_label(e) == tid]
        rules_out = run_correlation(ev, ablated)
        rag_out = run_correlation(ev, ablated, retriever)
        cands = [retriever(strip_labels(ev[i])) for i in idx]
        per_technique.append({
            "technique_id": tid,
            "events": len(idx),
            "rules_only_exact": sum(rules_out[i].get("technique_id") == tid for i in idx),
            "rules_only_uncovered": sum(not rules_out[i].get("technique_id") for i in idx),
            "rag_exact": sum(rag_out[i].get("technique_id") == tid for i in idx),
            "rag_parent": sum(family(rag_out[i].get("technique_id")) == family(tid)
                              for i in idx if rag_out[i].get("technique_id")),
            "rag_assigned": sum(rag_out[i].get("technique_source") == "retrieval" for i in idx),
            "rag_assigned_wrong": sum(rag_out[i].get("technique_source") == "retrieval"
                                      and rag_out[i].get("technique_id") != tid for i in idx),
            "in_top1": sum(bool(c) and c[0]["technique_id"] == tid for c in cands),
            "in_top3": sum(tid in [x["technique_id"] for x in c[:3]] for c in cands),
            "in_top5": sum(tid in [x["technique_id"] for x in c[:5]] for c in cands),
            "candidates": [
                {"artifact_id": ev[i].get("artifact_id"),
                 "top3": [(x["technique_id"], x["score"]) for x in c[:3]]}
                for i, c in zip(idx, cands)
            ],
        })
    n = sum(t["events"] for t in per_technique)
    total = lambda key: sum(t[key] for t in per_technique)  # noqa: E731
    return {
        "labelled_events": n,
        "rules_only_exact": total("rules_only_exact"),
        "rules_only_uncovered": total("rules_only_uncovered"),
        "rag_exact": total("rag_exact"),
        "rag_parent": total("rag_parent"),
        "rag_assigned": total("rag_assigned"),
        "rag_assigned_wrong": total("rag_assigned_wrong"),
        "in_top1": total("in_top1"),
        "in_top3": total("in_top3"),
        "in_top5": total("in_top5"),
        "per_technique": per_technique,
    }


def retrieval_only(incident, retriever):
    rows = [(gold_label(e), retriever(strip_labels(e))) for e in incident["events"] if gold_label(e)]
    ids = lambda c, k: [x["technique_id"] for x in c[:k]]  # noqa: E731
    return {
        "labelled_events": len(rows),
        **{f"top{k}_exact": sum(g in ids(c, k) for g, c in rows) for k in (1, 3, 5)},
        **{f"top{k}_parent": sum(family(g) in map(family, ids(c, k)) for g, c in rows) for k in (1, 3, 5)},
    }


def benign_probes(retriever):
    with open(BENIGN_PATH, encoding="utf-8") as f:
        probes = json.load(f)["events"]
    out = run_correlation(probes, load_rules(), retriever)
    top_scores = [retriever(strip_labels(p))[0]["score"] for p in probes]
    return {
        "probes": len(probes),
        "flagged_by_rules": sum(o.get("technique_source") == "rule" for o in out),
        "retrieval_assigned": sum(o.get("technique_source") == "retrieval" for o in out),
        "max_top1_score": max(top_scores),
        "assigned": [
            {"artifact_id": o["artifact_id"], "technique_id": o["technique_id"], "score": o["mitre"][0]["score"]}
            for o in out if o.get("technique_source") == "retrieval"
        ],
        "flagged_by_rules_ids": [
            {"artifact_id": o["artifact_id"], "technique_id": o["technique_id"]}
            for o in out if o.get("technique_source") == "rule"
        ],
    }


def threshold_sweep(incidents, rules, retriever):
    """Recovery in the leave-one-out setting vs benign false positives."""
    with open(BENIGN_PATH, encoding="utf-8") as f:
        probes = json.load(f)["events"]
    rows = []
    for th in SWEEP:
        r = retriever.with_threshold(th)
        assigned = correct = n = 0
        for inc in incidents:
            loo = leave_one_out(inc, rules, r)
            assigned += loo["rag_assigned"]
            correct += loo["rag_assigned"] - loo["rag_assigned_wrong"]
            n += loo["labelled_events"]
        fp = sum(o.get("technique_source") == "retrieval" for o in run_correlation(probes, rules, r))
        rows.append({
            "threshold": th,
            "loo_events": n,
            "loo_assigned": assigned,
            "loo_assigned_correct": correct,
            "loo_recovery": round(correct / n, 3) if n else 0.0,
            "loo_assignment_precision": round(correct / assigned, 3) if assigned else None,
            "benign_false_positives": fp,
            "benign_fp_rate": round(fp / len(probes), 3),
        })
    return rows


# ---------------------------------------------------------------- main

def main():
    incidents = discover_incidents()
    if not incidents:
        sys.exit("no incidents with ground truth found in data/samples/")
    rules = load_rules()

    backends = ["tfidf"] + (["hybrid"] if is_available(DEFAULT_MODEL) else [])
    if "hybrid" not in backends:
        print("[warn] Ollama embedding model not reachable: running the tfidf backend only")

    with open(TECHNIQUES_PATH, encoding="utf-8") as f:
        base = json.load(f)

    result = {
        "experiment": "e_rag_coverage",
        "date": date.today().isoformat(),
        "technique_base": {
            "source": base.get("source"),
            "bundle_snapshot": base.get("bundle_snapshot"),
            "techniques": base.get("count"),
        },
        "fixed_rules": {"rule_entries": len(rules["techniques"]),
                        "distinct_techniques": len({r["technique_id"] for r in rules["techniques"]})},
        "config": {"k": K, "embedding_model": DEFAULT_MODEL, "default_thresholds": DEFAULT_THRESHOLDS},
        "incidents": [i["case_id"] for i in incidents],
        "backends": {},
        "notes": [
            "Retrieval never sees the raw log line or any label field; labels are used only for scoring.",
            "Query format, embedding text, hybrid scoring and the hybrid threshold were chosen while looking at "
            "incident_01, so incident_01 numbers are optimistic. Later incidents are the unbiased test.",
            "Retrieval scores measure similarity to a technique, not maliciousness: benign events overlap "
            "with true hits in score. The hybrid threshold 0.90 was the lowest with full assignment precision "
            "in the leave-one-out sweep; it still assigns 1 of 15 benign probes (outlook.exe -> an Office "
            "Application Startup: Outlook technique, a product-name match). See threshold_sweep.",
            "Tried and dropped: LLM query rewriting (HyDE) with local llama3.2:3b did not improve top-1 "
            "on incident_01 (0-1/15 vs 3/15), and llama3.1 8B did not fit in memory beside the embedder.",
        ],
    }

    for backend in backends:
        print(f"\n=== backend: {backend} ===")
        retriever = CachedRetriever(index=load_index(backend), k=K)
        per_incident = {}
        for inc in incidents:
            per_incident[inc["case_id"]] = {
                "events_file": inc["events_file"],
                "full_rules": full_rules(inc, rules, retriever),
                "leave_one_out": leave_one_out(inc, rules, retriever),
                "retrieval_only": retrieval_only(inc, retriever),
            }
        result["backends"][backend] = {
            "threshold": retriever.threshold,
            "incidents": per_incident,
            "benign_probes": benign_probes(retriever),
            "threshold_sweep": threshold_sweep(incidents, rules, retriever),
        }
        print_summary(backend, result["backends"][backend])

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(f"\n[+] results -> {OUT_PATH.relative_to(ROOT)}")


def print_summary(backend, r):
    print(f"threshold {r['threshold']}")
    for case_id, inc in r["incidents"].items():
        fr, loo, ro = inc["full_rules"], inc["leave_one_out"], inc["retrieval_only"]
        n = loo["labelled_events"]
        print(f"  {case_id}")
        print(f"    full rules      coverage {fr['rules_only']['event_coverage']:.0%} -> "
              f"{fr['rules_plus_rag']['event_coverage']:.0%}   technique recall "
              f"{fr['rules_only']['technique_recall']:.0%} -> {fr['rules_plus_rag']['technique_recall']:.0%}")
        print(f"    leave-one-out   rules-only exact {loo['rules_only_exact']}/{n} (uncovered {loo['rules_only_uncovered']})"
              f"  ->  +RAG exact {loo['rag_exact']}/{n}, parent {loo['rag_parent']}/{n}, "
              f"retrieval assigned {loo['rag_assigned']} ({loo['rag_assigned_wrong']} wrong);"
              f" gold in top1/3/5: {loo['in_top1']}/{loo['in_top3']}/{loo['in_top5']}")
        print(f"    retrieval only  top1 {ro['top1_exact']}/{n}  top3 {ro['top3_exact']}/{n}  top5 {ro['top5_exact']}/{n}"
              f"   (family: {ro['top1_parent']}/{ro['top3_parent']}/{ro['top5_parent']})")
    b = r["benign_probes"]
    print(f"  benign probes   assigned {b['retrieval_assigned']}/{b['probes']}  (max top-1 score {b['max_top1_score']})")
    print("  sweep  th    recovered  precision  benign-FP")
    for row in r["threshold_sweep"]:
        prec = "-" if row["loo_assignment_precision"] is None else f"{row['loo_assignment_precision']:.2f}"
        print(f"        {row['threshold']:<5} {row['loo_assigned_correct']:>3}/{row['loo_events']:<5} "
              f"{prec:>9}  {row['benign_false_positives']:>3}/{BENIGN_COUNT}")


with open(BENIGN_PATH, encoding="utf-8") as _f:
    BENIGN_COUNT = len(json.load(_f)["events"])

if __name__ == "__main__":
    main()

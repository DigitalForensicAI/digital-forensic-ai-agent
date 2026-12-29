"""Run the forensic triage pipeline across all incidents in data/samples/.

Discovers incident datasets (``correlations_incident_*.json``, falling back to
``canonical_events_incident_*.json`` or ``incident_*.csv`` when needed), pairs
each with its ground-truth JSON (``incident_*_ground_truth.json``), runs the
end-to-end pipeline (Provenance Graph -> Hypothesis -> Verifiers -> Report
build check, using ``src.agents.coordinator`` if available or the sequential
pipeline otherwise), and writes reproducible per-incident result JSONs into
``experiments/results/``.
"""

from __future__ import annotations

import argparse
import importlib
import inspect
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

if __package__ in (None, ""):
    _ROOT = str(Path(__file__).resolve().parent.parent)
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)

from experiments.metrics import (
    compute_correlation_metrics,
    compute_grounding_metrics,
    compute_verifier_metrics,
    extract_events,
)
from src.ai.verify_semantic import verify as verify_semantic
from src.detect.detect import correlate_events, load_rules
from src.graph.provenance import build_graph
from src.hypothesis_agent import build_hypothesis
from src.parser.parse import parse_csv_log
from src.report.build import build_report
from src.report.render import render
from src.verifier import verify_claims


_INCIDENT_CORR_RE = re.compile(r"^correlations_(incident_\d+)\.json$")
_INCIDENT_CANON_RE = re.compile(r"^canonical_events_(incident_\d+)\.json$")
_INCIDENT_CSV_RE = re.compile(r"^(incident_\d+)\.csv$")

_CONFIDENCE_MAP = {
    "high": 0.9,
    "medium": 0.7,
    "low": 0.4,
}


def discover_incidents(
    samples_dir: str = "data/samples",
    selected_ids: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Discover incident inputs in ``samples_dir`` paired with ground-truth files."""
    base = Path(samples_dir)
    if not base.exists():
        return []

    by_id: Dict[str, Dict[str, Any]] = {}

    for path in sorted(base.iterdir()):
        if not path.is_file():
            continue
        name = path.name

        if m := _INCIDENT_CORR_RE.match(name):
            inc_id = m.group(1)
            entry = by_id.setdefault(inc_id, {"incident_id": inc_id})
            entry["correlations_path"] = str(path)
        elif m := _INCIDENT_CANON_RE.match(name):
            inc_id = m.group(1)
            entry = by_id.setdefault(inc_id, {"incident_id": inc_id})
            entry["canonical_path"] = str(path)
        elif m := _INCIDENT_CSV_RE.match(name):
            inc_id = m.group(1)
            entry = by_id.setdefault(inc_id, {"incident_id": inc_id})
            entry["csv_path"] = str(path)

    incidents: List[Dict[str, Any]] = []
    for inc_id in sorted(by_id):
        if selected_ids and inc_id not in selected_ids:
            continue
        entry = by_id[inc_id]
        gt_path = base / f"{inc_id}_ground_truth.json"
        entry["ground_truth_path"] = str(gt_path) if gt_path.exists() else None
        if any(k in entry for k in ("correlations_path", "canonical_path", "csv_path")):
            incidents.append(entry)

    return incidents


def _load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _extract_host_from_raw(raw: Any) -> str:
    if isinstance(raw, dict):
        return str(raw.get("host", ""))
    raw_text = str(raw or "")
    fields = raw_text.split(",")
    return fields[2].strip() if len(fields) > 2 else ""


def _normalize_events_for_pipeline(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Prepare event dicts so downstream hypothesis/verifier modules handle any schema."""
    normalized: List[Dict[str, Any]] = []
    for event in events:
        ev = dict(event)
        raw = ev.get("raw", "")
        if isinstance(raw, dict):
            ev["raw"] = dict(raw)
            ev["raw"].setdefault("host", "")
        else:
            ev["raw"] = {"host": _extract_host_from_raw(raw), "text": str(raw)}

        for field in ("actor", "object", "command", "src_ip", "dst_ip", "timestamp"):
            if ev.get(field) is None:
                ev[field] = ""

        mitre_list = ev.get("mitre") or []
        if not ev.get("technique_id") and mitre_list:
            first = mitre_list[0]
            if isinstance(first, dict):
                ev["technique_id"] = first.get("technique_id", "")
                ev["technique_name"] = ev.get("technique_name") or first.get("name", "")
                ev["tactic"] = ev.get("tactic") or first.get("tactic", "")
        elif mitre_list and isinstance(mitre_list[0], dict):
            ev["tactic"] = ev.get("tactic") or mitre_list[0].get("tactic", "")

        conf = ev.get("confidence", 0.75)
        if isinstance(conf, str):
            conf = _CONFIDENCE_MAP.get(conf.strip().lower(), 0.75)
        try:
            ev["confidence"] = float(conf)
        except (TypeError, ValueError):
            ev["confidence"] = 0.75

        normalized.append(ev)
    return normalized


def _hypothesis_to_claims(hypothesis: Dict[str, Any]) -> List[Dict[str, Any]]:
    claims: List[Dict[str, Any]] = []
    for stage in hypothesis.get("stages", []):
        techniques = stage.get("techniques") or []
        technique_id = techniques[0].get("technique_id") if techniques else None
        claims.append({
            "text": stage.get("narrative", ""),
            "cited_artifact_ids": stage.get("supporting_artifact_ids", []),
            "technique_id": technique_id,
        })
    return claims


def _claims_to_verified_report_shape(
    case_id: str,
    hypothesis: Dict[str, Any],
    claims: List[Dict[str, Any]],
    verification: Dict[str, Any],
) -> Dict[str, Any]:
    """Convert verify_claims() output into the dict shape expected by src.report.build."""
    results = verification.get("claims", [])
    verified_stages = []
    unsupported_claims = []

    for i, claim in enumerate(claims):
        res = results[i] if i < len(results) else {}
        stage_meta = (
            hypothesis.get("stages", [])[i]
            if i < len(hypothesis.get("stages", []))
            else {}
        )
        verdict = res.get("verdict", "UNSUPPORTED")
        stage_entry = {
            "stage": stage_meta.get("tactic", f"Stage {i + 1}"),
            "claim": claim.get("text", ""),
            "artifact_ids": claim.get("cited_artifact_ids", []),
            "confidence": stage_meta.get("stage_confidence", "n/a"),
            "grounded": verdict == "GROUNDED",
            "missing_ids": claim.get("cited_artifact_ids", []) if verdict == "UNSUPPORTED" else [],
            "verdict": verdict,
            "grounding": res.get("grounding", 0.0),
            "detail": res.get("detail", ""),
        }
        verified_stages.append(stage_entry)
        if verdict != "GROUNDED":
            unsupported_claims.append({
                "stage": stage_entry["stage"],
                "claim": stage_entry["claim"],
                "artifact_ids": stage_entry["artifact_ids"],
                "missing_ids": stage_entry["missing_ids"],
                "status": verdict.lower(),
            })

    grounded_claims = sum(1 for r in results if r.get("verdict") == "GROUNDED")
    total_claims = len(claims)
    score = round(grounded_claims / total_claims, 3) if total_claims else 0.0
    summary = "\n".join(
        f"[{s.get('tactic', 'Unknown')}] {s.get('narrative', '')}"
        for s in hypothesis.get("stages", [])
    )

    return {
        "case_id": case_id,
        "summary": summary,
        "stages": verified_stages,
        "grounding_score": score,
        "grounded_claims": grounded_claims,
        "total_claims": total_claims,
        "unsupported_claims": unsupported_claims,
        "limitations": "Multi-dataset evaluation run.",
    }


def _call_verify_semantic(
    hypothesis: Dict[str, Any],
    events: List[Dict[str, Any]],
    mode: str,
) -> Dict[str, Any]:
    """Call verify_semantic() across pre- and post-PR #8 signatures."""
    sig = inspect.signature(verify_semantic)
    if "mode" in sig.parameters:
        return verify_semantic(hypothesis, events, mode=mode)
    result = verify_semantic(hypothesis, events)
    result.setdefault("mode", "lexical")
    result.setdefault("semantic_available", None)
    return result


def _run_verifier_probe(
    events: List[Dict[str, Any]],
    true_claims: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Run a deterministic true-vs-fabricated probe suite built from the incident's own events."""
    if not events:
        return None

    probe_claims: List[Dict[str, Any]] = []
    expected_valid: List[bool] = []

    for c in true_claims:
        probe_claims.append({
            "text": c["text"],
            "cited_artifact_ids": list(c["cited_artifact_ids"]),
            "technique_id": c.get("technique_id"),
        })
        expected_valid.append(True)

    anchor = next(
        (e for e in events if e.get("artifact_id") and e.get("technique_id")),
        events[0],
    )
    anchor_id = anchor.get("artifact_id", "evt_00001")
    anchor_blob = json.dumps(anchor).lower()

    # Probe B1: fabricated artifact ID
    probe_claims.append({
        "text": "Files were encrypted by ransomware across the host.",
        "cited_artifact_ids": ["evt_nonexistent_99999"],
        "technique_id": "T1486",
    })
    expected_valid.append(False)

    # Probe B2: real artifact ID, mismatched ransomware claim (only if not actually ransomware)
    if "ransomware" not in anchor_blob and anchor.get("technique_id") != "T1486":
        probe_claims.append({
            "text": "Ransomware encrypted system volumes and deleted shadow backups.",
            "cited_artifact_ids": [anchor_id],
            "technique_id": "T1486",
        })
        expected_valid.append(False)

    # Probe B3: real artifact ID & matching technique, exaggerated parameters not in event
    if "500" not in anchor_blob and "confidential" not in anchor_blob and "198.51.100.250" not in anchor_blob:
        probe_claims.append({
            "text": "The adversary exfiltrated over 500 confidential files to 198.51.100.250.",
            "cited_artifact_ids": [anchor_id],
            "technique_id": anchor.get("technique_id"),
        })
        expected_valid.append(False)

    claim_ver = verify_claims(probe_claims, events)
    sem_payload = {
        "stages": [
            {
                "stage": f"Probe {i + 1}",
                "claim": c["text"],
                "artifact_ids": c["cited_artifact_ids"],
            }
            for i, c in enumerate(probe_claims)
        ]
    }
    sem_lex = _call_verify_semantic(sem_payload, events, mode="lexical")
    sem_emb = _call_verify_semantic(sem_payload, events, mode="semantic")

    return {
        "expected_valid": expected_valid,
        "claim_verifier": compute_verifier_metrics(claim_ver, expected_valid=expected_valid),
        "semantic_verifier_lexical": compute_verifier_metrics(sem_lex, expected_valid=expected_valid),
        "semantic_verifier_semantic": compute_verifier_metrics(sem_emb, expected_valid=expected_valid),
    }


_CORRELATION_OUTPUT_KEYS = {
    "technique_id",
    "technique_name",
    "tactic",
    "mitre",
    "reason",
    "confidence",
    "suspicious",
    "technique_source",
    "retrieval",
    "ioc",
}


def _strip_correlation_fields(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return copies of events stripped of prior correlation fields before re-correlating."""
    return [
        {k: v for k, v in ev.items() if k not in _CORRELATION_OUTPUT_KEYS}
        if isinstance(ev, dict)
        else ev
        for ev in events
    ]


def _build_retriever(use_rag: bool, rag_backend: str = "auto") -> Optional[Any]:
    """Instantiate Nahal's RAG fallback retriever when enabled."""
    if not use_rag:
        return None
    from src.rag.fallback import Retriever

    return Retriever(backend=rag_backend)


def _load_or_correlate_incident(
    entry: Dict[str, Any],
    recorrelate: bool = False,
    retriever: Optional[Any] = None,
) -> Tuple[str, Dict[str, Any], str]:
    """Load correlated events for an incident, running parser/correlator when needed."""
    inc_id = entry["incident_id"]
    rules = load_rules()
    should_correlate = recorrelate or (retriever is not None)

    if entry.get("correlations_path") and not should_correlate:
        raw_payload = _load_json(entry["correlations_path"])
        case_id, events = extract_events(raw_payload, default_case_id=inc_id)
        has_tags = any(
            isinstance(e, dict) and ("suspicious" in e or "mitre" in e or "technique_id" in e)
            for e in events
        )
        if has_tags:
            return case_id, {"case_id": case_id, "events": events}, entry["correlations_path"]
        correlated = correlate_events(case_id, events, rules, retriever=retriever)
        return case_id, correlated, entry["correlations_path"]

    if entry.get("canonical_path"):
        raw_payload = _load_json(entry["canonical_path"])
        case_id, events = extract_events(raw_payload, default_case_id=inc_id)
        return case_id, correlate_events(case_id, events, rules, retriever=retriever), entry["canonical_path"]

    if entry.get("correlations_path"):
        raw_payload = _load_json(entry["correlations_path"])
        case_id, events = extract_events(raw_payload, default_case_id=inc_id)
        clean_events = _strip_correlation_fields(events)
        return case_id, correlate_events(case_id, clean_events, rules, retriever=retriever), entry["correlations_path"]

    csv_path = entry["csv_path"]
    canonical_events = [e.to_dict() for e in parse_csv_log(csv_path)]
    return inc_id, correlate_events(inc_id, canonical_events, rules, retriever=retriever), csv_path


def _detect_architecture() -> str:
    """Detect whether Shahal's multi-agent Coordinator module is present."""
    try:
        mod = importlib.import_module("src.agents.coordinator")
        if hasattr(mod, "Coordinator"):
            return "multi_agent"
    except ImportError:
        pass
    return "sequential_pipeline"


def _agent_verification_to_semantic_payload(
    case_id: str,
    verification: Dict[str, Any],
) -> Dict[str, Any]:
    """Extract stage-level semantic verification payload from VerificationAgent output."""
    return {
        "case_id": case_id,
        "mode": verification.get("mode"),
        "effective_mode": verification.get("effective_mode"),
        "semantic_available": verification.get("semantic_available"),
        "grounding_score": verification.get("overall_grounding_score", 0.0),
        "stages": verification.get("stage_results", []),
    }


def _select_multi_agent_input(
    entry: Dict[str, Any],
    recorrelate: bool,
    use_rag: bool,
) -> Tuple[Dict[str, Any], str]:
    """Build initial AgentState and record source_path for Coordinator.run()."""
    inc_id = entry["incident_id"]
    should_correlate = recorrelate or use_rag

    if entry.get("correlations_path") and not should_correlate:
        return {"input_path": entry["correlations_path"]}, entry["correlations_path"]

    if entry.get("canonical_path"):
        return {"input_path": entry["canonical_path"]}, entry["canonical_path"]

    if entry.get("csv_path") and should_correlate:
        return {"input_path": entry["csv_path"], "case_id": inc_id}, entry["csv_path"]

    if entry.get("correlations_path"):
        raw_payload = _load_json(entry["correlations_path"])
        case_id, events = extract_events(raw_payload, default_case_id=inc_id)
        clean_events = _strip_correlation_fields(events)
        return {"case_id": case_id, "events": clean_events}, entry["correlations_path"]

    return {"input_path": entry["csv_path"], "case_id": inc_id}, entry["csv_path"]


def _run_multi_agent_pipeline(
    entry: Dict[str, Any],
    recorrelate: bool = True,
    use_rag: bool = False,
    rag_backend: str = "auto",
) -> Dict[str, Any]:
    """Execute Shahal's 5-agent Coordinator and evaluate all verification modes."""
    from src.agents.collector_agent import CollectorAgent
    from src.agents.coordinator import Coordinator
    from src.agents.correlation_agent import CorrelationAgent
    from src.agents.graph_agent import GraphAgent
    from src.agents.hypothesis_agent import HypothesisAgent
    from src.agents.verification_agent import VerificationAgent

    initial_state, source_path = _select_multi_agent_input(entry, recorrelate, use_rag)
    corr_agent = CorrelationAgent(use_rag=use_rag, rag_backend=rag_backend)

    with tempfile.TemporaryDirectory() as tmpdir:
        graph_path = Path(tmpdir) / "graph.png"
        agents = [
            CollectorAgent(),
            corr_agent,
            GraphAgent(graph_path=graph_path.as_posix()),
            HypothesisAgent(),
            VerificationAgent(mode="legacy"),
        ]
        coordinator = Coordinator(agents)
        state = coordinator.run(initial_state)
        handoff_log = list(coordinator.handoff_log)

        base_verify_state = {
            "case_id": state["case_id"],
            "events": state["events"],
            "hypothesis": state["hypothesis"],
            "claims": state["claims"],
        }
        sem_lexical = _agent_verification_to_semantic_payload(
            state["case_id"],
            VerificationAgent(mode="lexical").run(base_verify_state)["verification"],
        )
        sem_semantic = _agent_verification_to_semantic_payload(
            state["case_id"],
            VerificationAgent(mode="semantic").run(base_verify_state)["verification"],
        )
        sem_hybrid = _agent_verification_to_semantic_payload(
            state["case_id"],
            VerificationAgent(mode="hybrid").run(base_verify_state)["verification"],
        )

        report_obj = build_report(
            state["verified"], state["events"], graph_path=state["graph_path"]
        )
        report_md = render(report_obj)

    rag_used_backend = None
    if use_rag:
        for ev in state["events"]:
            if isinstance(ev.get("retrieval"), dict) and ev["retrieval"].get("backend"):
                rag_used_backend = ev["retrieval"]["backend"]
                break
        if rag_used_backend is None:
            rag_used_backend = rag_backend

    return {
        "architecture": "multi_agent",
        "case_id": state["case_id"],
        "events": state["events"],
        "source_path": source_path,
        "graph_nodes": state["graph_node_count"],
        "graph_edges": state["graph_edge_count"],
        "hypothesis": state["hypothesis"],
        "claims": state["claims"],
        "claim_verification": state["verification"],
        "sem_lexical": sem_lexical,
        "sem_semantic": sem_semantic,
        "sem_hybrid": sem_hybrid,
        "report_rendered_chars": len(report_md),
        "handoff_log": handoff_log,
        "rag_enabled": use_rag,
        "rag_backend": rag_used_backend,
    }


def _run_sequential_pipeline(
    entry: Dict[str, Any],
    recorrelate: bool = True,
    use_rag: bool = False,
    rag_backend: str = "auto",
    retriever: Optional[Any] = None,
) -> Dict[str, Any]:
    """Fallback sequential pipeline runner when multi-agent Coordinator is not requested."""
    active_retriever = retriever if retriever is not None else _build_retriever(use_rag, rag_backend)
    case_id, corr_payload, source_path = _load_or_correlate_incident(
        entry,
        recorrelate=recorrelate,
        retriever=active_retriever,
    )
    events = corr_payload["events"]

    graph = build_graph(events)
    prepared = _normalize_events_for_pipeline(events)
    hypothesis = build_hypothesis(prepared)
    hypothesis.setdefault("case_id", case_id)
    claims = _hypothesis_to_claims(hypothesis)

    claim_verification = verify_claims(claims, events)
    sem_lexical = _call_verify_semantic(hypothesis, events, mode="lexical")
    sem_semantic = _call_verify_semantic(hypothesis, events, mode="semantic")
    sem_hybrid = _call_verify_semantic(hypothesis, events, mode="hybrid")

    verified_for_report = _claims_to_verified_report_shape(
        case_id, hypothesis, claims, claim_verification
    )
    report_obj = build_report(verified_for_report, events, graph_path="output/graph.png")
    report_md = render(report_obj)

    return {
        "architecture": "sequential_pipeline",
        "case_id": case_id,
        "events": events,
        "source_path": source_path,
        "graph_nodes": graph.number_of_nodes(),
        "graph_edges": graph.number_of_edges(),
        "hypothesis": hypothesis,
        "claims": claims,
        "claim_verification": claim_verification,
        "sem_lexical": sem_lexical,
        "sem_semantic": sem_semantic,
        "sem_hybrid": sem_hybrid,
        "report_rendered_chars": len(report_md),
        "handoff_log": None,
        "rag_enabled": active_retriever is not None,
        "rag_backend": getattr(active_retriever, "backend", None) if active_retriever is not None else None,
    }


def evaluate_single_incident(
    entry: Dict[str, Any],
    recorrelate: bool = True,
    use_rag: bool = False,
    rag_backend: str = "auto",
    retriever: Optional[Any] = None,
    architecture: str = "auto",
) -> Dict[str, Any]:
    """Run full pipeline + evaluation on one discovered incident entry."""
    inc_id = entry["incident_id"]
    chosen_arch = _detect_architecture() if architecture == "auto" else architecture

    if chosen_arch == "multi_agent" and retriever is None:
        run_data = _run_multi_agent_pipeline(
            entry,
            recorrelate=recorrelate,
            use_rag=use_rag,
            rag_backend=rag_backend,
        )
    else:
        run_data = _run_sequential_pipeline(
            entry,
            recorrelate=recorrelate,
            use_rag=use_rag,
            rag_backend=rag_backend,
            retriever=retriever,
        )

    case_id = run_data["case_id"]
    events = run_data["events"]
    gt_data = _load_json(entry["ground_truth_path"]) if entry.get("ground_truth_path") else None
    correlation_metrics = compute_correlation_metrics({"case_id": case_id, "events": events}, gt_data)

    claim_verification = run_data["claim_verification"]
    sem_lexical = run_data["sem_lexical"]
    sem_semantic = run_data["sem_semantic"]
    sem_hybrid = run_data["sem_hybrid"]
    verifier_probe = _run_verifier_probe(events, run_data["claims"])

    pipeline_stats = {
        "total_events": len(events),
        "graph_nodes": run_data["graph_nodes"],
        "graph_edges": run_data["graph_edges"],
        "hypothesis_stages": len(run_data["hypothesis"].get("stages", [])),
        "report_rendered_chars": run_data["report_rendered_chars"],
    }
    if run_data["handoff_log"] is not None:
        pipeline_stats["handoff_steps"] = len(run_data["handoff_log"])
        pipeline_stats["handoff_log"] = run_data["handoff_log"]

    return {
        "incident_id": inc_id,
        "case_id": case_id,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "architecture": run_data["architecture"],
        "rag_enabled": run_data["rag_enabled"],
        "rag_backend": run_data["rag_backend"],
        "source_path": run_data["source_path"].replace("\\", "/"),
        "ground_truth_path": entry["ground_truth_path"].replace("\\", "/") if entry.get("ground_truth_path") else None,
        "pipeline_stats": pipeline_stats,
        "correlation": correlation_metrics,
        "verifiers": {
            "claim_verifier": compute_verifier_metrics(claim_verification),
            "semantic_lexical": compute_verifier_metrics(sem_lexical),
            "semantic_embedding": compute_verifier_metrics(sem_semantic),
            "semantic_hybrid": compute_verifier_metrics(sem_hybrid),
        },
        "grounding": {
            "claim_verifier": compute_grounding_metrics(claim_verification),
            "semantic_lexical": compute_grounding_metrics(sem_lexical),
            "semantic_embedding": compute_grounding_metrics(sem_semantic),
        },
        "verifier_probe": verifier_probe,
    }


def run_all_incidents(
    samples_dir: str = "data/samples",
    results_dir: str = "experiments/results",
    selected_ids: Optional[List[str]] = None,
    recorrelate: bool = True,
    use_rag: bool = False,
    rag_backend: str = "auto",
    architecture: str = "auto",
) -> List[Dict[str, Any]]:
    """Evaluate all discovered incidents and write one JSON result file per incident."""
    incidents = discover_incidents(samples_dir=samples_dir, selected_ids=selected_ids)
    os.makedirs(results_dir, exist_ok=True)
    chosen_arch = _detect_architecture() if architecture == "auto" else architecture
    retriever = _build_retriever(use_rag, rag_backend) if chosen_arch != "multi_agent" else None

    results: List[Dict[str, Any]] = []
    for entry in incidents:
        res = evaluate_single_incident(
            entry,
            recorrelate=recorrelate,
            use_rag=use_rag,
            rag_backend=rag_backend,
            retriever=retriever,
            architecture=chosen_arch,
        )
        out_path = Path(results_dir) / f"{entry['incident_id']}.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)
        results.append(res)

    return results


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run Phase 2 multi-dataset evaluation across incidents in data/samples/."
    )
    parser.add_argument("--samples-dir", default="data/samples", help="Directory containing incident datasets")
    parser.add_argument("--results-dir", default="experiments/results", help="Directory for per-incident result JSONs")
    parser.add_argument("--incidents", nargs="*", default=None, help="Optional incident IDs (e.g. incident_01)")
    parser.add_argument("--replay-labels", action="store_true", help="Keep pre-filled labels in correlations_*.json instead of re-correlating")
    parser.add_argument("--rag", action="store_true", help="Enable Nahal's RAG fallback correlation")
    parser.add_argument("--rag-backend", default="auto", choices=["auto", "hybrid", "dense", "tfidf"], help="RAG retrieval backend")
    parser.add_argument("--architecture", default="auto", choices=["auto", "multi_agent", "sequential_pipeline"], help="Pipeline architecture to evaluate")
    args = parser.parse_args()

    results = run_all_incidents(
        samples_dir=args.samples_dir,
        results_dir=args.results_dir,
        selected_ids=args.incidents,
        recorrelate=not args.replay_labels,
        use_rag=args.rag,
        rag_backend=args.rag_backend,
        architecture=args.architecture,
    )

    if not results:
        print(f"[!] No incidents discovered in {args.samples_dir}")
        return

    print(f"Evaluated {len(results)} incident(s) -> {args.results_dir}/")
    for res in results:
        corr = res["correlation"]
        p = f"{corr['precision']:.3f}" if corr["precision"] is not None else "n/a"
        r = f"{corr['recall']:.3f}" if corr["recall"] is not None else "n/a"
        f1 = f"{corr['f1_score']:.3f}" if corr["f1_score"] is not None else "n/a"
        v_claim = res["verifiers"]["claim_verifier"]["grounding_score"]
        v_lex = res["verifiers"]["semantic_lexical"]["grounding_score"]
        v_emb = res["verifiers"]["semantic_embedding"]
        emb_note = "" if v_emb.get("semantic_available") else " [offline fallback]"
        probe = res.get("verifier_probe") or {}
        acc = (
            probe.get("claim_verifier", {}).get("verifier_accuracy")
            if probe
            else None
        )
        acc_str = f"{acc:.3f}" if acc is not None else "n/a"
        print(
            f"  {res['incident_id']}: P={p} R={r} F1={f1} | "
            f"claim_grounding={v_claim:.3f} lex={v_lex:.3f} sem={v_emb['grounding_score']:.3f}{emb_note} | "
            f"probe_acc={acc_str}"
        )


if __name__ == "__main__":
    main()

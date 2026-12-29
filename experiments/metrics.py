"""Shared evaluation metrics for Phase 2 multi-dataset experiments.

Reuses the Review 2 metric primitives from ``src.evaluation.metrics`` and adds
unified helpers for correlation coverage (including retrieval-sourced hits),
semantic/parameter verifier verdict breakdowns, and labeled verifier accuracy.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

if __package__ in (None, ""):
    _ROOT = str(Path(__file__).resolve().parent.parent)
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)

from src.evaluation.metrics import (
    compute_adversarial_metrics,
    compute_grounding_metrics as _base_compute_grounding_metrics,
    compute_mitre_metrics,
)


def extract_events(
    correlations_data: Union[Dict[str, Any], List[Dict[str, Any]]],
    default_case_id: str = "unknown",
) -> Tuple[str, List[Dict[str, Any]]]:
    """Normalize dict- or list-shaped correlation payloads into (case_id, events)."""
    if isinstance(correlations_data, list):
        return default_case_id, correlations_data
    if isinstance(correlations_data, dict):
        case_id = correlations_data.get("case_id", default_case_id)
        events = correlations_data.get("events", [])
        return case_id, events if isinstance(events, list) else []
    return default_case_id, []


def _is_retrieval_sourced(item: Dict[str, Any]) -> bool:
    """Detect whether a technique tag or event was populated via RAG retrieval."""
    return bool(
        item.get("retrieval_sourced")
        or str(item.get("technique_source", "")).lower() == "retrieval"
        or str(item.get("source", "")).lower() == "retrieval"
        or str(item.get("source_type", "")).lower() == "retrieval"
        or str(item.get("correlation_source", "")).lower() == "retrieval"
    )


def extract_detected_techniques(
    correlations_data: Union[Dict[str, Any], List[Dict[str, Any]]],
) -> List[str]:
    """Extract sorted unique uppercase MITRE technique IDs from correlated events."""
    _, events = extract_events(correlations_data)
    detected: Set[str] = set()

    for event in events:
        if not isinstance(event, dict):
            continue
        for entry in event.get("mitre") or []:
            if isinstance(entry, dict):
                tid = entry.get("technique_id") or entry.get("id")
                if tid:
                    detected.add(str(tid).strip().upper())
            elif isinstance(entry, str) and entry.strip():
                detected.add(entry.strip().upper())
        if tid := event.get("technique_id"):
            detected.add(str(tid).strip().upper())

    return sorted(detected)


def extract_correlation_breakdown(
    correlations_data: Union[Dict[str, Any], List[Dict[str, Any]]],
) -> Dict[str, Any]:
    """Summarize event counts, suspicious coverage, IOCs, and rule vs RAG hits."""
    _, events = extract_events(correlations_data)
    rule_techs: Set[str] = set()
    retrieval_techs: Set[str] = set()
    suspicious_events = 0
    ioc_events = 0

    for event in events:
        if not isinstance(event, dict):
            continue
        event_is_retrieval = _is_retrieval_sourced(event)
        mitre_list = event.get("mitre") or []
        has_mitre = False

        for entry in mitre_list:
            if isinstance(entry, dict):
                tid = entry.get("technique_id") or entry.get("id")
                if tid:
                    has_mitre = True
                    norm_tid = str(tid).strip().upper()
                    if _is_retrieval_sourced(entry) or event_is_retrieval:
                        retrieval_techs.add(norm_tid)
                    else:
                        rule_techs.add(norm_tid)
            elif isinstance(entry, str) and entry.strip():
                has_mitre = True
                norm_tid = entry.strip().upper()
                if event_is_retrieval:
                    retrieval_techs.add(norm_tid)
                else:
                    rule_techs.add(norm_tid)

        if tid := event.get("technique_id"):
            has_mitre = True
            norm_tid = str(tid).strip().upper()
            if event_is_retrieval:
                retrieval_techs.add(norm_tid)
            else:
                rule_techs.add(norm_tid)

        iocs = event.get("ioc") or []
        if iocs:
            ioc_events += 1
        if event.get("suspicious") or has_mitre or iocs:
            suspicious_events += 1

    all_techs = rule_techs | retrieval_techs
    return {
        "total_events": len(events),
        "suspicious_events": suspicious_events,
        "ioc_matched_events": ioc_events,
        "unique_techniques": len(all_techs),
        "rule_matched_techniques": sorted(rule_techs),
        "retrieval_sourced_techniques": sorted(retrieval_techs),
        "retrieval_only_techniques": sorted(retrieval_techs - rule_techs),
    }


def _extract_expected_techniques(
    ground_truth_data: Optional[Union[Dict[str, Any], List[Any]]],
) -> List[Any]:
    """Extract expected techniques from incident_01-style or stages-based ground truth."""
    if isinstance(ground_truth_data, list):
        return ground_truth_data
    if not isinstance(ground_truth_data, dict):
        return []

    direct = ground_truth_data.get("expected_techniques") or []
    if direct:
        return direct

    from_stages: List[Any] = []
    for stage in ground_truth_data.get("stages") or []:
        if isinstance(stage, dict):
            from_stages.extend(stage.get("techniques") or [])
    return from_stages


def compute_correlation_metrics(
    correlations_data: Union[Dict[str, Any], List[Dict[str, Any]]],
    ground_truth_data: Optional[Union[Dict[str, Any], List[Any]]] = None,
) -> Dict[str, Any]:
    """Compute MITRE P/R/F1 against ground truth (if available) plus breakdown."""
    detected = extract_detected_techniques(correlations_data)
    breakdown = extract_correlation_breakdown(correlations_data)
    truth_list = _extract_expected_techniques(ground_truth_data)

    if not truth_list:
        return {
            "ground_truth_available": False,
            "precision": None,
            "recall": None,
            "f1_score": None,
            "true_positives": None,
            "false_positives": None,
            "false_negatives": None,
            "detected_techniques": detected,
            "expected_techniques": [],
            "tp_techniques": [],
            "fp_techniques": [],
            "fn_techniques": [],
            "comparison_table": [],
            "breakdown": breakdown,
        }

    mitre_metrics = compute_mitre_metrics(detected, truth_list)
    return {
        "ground_truth_available": True,
        **mitre_metrics,
        "breakdown": breakdown,
    }


def _normalize_verdict(entry: Dict[str, Any]) -> str:
    """Map both verifier.py and verify_semantic.py entries to grounded/mismatched/unsupported."""
    raw_verdict = str(entry.get("verdict") or "").strip().upper()
    if raw_verdict == "GROUNDED":
        return "grounded"
    if raw_verdict == "MISMATCHED":
        return "mismatched"
    if raw_verdict == "UNSUPPORTED":
        return "unsupported"

    raw_status = str(entry.get("status") or entry.get("classification") or "").strip().lower()
    if raw_status == "grounded":
        return "grounded"
    if raw_status in ("weak", "mismatched"):
        return "mismatched"
    if raw_status == "unsupported":
        return "unsupported"

    return "grounded" if entry.get("grounded") else "unsupported"


def _compute_labeled_accuracy(
    verdicts: List[str],
    expected_valid: List[bool],
) -> Dict[str, Any]:
    """Compute binary verifier accuracy, catch rate, and false alarm rate."""
    true_accepts = false_accepts = true_rejects = false_rejects = 0
    for verdict, is_valid in zip(verdicts, expected_valid):
        accepted = verdict == "grounded"
        if is_valid and accepted:
            true_accepts += 1
        elif not is_valid and accepted:
            false_accepts += 1
        elif not is_valid and not accepted:
            true_rejects += 1
        else:
            false_rejects += 1

    total = len(expected_valid)
    invalid_total = true_rejects + false_accepts
    valid_total = true_accepts + false_rejects

    return {
        "labeled_claims": total,
        "true_accepts": true_accepts,
        "false_accepts": false_accepts,
        "true_rejects": true_rejects,
        "false_rejects": false_rejects,
        "verifier_accuracy": round((true_accepts + true_rejects) / total, 3) if total else None,
        "catch_rate": round(true_rejects / invalid_total, 3) if invalid_total else None,
        "false_alarm_rate": round(false_rejects / valid_total, 3) if valid_total else None,
    }


def _normalize_verified_payload(verified_data: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure stage entries expose artifact_ids/claim aliases for grounding metrics."""
    if not isinstance(verified_data, dict) or "stages" not in verified_data:
        return verified_data
    normalized_stages = []
    for stage in verified_data.get("stages") or []:
        if not isinstance(stage, dict):
            continue
        s = dict(stage)
        if not s.get("artifact_ids") and s.get("supporting_artifact_ids") is not None:
            s["artifact_ids"] = s.get("supporting_artifact_ids") or []
        if not s.get("claim") and s.get("narrative") is not None:
            s["claim"] = s.get("narrative", "")
        normalized_stages.append(s)
    return {**verified_data, "stages": normalized_stages}


def compute_grounding_metrics(verified_data: Dict[str, Any]) -> Dict[str, Any]:
    """Compute grounding metrics with support for both artifact_ids and supporting_artifact_ids."""
    return _base_compute_grounding_metrics(_normalize_verified_payload(verified_data))


def compute_verifier_metrics(
    verified_data: Dict[str, Any],
    expected_valid: Optional[List[bool]] = None,
) -> Dict[str, Any]:
    """Summarize verdict distribution, grounding metrics, parameter checks, and optional accuracy."""
    normalized_data = _normalize_verified_payload(verified_data)
    entries = normalized_data.get("claims")
    if not isinstance(entries, list):
        entries = normalized_data.get("stages") or []

    grounding = compute_grounding_metrics(normalized_data)
    verdicts = [_normalize_verdict(e) for e in entries if isinstance(e, dict)]

    grounded_count = sum(1 for v in verdicts if v == "grounded")
    mismatched_count = sum(1 for v in verdicts if v == "mismatched")
    unsupported_count = sum(1 for v in verdicts if v == "unsupported")
    total_claims = len(verdicts)

    param_entries = [
        e["parameter_check"]
        for e in entries
        if isinstance(e, dict) and isinstance(e.get("parameter_check"), dict)
    ]
    param_passed = sum(1 for p in param_entries if p.get("passed"))

    accuracy_info: Dict[str, Any] = {
        "labeled_claims": 0,
        "true_accepts": None,
        "false_accepts": None,
        "true_rejects": None,
        "false_rejects": None,
        "verifier_accuracy": None,
        "catch_rate": None,
        "false_alarm_rate": None,
    }
    if expected_valid is not None and len(expected_valid) == len(verdicts) and len(verdicts) > 0:
        accuracy_info = _compute_labeled_accuracy(verdicts, expected_valid)

    return {
        "total_claims": total_claims,
        "grounded_claims": grounded_count,
        "mismatched_claims": mismatched_count,
        "unsupported_claims": unsupported_count,
        "verdict_counts": {
            "grounded": grounded_count,
            "mismatched": mismatched_count,
            "unsupported": unsupported_count,
        },
        "grounding_score": grounding["grounding_score"],
        "citation_validity_rate": grounding["citation_validity_rate"],
        "parameter_checks_total": len(param_entries),
        "parameter_checks_passed": param_passed,
        "mode": verified_data.get("mode"),
        "semantic_available": verified_data.get("semantic_available"),
        **accuracy_info,
    }


def evaluate_incident(
    case_id: str,
    correlations_data: Union[Dict[str, Any], List[Dict[str, Any]]],
    verified_data: Dict[str, Any],
    ground_truth_data: Optional[Union[Dict[str, Any], List[Any]]] = None,
    expected_valid: Optional[List[bool]] = None,
    adversarial_data: Optional[Union[Dict[str, Any], List[Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """Build a complete metric bundle for one evaluated incident."""
    normalized_verified = _normalize_verified_payload(verified_data)
    correlation = compute_correlation_metrics(correlations_data, ground_truth_data)
    grounding = compute_grounding_metrics(normalized_verified)
    verifier = compute_verifier_metrics(normalized_verified, expected_valid=expected_valid)
    adversarial = (
        compute_adversarial_metrics(adversarial_data)
        if adversarial_data is not None
        else None
    )

    return {
        "case_id": case_id,
        "correlation": correlation,
        "grounding": grounding,
        "verifier": verifier,
        "adversarial": adversarial,
    }


def _load_json_if_exists(path: str) -> Optional[Any]:
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    """Smoke check shared metrics on the existing validated incident_01 fixtures."""
    corr_path = "data/samples/correlations_incident_01.json"
    gt_path = "data/samples/incident_01_ground_truth.json"
    ver_path = "data/samples/verification_sample.json"
    adv_path = "data/samples/adversarial_results.json"

    corr_data = _load_json_if_exists(corr_path)
    gt_data = _load_json_if_exists(gt_path)
    ver_data = _load_json_if_exists(ver_path) or {"stages": []}
    adv_data = _load_json_if_exists(adv_path)

    if corr_data is None:
        raise FileNotFoundError(f"Expected validated incident fixture at {corr_path}")

    # verification_sample.json contains 2 true baseline claims followed by 3 fabricated probes
    sample_labels = [True, True, False, False, False] if len(ver_data.get("claims", [])) == 5 else None
    bundle = evaluate_incident(
        case_id="incident_01",
        correlations_data=corr_data,
        verified_data=ver_data,
        ground_truth_data=gt_data,
        expected_valid=sample_labels,
        adversarial_data=adv_data,
    )
    print(json.dumps(bundle, indent=2))


if __name__ == "__main__":
    main()

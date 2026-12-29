"""Unit tests for Phase 2 multi-dataset evaluation modules (Devkrishna)."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from experiments.metrics import (
    compute_correlation_metrics,
    compute_verifier_metrics,
    evaluate_incident,
    extract_correlation_breakdown,
    extract_detected_techniques,
)
from experiments.run_all_incidents import (
    discover_incidents,
    evaluate_single_incident,
    run_all_incidents,
)
from experiments.summary_table import (
    build_summary_rows,
    load_incident_results,
    render_markdown_table,
    write_csv,
)


class TestExperimentsMetrics(unittest.TestCase):
    def test_extract_detected_techniques_handles_dict_and_list(self):
        events = [
            {
                "artifact_id": "evt_1",
                "technique_id": "t1059.001",
                "mitre": [{"technique_id": "T1059.001"}, {"technique_id": "T1105"}],
            },
            {
                "artifact_id": "evt_2",
                "mitre": ["T1041"],
            },
        ]
        self.assertEqual(
            extract_detected_techniques({"case_id": "c1", "events": events}),
            ["T1041", "T1059.001", "T1105"],
        )
        self.assertEqual(
            extract_detected_techniques(events),
            ["T1041", "T1059.001", "T1105"],
        )

    def test_correlation_breakdown_tracks_retrieval_sourced_hits(self):
        corr = {
            "case_id": "c_rag",
            "events": [
                {
                    "artifact_id": "evt_1",
                    "suspicious": True,
                    "mitre": [{"technique_id": "T1059.001"}],
                    "ioc": [],
                },
                {
                    "artifact_id": "evt_2",
                    "suspicious": True,
                    "technique_source": "retrieval",
                    "mitre": [{"technique_id": "T1082", "source": "retrieval"}],
                    "ioc": ["185.23.44.9"],
                },
                {
                    "artifact_id": "evt_3",
                    "suspicious": False,
                    "mitre": [],
                    "ioc": [],
                },
            ],
        }
        breakdown = extract_correlation_breakdown(corr)
        self.assertEqual(breakdown["total_events"], 3)
        self.assertEqual(breakdown["suspicious_events"], 2)
        self.assertEqual(breakdown["ioc_matched_events"], 1)
        self.assertEqual(breakdown["rule_matched_techniques"], ["T1059.001"])
        self.assertEqual(breakdown["retrieval_sourced_techniques"], ["T1082"])
        self.assertEqual(breakdown["retrieval_only_techniques"], ["T1082"])

    def test_compute_correlation_metrics_without_ground_truth_stays_honest(self):
        corr = {"case_id": "no_gt", "events": [{"artifact_id": "evt_1", "technique_id": "T1059.001"}]}
        res = compute_correlation_metrics(corr, ground_truth_data=None)
        self.assertFalse(res["ground_truth_available"])
        self.assertIsNone(res["precision"])
        self.assertIsNone(res["recall"])
        self.assertIsNone(res["f1_score"])
        self.assertEqual(res["detected_techniques"], ["T1059.001"])

    def test_compute_correlation_metrics_supports_stages_ground_truth(self):
        corr = {
            "case_id": "inc_x",
            "events": [
                {"artifact_id": "evt_1", "technique_id": "T1059.001"},
                {"artifact_id": "evt_2", "technique_id": "T1082"},
            ],
        }
        gt = {
            "incident_id": "inc_x",
            "stages": [
                {"tactic": "Execution", "techniques": [{"technique_id": "T1059.001"}]},
                {"tactic": "Impact", "techniques": [{"technique_id": "T1486"}]},
            ],
        }
        res = compute_correlation_metrics(corr, gt)
        self.assertTrue(res["ground_truth_available"])
        self.assertEqual(res["true_positives"], 1)
        self.assertEqual(res["false_positives"], 1)
        self.assertEqual(res["false_negatives"], 1)
        self.assertEqual(res["precision"], 0.5)
        self.assertEqual(res["recall"], 0.5)

    def test_compute_verifier_metrics_stages_and_labeled_accuracy(self):
        verified = {
            "case_id": "c_ver",
            "mode": "semantic",
            "semantic_available": True,
            "stages": [
                {
                    "tactic": "Execution",
                    "artifact_ids": ["evt_1"],
                    "status": "grounded",
                    "missing_ids": [],
                    "parameter_check": {"passed": True},
                },
                {
                    "tactic": "Impact",
                    "artifact_ids": ["evt_2"],
                    "status": "weak",
                    "missing_ids": [],
                    "parameter_check": {"passed": False},
                },
                {
                    "tactic": "Exfiltration",
                    "artifact_ids": ["evt_999"],
                    "status": "unsupported",
                    "missing_ids": ["evt_999"],
                    "parameter_check": {"passed": False},
                },
            ],
        }
        res = compute_verifier_metrics(verified, expected_valid=[True, False, False])
        self.assertEqual(res["total_claims"], 3)
        self.assertEqual(res["grounded_claims"], 1)
        self.assertEqual(res["mismatched_claims"], 1)
        self.assertEqual(res["unsupported_claims"], 1)
        self.assertEqual(res["parameter_checks_total"], 3)
        self.assertEqual(res["parameter_checks_passed"], 1)
        self.assertEqual(res["verifier_accuracy"], 1.0)
        self.assertEqual(res["catch_rate"], 1.0)
        self.assertEqual(res["false_alarm_rate"], 0.0)

    def test_incident_01_validated_baseline_metrics(self):
        with open("data/samples/correlations_incident_01.json", "r", encoding="utf-8") as f:
            corr = json.load(f)
        with open("data/samples/incident_01_ground_truth.json", "r", encoding="utf-8") as f:
            gt = json.load(f)
        with open("data/samples/verification_sample.json", "r", encoding="utf-8") as f:
            ver = json.load(f)
        with open("data/samples/adversarial_results.json", "r", encoding="utf-8") as f:
            adv = json.load(f)

        bundle = evaluate_incident(
            case_id="incident_01",
            correlations_data=corr,
            verified_data=ver,
            ground_truth_data=gt,
            expected_valid=[True, True, False, False, False],
            adversarial_data=adv,
        )
        self.assertTrue(bundle["correlation"]["ground_truth_available"])
        self.assertEqual(bundle["correlation"]["precision"], 1.0)
        self.assertEqual(bundle["correlation"]["recall"], 1.0)
        self.assertEqual(bundle["correlation"]["f1_score"], 1.0)
        self.assertEqual(bundle["verifier"]["verifier_accuracy"], 1.0)
        self.assertEqual(bundle["adversarial"]["verifier_catch_rate"], 1.0)


class TestRunAllIncidents(unittest.TestCase):
    def test_discover_incidents_finds_incident_01_and_pairs_ground_truth(self):
        incidents = discover_incidents("data/samples")
        ids = [i["incident_id"] for i in incidents]
        self.assertIn("incident_01", ids)
        inc01 = next(i for i in incidents if i["incident_id"] == "incident_01")
        self.assertTrue(inc01["correlations_path"].endswith("correlations_incident_01.json"))
        self.assertTrue(inc01["ground_truth_path"].endswith("incident_01_ground_truth.json"))

    def test_run_all_incidents_handles_multi_incident_temp_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            samples = Path(tmp) / "samples"
            results = Path(tmp) / "results"
            samples.mkdir()

            # Synthetic list-formatted incident_02 without ground truth
            inc2_events = [
                {
                    "artifact_id": "evt_00001",
                    "timestamp": "2024-03-01T10:00:00Z",
                    "event_type": "process_creation",
                    "actor": "user2",
                    "object": "powershell.exe",
                    "command": "powershell.exe -enc AAAA",
                    "raw": "1,2024-03-01T10:00:00Z,HOST2,Sysmon,1,powershell.exe",
                    "suspicious": True,
                    "technique_id": "T1059.001",
                    "technique_name": "PowerShell",
                    "confidence": 0.9,
                    "mitre": [{"technique_id": "T1059.001", "name": "PowerShell"}],
                }
            ]
            with open(samples / "correlations_incident_02.json", "w", encoding="utf-8") as f:
                json.dump(inc2_events, f)

            out = run_all_incidents(samples_dir=str(samples), results_dir=str(results))
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0]["incident_id"], "incident_02")
            self.assertFalse(out[0]["correlation"]["ground_truth_available"])
            self.assertIsNone(out[0]["correlation"]["precision"])
            self.assertTrue((results / "incident_02.json").exists())
            self.assertEqual(out[0]["verifier_probe"]["claim_verifier"]["catch_rate"], 1.0)

    def test_evaluate_incident_01_end_to_end(self):
        incidents = discover_incidents("data/samples", selected_ids=["incident_01"])
        self.assertEqual(len(incidents), 1)
        res = evaluate_single_incident(incidents[0])
        self.assertEqual(res["architecture"], "multi_agent")
        self.assertEqual(res["pipeline_stats"]["handoff_steps"], 5)
        self.assertEqual(res["correlation"]["precision"], 1.0)
        self.assertEqual(res["correlation"]["recall"], 1.0)
        self.assertEqual(res["correlation"]["f1_score"], 1.0)
        self.assertEqual(res["verifiers"]["claim_verifier"]["grounding_score"], 1.0)
        self.assertEqual(res["verifiers"]["semantic_lexical"]["citation_validity_rate"], 1.0)
        self.assertEqual(res["verifier_probe"]["claim_verifier"]["verifier_accuracy"], 1.0)

    def test_evaluate_incident_01_with_rag_tfidf_flag(self):
        incidents = discover_incidents("data/samples", selected_ids=["incident_01"])
        res = evaluate_single_incident(incidents[0], use_rag=True, rag_backend="tfidf")
        self.assertEqual(res["architecture"], "multi_agent")
        self.assertTrue(res["rag_enabled"])
        self.assertEqual(res["rag_backend"], "tfidf")
        self.assertEqual(res["correlation"]["precision"], 1.0)
        self.assertEqual(res["correlation"]["recall"], 1.0)

    def test_evaluate_incident_01_sequential_matches_multi_agent(self):
        incidents = discover_incidents("data/samples", selected_ids=["incident_01"])
        ma = evaluate_single_incident(incidents[0], architecture="multi_agent")
        seq = evaluate_single_incident(incidents[0], architecture="sequential_pipeline")
        self.assertEqual(ma["correlation"]["precision"], seq["correlation"]["precision"])
        self.assertEqual(ma["correlation"]["recall"], seq["correlation"]["recall"])
        self.assertEqual(ma["correlation"]["f1_score"], seq["correlation"]["f1_score"])
        self.assertEqual(
            ma["verifiers"]["claim_verifier"]["grounding_score"],
            seq["verifiers"]["claim_verifier"]["grounding_score"],
        )
        self.assertEqual(
            ma["verifiers"]["semantic_lexical"]["grounding_score"],
            seq["verifiers"]["semantic_lexical"]["grounding_score"],
        )


class TestSummaryTable(unittest.TestCase):
    def test_summary_table_renders_multi_incident_markdown_and_csv(self):
        sample_results = [
            {
                "incident_id": "incident_01",
                "architecture": "sequential_pipeline",
                "pipeline_stats": {"total_events": 15},
                "correlation": {
                    "ground_truth_available": True,
                    "precision": 1.0,
                    "recall": 1.0,
                    "f1_score": 1.0,
                    "true_positives": 11,
                    "fp_techniques": [],
                    "fn_techniques": [],
                    "detected_techniques": ["T1059.001"],
                    "expected_techniques": ["T1059.001"],
                    "breakdown": {"retrieval_only_techniques": []},
                },
                "verifiers": {
                    "claim_verifier": {
                        "grounding_score": 1.0,
                        "verdict_counts": {"grounded": 6, "mismatched": 0, "unsupported": 0},
                    },
                    "semantic_lexical": {"grounding_score": 0.333},
                    "semantic_embedding": {"grounding_score": 1.0, "semantic_available": True},
                },
                "verifier_probe": {
                    "claim_verifier": {"verifier_accuracy": 1.0, "catch_rate": 1.0}
                },
            },
            {
                "incident_id": "incident_02",
                "architecture": "sequential_pipeline",
                "pipeline_stats": {"total_events": 10},
                "correlation": {
                    "ground_truth_available": False,
                    "precision": None,
                    "recall": None,
                    "f1_score": None,
                    "detected_techniques": ["T1059.001"],
                    "expected_techniques": [],
                    "breakdown": {"retrieval_only_techniques": ["T1082"]},
                },
                "verifiers": {
                    "claim_verifier": {
                        "grounding_score": 0.5,
                        "verdict_counts": {"grounded": 1, "mismatched": 1, "unsupported": 0},
                    },
                    "semantic_lexical": {"grounding_score": 0.5},
                    "semantic_embedding": {"grounding_score": 0.5, "semantic_available": False},
                },
                "verifier_probe": {
                    "claim_verifier": {"verifier_accuracy": 0.8, "catch_rate": 1.0}
                },
            },
        ]

        with tempfile.TemporaryDirectory() as tmp:
            res_dir = Path(tmp) / "results"
            res_dir.mkdir()
            for r in sample_results:
                with open(res_dir / f"{r['incident_id']}.json", "w", encoding="utf-8") as f:
                    json.dump(r, f)

            loaded = load_incident_results(str(res_dir))
            self.assertEqual([r["incident_id"] for r in loaded], ["incident_01", "incident_02"])

            rows = build_summary_rows(loaded)
            self.assertEqual(rows[1]["rag_only_hits"], 1)
            self.assertIn("(fallback)", rows[1]["semantic_display"])

            md = render_markdown_table(loaded)
            self.assertIn("| incident_01 |", md)
            self.assertIn("| incident_02 |", md)
            self.assertIn("| **Mean** |", md)

            csv_path = Path(tmp) / "summary.csv"
            write_csv(loaded, str(csv_path))
            self.assertTrue(csv_path.exists())
            self.assertIn("incident_02", csv_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

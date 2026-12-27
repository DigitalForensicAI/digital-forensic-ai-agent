"""Unit tests for Phase 2 multi-dataset evaluation modules (Devkrishna)."""

import json
import unittest

from experiments.metrics import (
    compute_correlation_metrics,
    compute_verifier_metrics,
    evaluate_incident,
    extract_correlation_breakdown,
    extract_detected_techniques,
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
                    "mitre": [{"technique_id": "T1082", "retrieval_sourced": True}],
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


if __name__ == "__main__":
    unittest.main()

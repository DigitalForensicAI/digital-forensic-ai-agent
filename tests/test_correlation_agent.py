"""Tests for the multi-agent correlation wrapper."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from src.agents.collector_agent import CollectorAgent
from src.agents.coordinator import Coordinator
from src.agents.correlation_agent import CorrelationAgent
from src.detect.detect import correlate_from_file


SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"


def load_fixture(name):
    with (SAMPLES / name).open(encoding="utf-8") as f:
        return json.load(f)


class TestCorrelationAgent(unittest.TestCase):
    def test_collector_and_correlation_match_validated_fixture(self):
        expected = load_fixture("correlations_incident_01.json")
        result = Coordinator([CollectorAgent(), CorrelationAgent()]).run({
            "case_id": "incident_01",
            "input_path": str(SAMPLES / "incident_01.csv"),
            "config": {"use_rag": False},
        })
        self.assertEqual(result["case_id"], expected["case_id"])
        self.assertEqual(result["events"], expected["events"])
        self.assertEqual(result["config"], {"use_rag": False})
        self.assertEqual(json.loads(json.dumps(result)), result)

    def test_default_rules_match_sequential_engine_without_rag(self):
        initial = load_fixture("canonical_events_incident_01.json")
        expected = correlate_from_file(
            str(SAMPLES / "canonical_events_incident_01.json")
        )
        original = json.loads(json.dumps(initial))
        with patch("src.rag.fallback.Retriever") as retriever:
            actual = CorrelationAgent().run(initial)
        retriever.assert_not_called()
        self.assertEqual(actual, expected)
        self.assertEqual(initial, original)
        self.assertTrue(all("retrieval" not in e for e in actual["events"]))

    def test_existing_correlations_and_retrieval_metadata_preserved(self):
        state = load_fixture("correlations_incident_01.json")
        state["events"][0]["technique_source"] = "retrieval"
        state["events"][0]["retrieval"] = {"assigned": True}
        state["custom_key"] = "preserve me"
        expected = json.loads(json.dumps(state))
        actual = CorrelationAgent().run(state)
        self.assertEqual(actual, expected)
        self.assertEqual(state, expected)

    def test_legacy_mitre_and_ioc_only_fixture_is_completed(self):
        state = load_fixture("correlations.json")
        result = CorrelationAgent().run(state)
        self.assertEqual(
            [e["artifact_id"] for e in state["events"]],
            [e["artifact_id"] for e in result["events"]],
        )
        self.assertTrue(all(
            {"suspicious", "technique_id", "technique_name", "confidence"}
            <= set(e) for e in result["events"]
        ))

    def test_rag_keeps_rule_matches_and_attaches_candidates(self):
        canonical = load_fixture("canonical_events_incident_01.json")
        benign = load_fixture("rag_benign_probes.json")["events"][0]
        canonical["events"].append(benign)
        result = CorrelationAgent(
            use_rag=True, rag_backend="tfidf"
        ).run(canonical)

        first = result["events"][0]
        self.assertEqual(first["technique_id"], "T1059.001")
        self.assertEqual(first["technique_source"], "rule")
        self.assertNotIn("retrieval", first)

        last = result["events"][-1]
        self.assertEqual(last["artifact_id"], benign["artifact_id"])
        self.assertEqual(last["retrieval"]["backend"], "tfidf")
        self.assertEqual(len(last["retrieval"]["candidates"]), 3)

    def test_rag_assignment_preserves_nahals_audit_fields(self):
        # Controlled wrapper test: no rules and a permissive threshold to
        # exercise the assignment path, not a production detection setting.
        event = {
            "artifact_id": "test_rag_01",
            "event_type": "process_access",
            "object": "C:\\Windows\\System32\\lsass.exe",
        }
        no_rules = {"techniques": [], "known_iocs": {}}
        with patch("src.agents.correlation_agent.load_rules", return_value=no_rules):
            result = CorrelationAgent(
                use_rag=True, rag_backend="tfidf", rag_threshold=0.0
            ).run({"case_id": "test", "events": [event]})
        correlated = result["events"][0]
        self.assertEqual(correlated["technique_source"], "retrieval")
        self.assertTrue(correlated["retrieval"]["assigned"])
        self.assertEqual(correlated["mitre"][0]["source"], "retrieval")
        self.assertEqual(
            correlated["technique_id"],
            correlated["retrieval"]["candidates"][0]["technique_id"],
        )

    def test_rag_requires_canonical_input_for_new_run(self):
        with self.assertRaisesRegex(ValueError, "provide canonical events"):
            CorrelationAgent(use_rag=True).run(
                load_fixture("correlations_incident_01.json")
            )

    def test_mixed_canonical_and_correlated_events_rejected(self):
        raw = load_fixture("canonical_events_incident_01.json")["events"][0]
        correlated = load_fixture("correlations_incident_01.json")["events"][1]
        with self.assertRaisesRegex(ValueError, "Do not mix"):
            CorrelationAgent().run({
                "case_id": "incident_01", "events": [raw, correlated],
            })

    def test_empty_events_pass_through(self):
        initial = {"case_id": "empty", "events": []}
        self.assertEqual(CorrelationAgent().run(initial), initial)

    def test_missing_events_rejected(self):
        with self.assertRaisesRegex(ValueError, "requires an events list"):
            CorrelationAgent().run({"case_id": "test"})

    def test_duplicate_artifact_ids_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate artifact_id"):
            CorrelationAgent().run({
                "case_id": "test", "events": [
                    {"artifact_id": "evt_1"}, {"artifact_id": "evt_1"},
                ],
            })


if __name__ == "__main__":
    unittest.main()

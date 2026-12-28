"""Verify the Hypothesis Agent preserves Review 2 reconstruction behaviour."""

import json
from pathlib import Path
import tempfile
import unittest

from main import hypothesis_to_claims, prepare_hypothesis_events
from src.agents.collector_agent import CollectorAgent
from src.agents.coordinator import AgentExecutionError, Coordinator
from src.agents.correlation_agent import CorrelationAgent
from src.agents.graph_agent import GraphAgent
from src.agents.hypothesis_agent import HypothesisAgent
from src.hypothesis_agent import build_hypothesis


SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"


def load_fixture(name):
    with (SAMPLES / name).open(encoding="utf-8") as f:
        return json.load(f)


class TestHypothesisAgent(unittest.TestCase):
    def setUp(self):
        self.agent = HypothesisAgent()

    def test_four_agent_chain_matches_sequential_reconstruction(self):
        expected = load_fixture("correlations_incident_01.json")
        sequential = build_hypothesis(
            prepare_hypothesis_events(expected["events"])
        )

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "graph.png"
            result = Coordinator([
                CollectorAgent(),
                CorrelationAgent(),
                GraphAgent(str(path)),
                self.agent,
            ]).run({
                "case_id": "incident_01",
                "input_path": str(SAMPLES / "incident_01.csv"),
            })

            self.assertTrue(path.is_file())

        self.assertEqual(result["events"], expected["events"])
        self.assertEqual(result["hypothesis"], sequential)
        self.assertEqual(result["claims"], hypothesis_to_claims(sequential))
        self.assertEqual(result["graph_node_count"], 17)
        self.assertEqual(result["graph_edge_count"], 10)

    def test_citations_are_traceable_to_evidence(self):
        initial = load_fixture("correlations_incident_01.json")
        result = self.agent.run(initial)
        ids = {e["artifact_id"] for e in initial["events"]}

        stages = result["hypothesis"]["stages"]
        claims = result["claims"]
        self.assertTrue(stages)
        self.assertEqual(len(claims), len(stages))

        for stage, claim in zip(stages, claims):
            self.assertTrue(claim["text"])
            self.assertTrue(claim["cited_artifact_ids"])
            self.assertEqual(
                claim["cited_artifact_ids"], stage["supporting_artifact_ids"]
            )
            self.assertTrue(set(claim["cited_artifact_ids"]).issubset(ids))
            self.assertEqual(claim["text"], stage["narrative"])

    def test_original_evidence_and_state_metadata_are_preserved(self):
        initial = load_fixture("correlations_incident_01.json")
        initial["graph_text"] = "existing graph evidence"
        initial["custom_key"] = "keep"
        original = json.loads(json.dumps(initial))

        result = self.agent.run(initial)

        self.assertEqual(initial, original)
        self.assertEqual(result["events"], original["events"])
        self.assertEqual(result["graph_text"], original["graph_text"])
        self.assertEqual(result["custom_key"], original["custom_key"])
        self.assertEqual(json.loads(json.dumps(result)), result)

    def test_retrieval_sourced_tactic_is_retained(self):
        # Synthetic correlated event to exercise the existing tactic fallback.
        event = {
            "artifact_id": "test_rag_01",
            "timestamp": "2020-01-01T00:00:00Z",
            "actor": "user",
            "object": "host_inventory",
            "event_type": "process_creation",
            "raw": {"host": "HOST1"},
            "suspicious": True,
            "technique_id": "T1082",
            "technique_name": "System Information Discovery",
            "technique_source": "retrieval",
            "tactic": "Discovery",
            "confidence": 0.5,
        }
        result = self.agent.run({"case_id": "rag_test", "events": [event]})
        stage = result["hypothesis"]["stages"][0]

        self.assertEqual(stage["tactic"], "Discovery")
        self.assertEqual(stage["stage_confidence"], 0.5)
        self.assertEqual(stage["supporting_artifact_ids"], ["test_rag_01"])
        self.assertIn("HOST1", stage["narrative"])
        self.assertEqual(result["events"][0]["technique_source"], "retrieval")

    def test_benign_evidence_does_not_generate_stages(self):
        initial = {"case_id": "benign", "events": [
            {"artifact_id": "benign_1", "suspicious": False}
        ]}
        result = self.agent.run(initial)
        self.assertEqual(result["hypothesis"]["total_events_considered"], 1)
        self.assertEqual(result["hypothesis"]["total_suspicious_events"], 0)
        self.assertEqual(result["hypothesis"]["stages"], [])
        self.assertEqual(result["claims"], [])

    def test_empty_case_has_no_claims(self):
        result = self.agent.run({"case_id": "empty", "events": []})
        self.assertEqual(result["hypothesis"]["total_events_considered"], 0)
        self.assertEqual(result["hypothesis"]["stages"], [])
        self.assertEqual(result["claims"], [])

    def test_missing_events_stops_coordinator(self):
        with self.assertRaises(AgentExecutionError) as exc_info:
            Coordinator([self.agent]).run({"case_id": "invalid"})
        self.assertIn("HypothesisAgent", str(exc_info.exception))
        self.assertIsInstance(exc_info.exception.__cause__, ValueError)

    def test_uncorrelated_events_rejected(self):
        with self.assertRaisesRegex(ValueError, "requires correlated events"):
            self.agent.run(load_fixture("canonical_events_incident_01.json"))

    def test_duplicate_artifact_ids_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate artifact_id"):
            self.agent.run({
                "case_id": "invalid",
                "events": [
                    {"artifact_id": "evt_1", "suspicious": False},
                    {"artifact_id": "evt_1", "suspicious": False},
                ],
            })

    def test_incomplete_suspicious_event_rejected(self):
        with self.assertRaisesRegex(ValueError, "is missing"):
            self.agent.run({
                "case_id": "invalid",
                "events": [{"artifact_id": "evt_1", "suspicious": True}],
            })


if __name__ == "__main__":
    unittest.main()

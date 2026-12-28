"""Unit and integration tests for the provenance Graph Agent."""

import json
from pathlib import Path
import tempfile
import unittest

from src.agents.collector_agent import CollectorAgent
from src.agents.coordinator import AgentExecutionError, Coordinator
from src.agents.correlation_agent import CorrelationAgent
from src.agents.graph_agent import GraphAgent
from src.graph.provenance import build_graph, graph_to_text


SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"


def load_fixture(name):
    with (SAMPLES / name).open(encoding="utf-8") as f:
        return json.load(f)


class TestGraphAgent(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.graph_path = Path(self.temp_dir.name) / "output" / "graph.png"
        self.agent = GraphAgent(str(self.graph_path))

    def assert_valid_png(self):
        self.assertTrue(self.graph_path.is_file())
        self.assertGreater(self.graph_path.stat().st_size, 8)
        with self.graph_path.open("rb") as f:
            self.assertEqual(f.read(8), b"\x89PNG\r\n\x1a\n")

    def test_three_agent_chain_matches_sequential_graph(self):
        expected = load_fixture("correlations_incident_01.json")
        sequential_graph = build_graph(expected["events"])
        result = Coordinator([
            CollectorAgent(),
            CorrelationAgent(),
            self.agent,
        ]).run({
            "case_id": "incident_01",
            "input_path": str(SAMPLES / "incident_01.csv"),
        })

        self.assertEqual(result["events"], expected["events"])
        self.assertEqual(result["graph_text"], graph_to_text(sequential_graph))
        self.assertEqual(
            result["graph_node_count"], sequential_graph.number_of_nodes()
        )
        self.assertEqual(
            result["graph_edge_count"], sequential_graph.number_of_edges()
        )
        self.assert_valid_png()

    def test_graph_output_is_json_serializable_and_preserves_evidence(self):
        state = load_fixture("correlations_incident_01.json")
        state["custom_key"] = "keep"
        original = json.loads(json.dumps(state))
        result = self.agent.run(state)
        self.assertEqual(state, original)
        self.assertEqual(result["events"], original["events"])
        self.assertEqual(result["custom_key"], "keep")
        self.assertEqual(result["graph_path"], str(self.graph_path))
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assert_valid_png()

    def test_graph_edges_cite_existing_artifacts(self):
        state = load_fixture("correlations_incident_01.json")
        ids = {event["artifact_id"] for event in state["events"]}
        result = self.agent.run(state)

        lines = result["graph_text"].splitlines()
        self.assertTrue(lines)
        self.assertEqual(len(lines), result["graph_edge_count"])
        for line in lines:
            self.assertTrue(line.endswith("]"))
            self.assertIn(line.rsplit("[", 1)[1][:-1], ids)

    def test_structured_raw_file_evidence_supported_without_mutation(self):
        event = {
            "artifact_id": "test_01",
            "event_type": "file_write",
            "actor": "user",
            "object": "app.exe",
            "raw": {"path": "report.txt", "host": "HOST1"},
        }
        state = {"case_id": "structured", "events": [event]}
        original = json.loads(json.dumps(state))
        result = self.agent.run(state)

        self.assertEqual(state, original)
        self.assertEqual(result["events"], original["events"])
        self.assertIn("report.txt", result["graph_text"])
        self.assertIn("[test_01]", result["graph_text"])
        self.assert_valid_png()

    def test_empty_case_outputs_empty_graph(self):
        result = self.agent.run({"case_id": "empty", "events": []})
        self.assertEqual(result["graph_text"], "")
        self.assertEqual(result["graph_node_count"], 0)
        self.assertEqual(result["graph_edge_count"], 0)
        self.assert_valid_png()

    def test_missing_events_stops_coordinator(self):
        with self.assertRaises(AgentExecutionError) as exc_info:
            Coordinator([self.agent]).run({"case_id": "invalid"})
        self.assertIn("GraphAgent", str(exc_info.exception))
        self.assertIsInstance(exc_info.exception.__cause__, ValueError)
        self.assertFalse(self.graph_path.exists())

    def test_missing_artifact_id_rejected(self):
        with self.assertRaisesRegex(ValueError, "artifact_id"):
            self.agent.run({"case_id": "invalid", "events": [{}]})

    def test_duplicate_artifact_id_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate artifact_id"):
            self.agent.run({
                "case_id": "invalid", "events": [
                    {"artifact_id": "evt_1"},
                    {"artifact_id": "evt_1"},
                ],
            })


if __name__ == "__main__":
    unittest.main()

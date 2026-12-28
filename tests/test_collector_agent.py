"""Collector Agent tests against the existing canonical evidence contract."""

import json
from pathlib import Path
import tempfile
import unittest

from src.agents.collector_agent import CollectorAgent
from src.agents.coordinator import AgentExecutionError, Coordinator


SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"


def load_fixture(name):
    with (SAMPLES / name).open(encoding="utf-8") as f:
        return json.load(f)


class TestCollectorAgent(unittest.TestCase):
    def setUp(self):
        self.agent = CollectorAgent()

    def test_validated_incident_csv_matches_canonical_fixture(self):
        expected = load_fixture("canonical_events_incident_01.json")
        state = {"case_id": expected["case_id"],
                 "input_path": str(SAMPLES / "incident_01.csv"),
                 "events": [],
                 "config": {"use_rag": False}}

        result = Coordinator([self.agent]).run(state)

        self.assertEqual(result["events"], expected["events"])
        self.assertEqual(result["case_id"], expected["case_id"])
        self.assertEqual(result["config"], state["config"])
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assertEqual(state["events"], [])

    def test_canonical_json_preserves_fixture(self):
        expected = load_fixture("canonical_events_incident_01.json")
        result = self.agent.run({
            "input_path": str(SAMPLES / "canonical_events_incident_01.json"),
        })
        self.assertEqual(result["case_id"], expected["case_id"])
        self.assertEqual(result["events"], expected["events"])

    def test_correlated_json_preserves_all_event_fields(self):
        expected = load_fixture("correlations_incident_01.json")
        result = self.agent.run({
            "input_path": str(SAMPLES / "correlations_incident_01.json"),
        })
        self.assertEqual(result["events"], expected["events"])

    def test_existing_events_preserve_metadata(self):
        initial = load_fixture("correlations_incident_01.json")
        initial["events"][0]["retrieval"] = {"assigned": False}
        initial["custom_key"] = "preserve me"
        initial["input_path"] = "already_collected.csv"
        expected = json.loads(json.dumps(initial))
        self.assertEqual(self.agent.run(initial), expected)
        self.assertEqual(initial, expected)

    def test_csv_orders_events_and_groups_sessions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "timeline.csv"
            path.write_text(
                "timestamp,actor,event_type,object,artifact_id\n"
                "2020-01-01T00:20:00Z,user,process_creation,app.exe,evt_00002\n"
                "2020-01-01T00:00:00Z,user,process_creation,app.exe,evt_00001\n",
                encoding="utf-8",
            )
            result = self.agent.run({"input_path": str(path)})
        events = result["events"]
        self.assertEqual([e["artifact_id"] for e in events],
                         ["evt_00001", "evt_00002"])
        self.assertEqual([e["session_id"] for e in events], ["s1", "s2"])
        self.assertEqual(result["case_id"], "timeline")

    def test_missing_input_stops_coordinator(self):
        with self.assertRaises(AgentExecutionError) as exc:
            Coordinator([self.agent]).run({"case_id": "incident_01"})
        self.assertIn("CollectorAgent", str(exc.exception))
        self.assertIsInstance(exc.exception.__cause__, ValueError)

    def test_duplicate_artifact_ids_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate artifact_id"):
            self.agent.run({"case_id": "test", "events": [
                {"artifact_id": "evt_1"}, {"artifact_id": "evt_1"}
            ]})

    def test_json_case_id_conflict_rejected(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.agent.run({
                "case_id": "different_case",
                "input_path": str(SAMPLES / "canonical_events_incident_01.json"),
            })

    def test_invalid_event_shape_rejected(self):
        with self.assertRaisesRegex(ValueError, "artifact_id"):
            self.agent.run({"case_id": "test", "events": [{}]})


if __name__ == "__main__":
    unittest.main()

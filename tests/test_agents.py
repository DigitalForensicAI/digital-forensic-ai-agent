"""Unit tests for Phase 2 Commit 1 (no external dependencies)."""

import json
from pathlib import Path
import unittest

from src.agents.base_agent import Agent
from src.agents.coordinator import AgentExecutionError, Coordinator


class AddMarker(Agent):
    def run(self, state):
        return {**state, "marker": "first agent completed"}


class ReadMarker(Agent):
    def run(self, state):
        return {**state, "received": state["marker"]}


class FailingAgent(Agent):
    def run(self, state):
        raise ValueError("example failure")


class WrongReturnAgent(Agent):
    def run(self, state):
        return None


class TestCoordinator(unittest.TestCase):
    def test_empty_chain_preserves_incident(self):
        fixture = (
            Path(__file__).resolve().parents[1] / "data" / "samples"
            / "correlations_incident_01.json"
        )
        with fixture.open(encoding="utf-8") as f:
            initial = json.load(f)

        result = Coordinator().run(initial)

        self.assertEqual(result, initial)
        self.assertEqual(json.loads(json.dumps(result)), initial)

    def test_agents_pass_returned_state_in_order(self):
        initial = {"case_id": "incident_01", "events": []}
        result = Coordinator([AddMarker(), ReadMarker()]).run(initial)
        self.assertEqual(result["received"], "first agent completed")
        self.assertEqual(result["case_id"], initial["case_id"])
        self.assertEqual(result["events"], initial["events"])

    def test_base_agent_cannot_be_instantiated(self):
        with self.assertRaises(TypeError):
            Agent()

    def test_invalid_initial_state(self):
        with self.assertRaises(TypeError):
            Coordinator().run([])

    def test_invalid_return_stops_pipeline(self):
        with self.assertRaises(AgentExecutionError) as exc_info:
            Coordinator([WrongReturnAgent(), ReadMarker()]).run({})
        self.assertIn("WrongReturnAgent", str(exc_info.exception))
        self.assertIsInstance(exc_info.exception.__cause__, TypeError)

    def test_failure_identifies_agent_and_preserves_cause(self):
        with self.assertRaises(AgentExecutionError) as exc_info:
            Coordinator([FailingAgent(), ReadMarker()]).run({})
        self.assertIn("FailingAgent", str(exc_info.exception))
        self.assertIsInstance(exc_info.exception.__cause__, ValueError)


if __name__ == "__main__":
    unittest.main()

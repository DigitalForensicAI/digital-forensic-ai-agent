"""Integration coverage for the Phase 2 runner and coordinator hand-off log."""

import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from main import (
    build_verified_for_report, hypothesis_to_claims, prepare_hypothesis_events,
)
from multi_agent_main import OUTPUT_FILES, run_pipeline
from src.agents.base_agent import Agent
from src.agents.coordinator import AgentExecutionError, Coordinator
from src.hypothesis_agent import build_hypothesis
from src.report.build import build_report
from src.verifier import verify_claims


SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


class IdentityAgent(Agent):
    def run(self, state):
        return dict(state)


class FailureAgent(Agent):
    def run(self, state):
        raise ValueError("synthetic test failure")


class TestMultiAgentPipeline(unittest.TestCase):
    def test_validated_incident_outputs_match_sequential_pipeline(self):
        baseline = read_json(SAMPLES / "correlations_incident_01.json")
        hypothesis = build_hypothesis(prepare_hypothesis_events(baseline["events"]))
        claims = hypothesis_to_claims(hypothesis)
        verification = verify_claims(claims, baseline["events"])
        verified = build_verified_for_report(
            baseline["case_id"], hypothesis, claims, verification
        )

        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "result"
            state = run_pipeline(SAMPLES / "incident_01.csv", output_dir=out)
            self.assertTrue(all((out / name).is_file() for name in OUTPUT_FILES))
            self.assertEqual(read_json(out / "correlations.json"), baseline)
            self.assertEqual(read_json(out / "hypothesis.json"), hypothesis)
            self.assertEqual(read_json(out / "verification.json"), verification)
            self.assertEqual(read_json(out / "verified.json"), verified)

            expected_report = build_report(
                verified, baseline["events"], state["graph_path"]
            )
            report = read_json(out / "report.json")
            expected_report["generated_at"] = report["generated_at"]
            self.assertEqual(report, expected_report)
            self.assertIn("Digital Forensic Investigation Report",
                          (out / "report.md").read_text(encoding="utf-8"))
            self.assertEqual((out / "report.pdf").read_bytes()[:5], b"%PDF-")
            with ZipFile(out / "report.docx") as docx:
                self.assertIn("word/document.xml", docx.namelist())

            log = read_json(out / "handoff_log.json")
            self.assertEqual(
                [entry["agent"] for entry in log],
                ["CollectorAgent", "CorrelationAgent", "GraphAgent",
                 "HypothesisAgent", "VerificationAgent"],
            )
            self.assertEqual(
                [entry["next_agent"] for entry in log],
                ["CorrelationAgent", "GraphAgent", "HypothesisAgent",
                 "VerificationAgent", None],
            )
            self.assertTrue(all(entry["status"] == "completed" for entry in log))
            self.assertTrue(all(entry["events_out"] == 15 for entry in log))
            self.assertEqual(log, state["handoff_log"])
            self.assertEqual(read_json(out / "run_status.json")["status"], "completed")

    def test_correlated_json_replay_and_lexical_mode(self):
        fixture = SAMPLES / "correlations_incident_01.json"
        with tempfile.TemporaryDirectory() as directory:
            result = run_pipeline(
                fixture, output_dir=directory, verification_mode="lexical"
            )
            self.assertEqual(result["events"], read_json(fixture)["events"])
            status = read_json(Path(directory) / "run_status.json")
            self.assertEqual(status["verification_mode_effective"], "lexical")
            self.assertEqual(status["grounding_score"],
                             result["verified"]["grounding_score"])
            self.assertEqual(status["status"], "completed")
            self.assertTrue(all(
                (Path(directory) / name).is_file()
                for name in ("report.md", "report.docx", "report.pdf")
            ))
            report = read_json(Path(directory) / "report.json")
            self.assertTrue(report["unsupported_claims"])
            self.assertIsInstance(report["unsupported_claims"][0], dict)
            markdown = (Path(directory) / "report.md").read_text(encoding="utf-8")
            self.assertIn("[MISMATCHED]", markdown)
            self.assertIn("![Provenance graph](graph.png)", markdown)

    def test_missing_input_records_failure_without_report(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "result"
            with self.assertRaises(AgentExecutionError):
                run_pipeline(Path(directory) / "missing.csv", output_dir=out)
            status = read_json(out / "run_status.json")
            log = read_json(out / "handoff_log.json")
            self.assertEqual(status["status"], "failed")
            self.assertEqual(status["failed_agent"], "CollectorAgent")
            self.assertEqual(len(log), 1)
            self.assertEqual(log[0]["status"], "failed")
            self.assertFalse((out / "report.pdf").exists())

    def test_prevents_overwriting_input_file(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "correlations.json"
            source.write_text('{"case_id":"test","events":[]}', encoding="utf-8")
            original = source.read_bytes()
            with self.assertRaisesRegex(ValueError, "separate from the input file"):
                run_pipeline(source, output_dir=directory)
            self.assertEqual(source.read_bytes(), original)

    def test_handoff_log_resets_between_runs(self):
        agent = IdentityAgent()
        coordinator = Coordinator([agent, agent])
        coordinator.run({"events": []})
        self.assertEqual(len(coordinator.handoff_log), 2)
        coordinator.run({"events": []})
        self.assertEqual(len(coordinator.handoff_log), 2)

    def test_coordinator_failure_logs_and_stops(self):
        coordinator = Coordinator([IdentityAgent(), FailureAgent(), IdentityAgent()])
        with self.assertRaises(AgentExecutionError):
            coordinator.run({"events": [{"raw": "PRIVATE_EVIDENCE"}]})
        log = coordinator.handoff_log
        self.assertEqual([item["status"] for item in log], ["completed", "failed"])
        self.assertEqual(log[1]["error_type"], "ValueError")
        self.assertIsNone(log[1]["next_agent"])
        self.assertNotIn("PRIVATE_EVIDENCE", json.dumps(log))


if __name__ == "__main__":
    unittest.main()

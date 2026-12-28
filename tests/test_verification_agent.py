"""Test the verifier wrapper and the complete five-agent chain."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from main import (
    build_verified_for_report, hypothesis_to_claims, prepare_hypothesis_events,
)
from src.agents.collector_agent import CollectorAgent
from src.agents.coordinator import AgentExecutionError, Coordinator
from src.agents.correlation_agent import CorrelationAgent
from src.agents.graph_agent import GraphAgent
from src.agents.hypothesis_agent import HypothesisAgent
from src.agents.verification_agent import VerificationAgent
from src.ai.embed_provider import EmbeddingUnavailable
from src.ai.verify_semantic import verify as phase2_verify
from src.hypothesis_agent import build_hypothesis
from src.report.build import build_report
from src.verifier import verify_claims


SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"


def validated_state():
    with (SAMPLES / "correlations_incident_01.json").open(encoding="utf-8") as f:
        state = json.load(f)
    return HypothesisAgent().run(state)


def synthetic_state():
    # Clearly synthetic evidence for testing unsupported/mismatched claims.
    events = [{
        "artifact_id": "test_01",
        "event_type": "process_creation",
        "object": "notepad.exe",
        "technique_id": "",
    }]
    stages = [
        {
            "tactic": "Unknown",
            "narrative": "notepad.exe",
            "supporting_artifact_ids": ["test_01"],
            "techniques": [],
            "stage_confidence": 0.5,
        },
        {
            "tactic": "Unknown",
            "narrative": "Files were encrypted by ransomware",
            "supporting_artifact_ids": ["test_01"],
            "techniques": [],
            "stage_confidence": 0.5,
        },
        {
            "tactic": "Unknown",
            "narrative": "A process was created",
            "supporting_artifact_ids": ["test_01", "missing_01"],
            "techniques": [],
            "stage_confidence": 0.5,
        },
    ]
    hypothesis = {"stages": stages}
    return {
        "case_id": "synthetic",
        "events": events,
        "hypothesis": hypothesis,
        "claims": hypothesis_to_claims(hypothesis),
    }


class TestVerificationAgent(unittest.TestCase):
    def test_five_agent_chain_matches_sequential_verification(self):
        with (SAMPLES / "correlations_incident_01.json").open(encoding="utf-8") as f:
            baseline = json.load(f)
        hypothesis = build_hypothesis(
            prepare_hypothesis_events(baseline["events"])
        )
        claims = hypothesis_to_claims(hypothesis)
        verification = verify_claims(claims, baseline["events"])
        verified = build_verified_for_report(
            baseline["case_id"], hypothesis, claims, verification
        )

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "graph.png"
            state = Coordinator([
                CollectorAgent(), CorrelationAgent(), GraphAgent(str(output)),
                HypothesisAgent(), VerificationAgent(),
            ]).run({
                "case_id": "incident_01",
                "input_path": str(SAMPLES / "incident_01.csv"),
            })
            report = build_report(
                state["verified"], state["events"], state["graph_path"]
            )

        self.assertEqual(state["events"], baseline["events"])
        self.assertEqual(state["hypothesis"], hypothesis)
        self.assertEqual(state["verification"], verification)
        self.assertEqual(state["verified"], verified)
        self.assertEqual(report["grounding"]["score"], verified["grounding_score"])
        self.assertEqual(json.loads(json.dumps(state)), state)

    def test_legacy_verdicts(self):
        result = VerificationAgent().run(synthetic_state())
        self.assertEqual(
            [c["verdict"] for c in result["verification"]["claims"]],
            ["GROUNDED", "MISMATCHED", "UNSUPPORTED"],
        )

    def test_phase2_lexical_matches_existing_verifier(self):
        state = validated_state()
        expected = phase2_verify(
            state["hypothesis"], state["events"], mode="lexical"
        )
        result = VerificationAgent(mode="lexical").run(state)
        self.assertEqual(
            result["verified"]["grounding_score"], expected["grounding_score"]
        )
        self.assertEqual(
            result["verification"]["stage_results"], expected["stages"]
        )
        self.assertIsNone(result["verification"]["semantic_available"])

    def test_semantic_status_mapping_and_exact_missing_ids(self):
        # Simulated scores only test integration, not embedding accuracy.
        def mock_score(claim, event_text):
            return 0.9 if "notepad" in claim else 0.1

        with patch(
            "src.ai.verify_semantic.semantic_relevance", side_effect=mock_score
        ):
            result = VerificationAgent(mode="semantic").run(synthetic_state())

        verification = result["verification"]
        self.assertEqual(
            [c["verdict"] for c in verification["claims"]],
            ["GROUNDED", "MISMATCHED", "UNSUPPORTED"],
        )
        self.assertTrue(verification["semantic_available"])
        self.assertEqual(verification["effective_mode"], "semantic")
        self.assertEqual(result["verified"]["grounded_claims"], 1)
        self.assertEqual(
            result["verified"]["stages"][2]["missing_ids"], ["missing_01"]
        )
        self.assertEqual(
            result["verified"]["unsupported_claims"][1]["missing_ids"],
            ["missing_01"],
        )

    def test_hybrid_mode_uses_existing_hybrid_checks(self):
        state = synthetic_state()
        with patch("src.ai.verify_semantic.semantic_relevance", return_value=0.0):
            expected = phase2_verify(
                state["hypothesis"], state["events"], mode="hybrid"
            )
            result = VerificationAgent(mode="hybrid").run(state)
        self.assertEqual(
            result["verification"]["stage_results"], expected["stages"]
        )
        self.assertEqual(result["verified"]["mode"], "hybrid")
        self.assertTrue(result["verified"]["semantic_available"])

    def test_embedding_failure_rechecks_whole_case_lexically(self):
        state = validated_state()
        expected = phase2_verify(
            state["hypothesis"], state["events"], mode="lexical"
        )
        # First comparison works, then the local model becomes unavailable.
        with patch(
            "src.ai.verify_semantic.semantic_relevance",
            side_effect=[0.9, EmbeddingUnavailable("test: model unavailable")],
        ):
            result = VerificationAgent(mode="semantic").run(state)

        verification = result["verification"]
        self.assertFalse(verification["semantic_available"])
        self.assertEqual(verification["mode"], "semantic")
        self.assertEqual(verification["effective_mode"], "lexical")
        self.assertEqual(verification["stage_results"], expected["stages"])
        self.assertIn("semantic_attempt", verification)
        self.assertEqual(
            result["verified"]["grounding_score"], expected["grounding_score"]
        )
        self.assertIn("unavailable", result["verified"]["limitations"])

    def test_state_and_original_hypothesis_unchanged(self):
        state = validated_state()
        state["custom_key"] = "keep"
        original = json.loads(json.dumps(state))
        result = VerificationAgent().run(state)
        self.assertEqual(state, original)
        self.assertEqual(result["hypothesis"], original["hypothesis"])
        self.assertEqual(result["claims"], original["claims"])
        self.assertEqual(result["custom_key"], "keep")

    def test_empty_case_returns_zero_claims(self):
        state = HypothesisAgent().run({"case_id": "empty", "events": []})
        result = VerificationAgent().run(state)
        self.assertEqual(result["verified"]["total_claims"], 0)
        self.assertEqual(result["verified"]["grounding_score"], 0.0)

    def test_misaligned_claims_are_rejected(self):
        state = validated_state()
        state["claims"][0] = {**state["claims"][0], "text": "unrelated"}
        with self.assertRaisesRegex(ValueError, "correspond to hypothesis"):
            VerificationAgent().run(state)

    def test_missing_hypothesis_stops_coordinator(self):
        with self.assertRaises(AgentExecutionError) as exc:
            Coordinator([VerificationAgent()]).run({
                "case_id": "invalid", "events": [],
            })
        self.assertIn("VerificationAgent", str(exc.exception))
        self.assertIsInstance(exc.exception.__cause__, ValueError)

    def test_invalid_mode_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unknown verification mode"):
            VerificationAgent(mode="invalid")


if __name__ == "__main__":
    unittest.main()

"""Wrap Review 2 verification and the optional Phase 2 semantic verifier."""

from src.agents.base_agent import Agent, AgentState
from src.verifier import verify_claims


class VerificationAgent(Agent):
    """Verify hypothesis claims and produce the existing report-ready schema.

    legacy: exact verifier.py behaviour used by the original main.py.
    lexical, semantic, hybrid: modes provided by src.ai.verify_semantic.
    """

    MODES = ("legacy", "lexical", "semantic", "hybrid")
    _VERDICTS = {
        "grounded": "GROUNDED",
        "weak": "MISMATCHED",
        "mismatched": "MISMATCHED",
        "unsupported": "UNSUPPORTED",
    }

    def __init__(self, mode: str = "legacy"):
        if mode not in self.MODES:
            raise ValueError(f"Unknown verification mode: {mode}")
        self.mode = mode

    def run(self, state: AgentState) -> AgentState:
        case_id = state.get("case_id")
        events = state.get("events")
        hypothesis = state.get("hypothesis")
        claims = state.get("claims")

        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if not isinstance(events, list):
            raise ValueError("VerificationAgent requires an events list")
        if not isinstance(hypothesis, dict) or not isinstance(
            hypothesis.get("stages"), list
        ):
            raise ValueError("VerificationAgent requires hypothesis stages")
        if not isinstance(claims, list):
            raise ValueError("VerificationAgent requires a claims list")

        ids = set()
        for event in events:
            if not isinstance(event, dict):
                raise ValueError("Each event must be a dictionary")
            artifact_id = event.get("artifact_id")
            if not isinstance(artifact_id, str) or not artifact_id.strip():
                raise ValueError("Each event must have a non-empty artifact_id")
            if artifact_id in ids:
                raise ValueError(f"Duplicate artifact_id: {artifact_id}")
            ids.add(artifact_id)

        # Import the existing adapters at execution time to avoid a circular
        # import when main.py later uses the agent pipeline.
        from main import build_verified_for_report, hypothesis_to_claims

        if any(not isinstance(stage, dict) for stage in hypothesis["stages"]):
            raise ValueError("Each hypothesis stage must be a dictionary")

        expected_claims = hypothesis_to_claims(hypothesis)
        if len(claims) != len(expected_claims):
            raise ValueError("Claims must correspond to hypothesis stages")
        for claim, expected in zip(claims, expected_claims):
            if not isinstance(claim, dict) or any(
                key not in claim or claim[key] != value
                for key, value in expected.items()
            ):
                raise ValueError("Claims must correspond to hypothesis stages")
            if not isinstance(claim["text"], str) or not isinstance(
                claim["cited_artifact_ids"], list
            ) or any(
                not isinstance(aid, str)
                for aid in claim["cited_artifact_ids"]
            ):
                raise ValueError("Claims require text and a list of artifact IDs")

        if self.mode == "legacy":
            verification = verify_claims(claims, events)
            verified = build_verified_for_report(
                case_id, hypothesis, claims, verification
            )
        else:
            verification = self._verify_phase2(hypothesis, claims, events)
            verified = build_verified_for_report(
                case_id, hypothesis, claims, verification
            )
            self._annotate_phase2_report(verified, verification)

        return {**state, "verification": verification, "verified": verified}

    def _verify_phase2(self, hypothesis, claims, events):
        from src.ai.verify_semantic import verify

        attempt = verify(hypothesis, events, mode=self.mode)
        semantic_available = attempt["semantic_available"]
        effective_mode = self.mode
        effective = attempt

        if self.mode in ("semantic", "hybrid") and semantic_available is False:
            # The underlying verifier can fall back partway through a case.
            # Re-run all stages lexically to avoid mixing verification modes.
            effective_mode = "lexical"
            effective = verify(hypothesis, events, mode=effective_mode)

        results = []
        for claim, stage in zip(claims, effective["stages"]):
            verdict = self._VERDICTS[stage["status"]]
            detail = (
                f"Phase 2 {effective_mode}: status={stage['status']}; "
                f"lexical relevance={stage['relevance']}; "
                f"semantic relevance={stage['semantic']}; "
                f"missing IDs={stage['missing_ids']}"
            )
            results.append({
                "claim": claim["text"],
                "verdict": verdict,
                "grounding": 1.0 if verdict == "GROUNDED" else 0.0,
                "detail": detail,
                "status": stage["status"],
                "missing_ids": stage["missing_ids"],
                "relevance": stage["relevance"],
                "semantic": stage["semantic"],
            })

        verification = {
            "overall_grounding_score": effective["grounding_score"],
            "claims": results,
            "mode": self.mode,
            "effective_mode": effective_mode,
            "semantic_available": semantic_available,
            "stage_results": effective["stages"],
        }
        if effective is not attempt:
            # Preserve the original attempt, including any partial scores.
            verification["semantic_attempt"] = attempt
        return verification

    @staticmethod
    def _annotate_phase2_report(verified, verification):
        """Retain Phase 2 audit details in the Review 2 report structure."""
        unsupported_index = 0
        for stage, result in zip(verified["stages"], verification["claims"]):
            # The legacy report adapter marks all citations missing for an
            # unsupported claim. Phase 2 returns the actual missing IDs.
            for key in ("missing_ids", "relevance", "semantic"):
                stage[key] = result[key]
            if result["verdict"] != "GROUNDED":
                verified["unsupported_claims"][unsupported_index][
                    "missing_ids"
                ] = result["missing_ids"]
                unsupported_index += 1

        for key in ("mode", "effective_mode", "semantic_available"):
            verified[key] = verification[key]

        verified["limitations"] += (
            f" Phase 2 verification requested: {verification['mode']}; "
            f"effective mode: {verification['effective_mode']}."
        )
        if verification["semantic_available"] is False:
            verified["limitations"] += (
                " Local embeddings were unavailable; all stages were "
                "re-verified using lexical checks."
            )

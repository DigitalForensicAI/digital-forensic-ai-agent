"""Wrap the existing deterministic kill-chain reasoning stage."""

from src.agents.base_agent import Agent, AgentState
from src.hypothesis_agent import build_hypothesis


class HypothesisAgent(Agent):
    """Build the investigation hypothesis and verifier-ready claims."""

    def run(self, state: AgentState) -> AgentState:
        events = state.get("events")
        if not isinstance(events, list):
            raise ValueError("HypothesisAgent requires an events list")

        seen = set()
        for event in events:
            if not isinstance(event, dict):
                raise ValueError("Each event must be a dictionary")

            artifact_id = event.get("artifact_id")
            if not isinstance(artifact_id, str) or not artifact_id.strip():
                raise ValueError("Each event must have a non-empty artifact_id")
            if artifact_id in seen:
                raise ValueError(f"Duplicate artifact_id: {artifact_id}")
            seen.add(artifact_id)

            if not isinstance(event.get("suspicious"), bool):
                raise ValueError(
                    "HypothesisAgent requires correlated events with "
                    "a boolean suspicious field"
                )

            if event["suspicious"]:
                required = {
                    "timestamp", "actor", "technique_id",
                    "technique_name", "confidence",
                }
                missing = required.difference(event)
                if missing:
                    raise ValueError(
                        f"Correlated event {artifact_id} is missing: "
                        + ", ".join(sorted(missing))
                    )

        # Reuse the exact adapters from the existing sequential pipeline.
        # Import locally so main.py can later import this agent without
        # causing a module-level circular import.
        from main import prepare_hypothesis_events, hypothesis_to_claims

        # The adapter creates separate event dictionaries for host extraction;
        # retain the original raw evidence and correlation data in state.
        prepared = prepare_hypothesis_events(events)
        hypothesis = build_hypothesis(prepared)
        claims = hypothesis_to_claims(hypothesis)

        return {**state, "hypothesis": hypothesis, "claims": claims}

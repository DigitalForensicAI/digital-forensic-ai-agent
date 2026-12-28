"""Wrap the existing rule-based and retrieval-augmented correlation stage."""

from src.agents.base_agent import Agent, AgentState
from src.detect.detect import correlate_events, load_rules


class CorrelationAgent(Agent):
    """Annotate canonical events with MITRE ATT&CK and IOC information.

    Rule-based correlation is the default. Pass use_rag=True to enable Nahal's
    existing local retrieval fallback. Supply canonical rather than already
    correlated evidence when requesting a new RAG run.
    """

    _CORRELATED_FIELDS = {
        "suspicious", "technique_id", "technique_name", "confidence",
    }

    def __init__(
        self,
        use_rag: bool = False,
        rag_backend: str = "auto",
        rag_k: int = 3,
        rag_threshold: float | None = None,
    ):
        self.use_rag = use_rag
        self.rag_backend = rag_backend
        self.rag_k = rag_k
        self.rag_threshold = rag_threshold

    def run(self, state: AgentState) -> AgentState:
        case_id = state.get("case_id")
        events = state.get("events")

        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if not isinstance(events, list):
            raise ValueError("CorrelationAgent requires an events list")

        # Check IDs before passing evidence to the existing engine.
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

        if not events:
            return {**state, "events": []}

        # Keep pre-correlated evidence intact when replaying an existing case.
        # Older fixtures with only mitre/ioc fields are completed by the engine.
        correlated = [
            self._CORRELATED_FIELDS.issubset(event) for event in events
        ]
        if all(correlated):
            if self.use_rag:
                raise ValueError(
                    "For a new RAG run, provide canonical events or raw CSV "
                    "instead of already-correlated events"
                )
            return {**state}
        if any(correlated):
            raise ValueError(
                "Do not mix canonical and already-correlated events in one case"
            )

        rules = load_rules()
        retriever = None

        if self.use_rag:
            # Only initialize the existing local retrieval code when requested.
            from src.rag.fallback import Retriever

            retriever = Retriever(
                backend=self.rag_backend,
                k=self.rag_k,
                threshold=self.rag_threshold,
            )

        result = correlate_events(case_id, events, rules, retriever=retriever)
        return {**state, **result}

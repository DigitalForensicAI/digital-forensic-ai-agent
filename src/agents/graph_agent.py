"""Wrap provenance-graph construction for the multi-agent pipeline."""

import json
from pathlib import Path

from src.agents.base_agent import Agent, AgentState
from src.graph.provenance import build_graph, draw, graph_to_text


class GraphAgent(Agent):
    """Build and save a provenance graph from the correlated events.

    The graph object remains local to this agent because NetworkX graphs and
    sets are not JSON-compatible. The shared message instead receives the
    image path, evidence-linked graph text, and node/edge counts.
    """

    def __init__(self, graph_path: str = "output/graph.png"):
        self.graph_path = str(graph_path)

    def run(self, state: AgentState) -> AgentState:
        events = state.get("events")
        if not isinstance(events, list):
            raise ValueError("GraphAgent requires an events list")

        graph_events = []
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

            # The legacy graph uses raw data as a node identifier for file
            # and registry writes. Structured raw JSON is not hashable.
            # Adapt only the graph input, preserving the original evidence.
            raw = event.get("raw")
            if (
                event.get("event_type") in ("file_write", "registry_write")
                and isinstance(raw, (dict, list))
            ):
                event = {
                    **event,
                    "raw": json.dumps(raw, sort_keys=True, ensure_ascii=False),
                }

            graph_events.append(event)

        graph = build_graph(graph_events)
        graph_text = graph_to_text(graph)

        # The existing draw() needs a directory component even for a bare
        # filename; an absolute path also keeps rendering independent of it.
        draw(graph, str(Path(self.graph_path).resolve()))

        return {
            **state,
            "graph_path": self.graph_path,
            "graph_text": graph_text,
            "graph_node_count": graph.number_of_nodes(),
            "graph_edge_count": graph.number_of_edges(),
        }

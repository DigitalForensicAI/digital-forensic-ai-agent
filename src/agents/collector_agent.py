"""Wrap the existing collector and timeline stages for multi-agent execution."""

import json
from pathlib import Path

from src.agents.base_agent import Agent, AgentState
from src.collector.parse import parse_csv_log
from src.timeline.build import group_sessions


class CollectorAgent(Agent):
    """Collect raw CSV logs or accept already-structured evidence.

    The shared state uses the existing {"case_id": ..., "events": [...]} shape.
    An input_path can point to CSV or JSON. If events are already supplied,
    preserve their original content and artifact IDs without re-parsing them.
    """

    def run(self, state: AgentState) -> AgentState:
        input_path = state.get("input_path")
        case_id = state.get("case_id")

        # Accept existing evidence (an empty list may be a pre-collection
        # placeholder when an input path is provided).
        if "events" in state:
            events = state["events"]
            if not isinstance(events, list):
                raise ValueError("events must be a list")
            if events or not input_path:
                return self._with_events(state, case_id, events)

        if not input_path:
            raise ValueError("CollectorAgent requires input_path or events")

        path = Path(input_path)

        if path.suffix.lower() == ".csv":
            # Reuse the project's parser and session grouping in memory.
            parsed = parse_csv_log(str(path))
            ordered = group_sessions(parsed)
            events = [event.to_dict() for event in ordered]
            return self._with_events(state, case_id or path.stem, events)

        if path.suffix.lower() == ".json":
            with path.open(encoding="utf-8") as f:
                data = json.load(f)

            if isinstance(data, list):
                events = data
                file_case_id = None
                metadata = {}
            elif isinstance(data, dict) and "events" in data:
                events = data["events"]
                file_case_id = data.get("case_id")
                metadata = data
            else:
                raise ValueError("Input JSON must contain an events list")

            if case_id and file_case_id and case_id != file_case_id:
                raise ValueError("Input case_id does not match the JSON case_id")

            # State configuration takes priority over other file metadata.
            return self._with_events(
                {**metadata, **state},
                case_id or file_case_id or path.stem,
                events,
            )

        raise ValueError("Unsupported input format; expected .csv or .json")

    @staticmethod
    def _with_events(state, case_id, events):
        """Validate the hand-off without changing or discarding evidence."""
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if not isinstance(events, list):
            raise ValueError("events must be a list")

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

        return {**state, "case_id": case_id, "events": events}

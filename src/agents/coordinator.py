"""Execute forensic agents in sequence and record their hand-offs."""

from collections.abc import Iterable
from datetime import datetime, timezone
from logging import Logger
from time import perf_counter

from src.agents.base_agent import Agent, AgentState


class AgentExecutionError(RuntimeError):
    """A stage failed; subsequent stages were not executed."""


class Coordinator:
    def __init__(self, agents: Iterable[Agent] = (), logger: Logger | None = None):
        self.agents = list(agents)
        self.logger = logger
        self.handoff_log = []

    @staticmethod
    def _event_count(state):
        events = state.get("events")
        return len(events) if isinstance(events, list) else None

    def run(self, state: AgentState) -> AgentState:
        """Pass each returned state to the next agent and log the hand-off."""
        self.handoff_log = []
        if not isinstance(state, dict):
            raise TypeError("Initial state must be a dictionary")

        for index, agent in enumerate(self.agents, start=1):
            next_agent = (
                self.agents[index].name if index < len(self.agents) else None
            )
            record = {
                "step": index,
                "agent": agent.name,
                "next_agent": next_agent,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "events_in": self._event_count(state),
            }
            started = perf_counter()

            if self.logger:
                self.logger.info("[%d/%d] %s started", index, len(self.agents), agent.name)

            try:
                next_state = agent.run(state)
                if not isinstance(next_state, dict):
                    raise TypeError("Agent must return a dictionary")
            except Exception as exc:
                record.update({
                    "status": "failed",
                    "next_agent": None,
                    "events_out": None,
                    "error_type": type(exc).__name__,
                    "duration_ms": round((perf_counter() - started) * 1000, 3),
                })
                self.handoff_log.append(record)
                if self.logger:
                    self.logger.error("%s failed (%s); pipeline stopped",
                                      agent.name, type(exc).__name__)
                raise AgentExecutionError(
                    f"{agent.name} failed; pipeline stopped"
                ) from exc

            state = next_state
            record.update({
                "status": "completed",
                "events_out": self._event_count(state),
                "duration_ms": round((perf_counter() - started) * 1000, 3),
            })
            self.handoff_log.append(record)
            if self.logger:
                self.logger.info(
                    "%s -> %s | events: %s | %.1f ms",
                    agent.name, next_agent or "report generation",
                    record["events_out"], record["duration_ms"],
                )

        return state

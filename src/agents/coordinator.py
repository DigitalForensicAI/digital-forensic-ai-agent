"""Execute forensic agents in sequence without changing their stage logic."""

from collections.abc import Iterable

from src.agents.base_agent import Agent, AgentState


class AgentExecutionError(RuntimeError):
    """A stage failed; subsequent stages were not executed."""


class Coordinator:
    def __init__(self, agents: Iterable[Agent] = ()):
        self.agents = list(agents)

    def run(self, state: AgentState) -> AgentState:
        """Pass each agent's returned state to the next agent."""
        if not isinstance(state, dict):
            raise TypeError("Initial state must be a dictionary")

        for agent in self.agents:
            try:
                next_state = agent.run(state)
                if not isinstance(next_state, dict):
                    raise TypeError("Agent must return a dictionary")
            except Exception as exc:
                raise AgentExecutionError(
                    f"{agent.name} failed; pipeline stopped"
                ) from exc

            state = next_state

        return state

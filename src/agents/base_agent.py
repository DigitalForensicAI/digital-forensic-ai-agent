"""Common interface for all forensic pipeline agents."""

from abc import ABC, abstractmethod
from typing import Any

# A shared JSON-compatible dictionary, using the existing case/event schema.
AgentState = dict[str, Any]


class Agent(ABC):
    """One stage of the forensic pipeline."""

    @property
    def name(self) -> str:
        return type(self).__name__

    @abstractmethod
    def run(self, state: AgentState) -> AgentState:
        """Process the shared state and return the updated dictionary."""
        raise NotImplementedError

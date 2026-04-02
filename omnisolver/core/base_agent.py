"""Abstract base agent and result model for OmniSolver.

Every agent in the system inherits from :class:`BaseAgent` and exposes a
uniform ``async run(task, blackboard)`` interface.  Agents communicate
exclusively via the :class:`Blackboard`; there is **no** direct coupling
between agents.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any, ClassVar

from omnisolver.core.blackboard import Blackboard
from omnisolver.core.task import Task


# ---------------------------------------------------------------------------
# Agent result
# ---------------------------------------------------------------------------

@dataclass
class AgentResult:
    """Structured output returned by :meth:`BaseAgent.run`.

    Attributes
    ----------
    success:
        Whether the agent completed its task without fatal errors.
    data:
        Arbitrary structured payload (findings, scan results, …).
    errors:
        Human-readable error messages encountered during execution.
    new_tasks:
        Follow-up tasks the agent wants the Manager to schedule.
    """

    success: bool = True
    data: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    new_tasks: list[Task] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Abstract base agent
# ---------------------------------------------------------------------------

class BaseAgent(abc.ABC):
    """Abstract base class for all OmniSolver agents.

    Subclasses **must** override:
    * :pyattr:`agent_type` — a unique string identifier (used by the
      Registry and task routing).
    * :meth:`run` — the async entry-point that receives a task and the
      global blackboard.

    Optionally override :pyattr:`name`, :pyattr:`description`, and
    :pyattr:`capabilities` for richer introspection.
    """

    agent_type: ClassVar[str] = ""
    """Unique type key used by the registry for look-up and task dispatch."""

    @property
    def name(self) -> str:
        """Human-readable name (defaults to class name)."""
        return self.__class__.__name__

    @property
    def description(self) -> str:
        """Short description of this agent's purpose."""
        return self.__class__.__doc__ or ""

    @property
    def capabilities(self) -> list[str]:
        """List of high-level capabilities this agent provides."""
        return []

    # -- core interface -----------------------------------------------------

    @abc.abstractmethod
    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        """Execute *task* using shared *blackboard* for context and output.

        Implementations must:
        1. Read relevant state from *blackboard*.
        2. Perform their work (scans, analysis, exploitation, …).
        3. Write results back to *blackboard* (incremental updates only).
        4. Return an :class:`AgentResult` summarising the outcome.
        """
        ...

    # -- convenience --------------------------------------------------------

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} type={self.agent_type!r}>"

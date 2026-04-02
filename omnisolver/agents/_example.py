"""Example agent — used to validate registry auto-discovery wiring.

This module is intentionally prefixed with ``_`` to show that auto-discovery
picks up *all* modules in the ``agents`` package, regardless of naming
conventions.
"""

from __future__ import annotations

from omnisolver.core.base_agent import BaseAgent, AgentResult
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.registry import register_agent
from omnisolver.core.task import Task


@register_agent
class ExampleAgent(BaseAgent):
    """Minimal agent for testing registry and base-agent wiring."""

    agent_type = "example"

    @property
    def capabilities(self) -> list[str]:
        return ["echo", "selftest"]

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        """Simply echoes the task name back as structured data."""
        return AgentResult(
            success=True,
            data={"echo": task.name, "agent": self.name},
        )

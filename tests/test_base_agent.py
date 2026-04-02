"""Tests for omnisolver.core.base_agent — abstract base and AgentResult."""

from __future__ import annotations

import pytest

from omnisolver.core.base_agent import AgentResult, BaseAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.task import Task


# ---------------------------------------------------------------------------
# Concrete test agent
# ---------------------------------------------------------------------------

class _StubAgent(BaseAgent):
    """Minimal concrete agent for testing purposes."""

    agent_type = "stub"

    @property
    def capabilities(self) -> list[str]:
        return ["test"]

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        return AgentResult(success=True, data={"task_name": task.name})


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestBaseAgent:
    def test_cannot_instantiate_abstract(self) -> None:
        with pytest.raises(TypeError):
            BaseAgent()  # type: ignore[abstract]

    def test_concrete_subclass_instantiates(self) -> None:
        agent = _StubAgent()
        assert agent.agent_type == "stub"
        assert agent.name == "_StubAgent"
        assert "test" in agent.capabilities

    @pytest.mark.asyncio
    async def test_run_returns_agent_result(self) -> None:
        agent = _StubAgent()
        bb = Blackboard()
        task = Task(name="test_task")
        result = await agent.run(task, bb)
        assert isinstance(result, AgentResult)
        assert result.success is True
        assert result.data["task_name"] == "test_task"

    def test_repr(self) -> None:
        agent = _StubAgent()
        r = repr(agent)
        assert "StubAgent" in r
        assert "stub" in r

    def test_description_defaults_to_docstring(self) -> None:
        agent = _StubAgent()
        assert "Minimal concrete agent" in agent.description


class TestAgentResult:
    def test_default_values(self) -> None:
        r = AgentResult()
        assert r.success is True
        assert r.data == {}
        assert r.errors == []
        assert r.new_tasks == []

    def test_with_new_tasks(self) -> None:
        follow_up = Task(name="rescan")
        r = AgentResult(success=True, new_tasks=[follow_up])
        assert len(r.new_tasks) == 1
        assert r.new_tasks[0].name == "rescan"

    def test_with_errors(self) -> None:
        r = AgentResult(success=False, errors=["timeout", "connection refused"])
        assert not r.success
        assert len(r.errors) == 2

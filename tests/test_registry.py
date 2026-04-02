"""Tests for omnisolver.core.registry — agent registration and discovery."""

from __future__ import annotations

import pytest

from omnisolver.core.base_agent import AgentResult, BaseAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.registry import AgentRegistry, get_default_registry, register_agent
from omnisolver.core.task import Task


# ---------------------------------------------------------------------------
# Test agents (not using decorator — registered explicitly in tests)
# ---------------------------------------------------------------------------

class _AlphaAgent(BaseAgent):
    agent_type = "alpha"

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        return AgentResult(success=True)


class _BetaAgent(BaseAgent):
    agent_type = "beta"

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        return AgentResult(success=True)


class _NoTypeAgent(BaseAgent):
    agent_type = ""  # intentionally empty

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        return AgentResult(success=True)


# ---------------------------------------------------------------------------
# AgentRegistry
# ---------------------------------------------------------------------------

class TestAgentRegistry:
    def test_register_and_get(self) -> None:
        reg = AgentRegistry()
        reg.register(_AlphaAgent)
        assert reg.get("alpha") is _AlphaAgent

    def test_register_rejects_empty_type(self) -> None:
        reg = AgentRegistry()
        with pytest.raises(ValueError, match="non-empty"):
            reg.register(_NoTypeAgent)

    def test_register_rejects_duplicate_different_class(self) -> None:
        reg = AgentRegistry()
        reg.register(_AlphaAgent)

        # A different class claiming the same agent_type must be rejected
        class _AlphaClone(BaseAgent):
            agent_type = "alpha"

            async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
                return AgentResult()

        with pytest.raises(ValueError, match="already registered"):
            reg.register(_AlphaClone)

    def test_register_same_class_twice_is_idempotent(self) -> None:
        reg = AgentRegistry()
        reg.register(_AlphaAgent)
        reg.register(_AlphaAgent)  # no error
        assert len(reg) == 1

    def test_list_agents(self) -> None:
        reg = AgentRegistry()
        reg.register(_AlphaAgent)
        reg.register(_BetaAgent)
        agents = reg.list_agents()
        assert "alpha" in agents
        assert "beta" in agents
        assert len(agents) == 2

    def test_create(self) -> None:
        reg = AgentRegistry()
        reg.register(_AlphaAgent)
        instance = reg.create("alpha")
        assert isinstance(instance, _AlphaAgent)

    def test_create_raises_for_unknown(self) -> None:
        reg = AgentRegistry()
        with pytest.raises(KeyError, match="No agent registered"):
            reg.create("nonexistent")

    def test_contains(self) -> None:
        reg = AgentRegistry()
        reg.register(_AlphaAgent)
        assert "alpha" in reg
        assert "gamma" not in reg

    def test_repr(self) -> None:
        reg = AgentRegistry()
        reg.register(_AlphaAgent)
        assert "alpha" in repr(reg)


# ---------------------------------------------------------------------------
# Auto-discovery
# ---------------------------------------------------------------------------

class TestAutoDiscovery:
    def test_discover_agents_package(self) -> None:
        reg = AgentRegistry()
        discovered = reg.discover("omnisolver.agents")
        # The _example.py module defines ExampleAgent with agent_type="example"
        assert "example" in discovered
        assert reg.get("example") is not None

    def test_discovered_agent_can_be_instantiated(self) -> None:
        reg = AgentRegistry()
        reg.discover("omnisolver.agents")
        agent = reg.create("example")
        assert agent.agent_type == "example"


# ---------------------------------------------------------------------------
# Default registry + decorator
# ---------------------------------------------------------------------------

class TestDecoratorAndDefault:
    def test_default_registry_contains_example(self) -> None:
        # The @register_agent decorator on ExampleAgent fires at import time
        # of _example.py.  Importing the test module above triggers discovery,
        # but let's also ensure the default registry has it.
        from omnisolver.agents._example import ExampleAgent  # noqa: F401

        default = get_default_registry()
        assert "example" in default

    def test_decorator_returns_class_unchanged(self) -> None:
        @register_agent
        class _DecoratedAgent(BaseAgent):
            agent_type = "decorated_test"

            async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
                return AgentResult()

        assert _DecoratedAgent.agent_type == "decorated_test"
        default = get_default_registry()
        assert default.get("decorated_test") is _DecoratedAgent

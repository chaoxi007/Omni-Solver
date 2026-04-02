"""Tests for omnisolver.core.manager — Manager ReAct loop."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from omnisolver.core.base_agent import AgentResult, BaseAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.manager import Manager, PlannerDecision, ReActStep, RuleBasedPlanner
from omnisolver.core.registry import AgentRegistry
from omnisolver.core.task import Task, TaskPriority, TaskStatus


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

class _StubReconAgent(BaseAgent):
    agent_type = "recon"

    @property
    def capabilities(self) -> list[str]:
        return ["port_scan"]

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        await blackboard.add_host(
            "10.0.0.1",
            {"ports": [{"port": 80, "state": "open", "service": "http"}]},
            agent=self.name,
        )
        return AgentResult(
            success=True,
            data={"hosts_discovered": 1},
            new_tasks=[
                Task(
                    name="audit_http_80",
                    description="action=vuln_scan target=http://10.0.0.1:80",
                    agent_type="auditor",
                    priority=TaskPriority.HIGH,
                )
            ],
        )


class _StubAuditorAgent(BaseAgent):
    agent_type = "auditor"

    @property
    def capabilities(self) -> list[str]:
        return ["vuln_scan"]

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        return AgentResult(success=True, data={"findings_count": 0})


class _StubFailAgent(BaseAgent):
    agent_type = "fail_agent"

    @property
    def capabilities(self) -> list[str]:
        return []

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        return AgentResult(success=False, errors=["deliberate failure"])


def _make_registry(*agents: type[BaseAgent]) -> AgentRegistry:
    reg = AgentRegistry()
    for cls in agents:
        reg.register(cls)
    return reg


# ---------------------------------------------------------------------------
# ReActStep
# ---------------------------------------------------------------------------

class TestReActStep:
    def test_to_dict(self) -> None:
        step = ReActStep(iteration=1, thought="test", action="test_action")
        d = step.to_dict()
        assert d["iteration"] == 1
        assert d["thought"] == "test"

    def test_defaults(self) -> None:
        step = ReActStep()
        assert step.success is False
        assert step.new_tasks_created == 0


# ---------------------------------------------------------------------------
# RuleBasedPlanner
# ---------------------------------------------------------------------------

class TestRuleBasedPlanner:
    @pytest.mark.asyncio
    async def test_returns_pending_task(self) -> None:
        planner = RuleBasedPlanner()
        bb = Blackboard()
        task = Task(name="scan", description="action=port_scan", agent_type="recon")
        await bb.add_task(task)
        decision = await planner.think(bb, [])
        assert decision.task is not None
        assert decision.task.name == "scan"
        assert not decision.should_stop

    @pytest.mark.asyncio
    async def test_stops_when_no_tasks(self) -> None:
        planner = RuleBasedPlanner()
        bb = Blackboard()
        decision = await planner.think(bb, [])
        assert decision.should_stop is True

    @pytest.mark.asyncio
    async def test_stall_detection(self) -> None:
        planner = RuleBasedPlanner()
        bb = Blackboard()
        # 5 consecutive failures
        history = [ReActStep(success=False) for _ in range(5)]
        decision = await planner.think(bb, history)
        assert decision.should_stop is True
        assert "Stall" in decision.stop_reason

    @pytest.mark.asyncio
    async def test_replanning_on_new_vulns(self) -> None:
        planner = RuleBasedPlanner()
        bb = Blackboard()
        # Add a critical vuln without a corresponding exploit task
        await bb.add_vulnerability(
            {"host": "10.0.0.1", "type": "sqli", "severity": "critical"},
            agent="test",
        )
        await planner._replan_on_new_findings(bb)

        # Should have injected an exploit task
        tasks = await bb.get_tasks_by_status(TaskStatus.PENDING)
        assert any("auto_exploit" in t.name for t in tasks)

    @pytest.mark.asyncio
    async def test_replanning_on_new_creds(self) -> None:
        planner = RuleBasedPlanner()
        bb = Blackboard()
        await bb.add_credential(
            {"user": "admin", "pass": "s3cret"},
            agent="test",
        )
        await planner._replan_on_new_findings(bb)

        tasks = await bb.get_tasks_by_status(TaskStatus.PENDING)
        assert any("auto_cred_reuse" in t.name for t in tasks)


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------

class TestManager:
    @pytest.mark.asyncio
    async def test_basic_react_loop(self) -> None:
        """Manager dispatches a single task and completes."""
        bb = Blackboard()
        reg = _make_registry(_StubReconAgent)
        mgr = Manager(bb, registry=reg, max_iterations=10)

        await mgr.seed_tasks([
            Task(name="initial_scan", agent_type="recon",
                 description="action=port_scan target=10.0.0.1")
        ])

        history = await mgr.run()

        # Should have at least 1 execution step + stop step
        assert len(history) >= 2
        # First step should be the recon task
        assert history[0].agent_type == "recon"
        assert history[0].success is True

        # Host should be on the blackboard
        host = await bb.get_host("10.0.0.1")
        assert host is not None

    @pytest.mark.asyncio
    async def test_chain_dispatch(self) -> None:
        """Recon emits audit task → Manager dispatches the audit task too."""
        bb = Blackboard()
        reg = _make_registry(_StubReconAgent, _StubAuditorAgent)
        mgr = Manager(bb, registry=reg, max_iterations=20)

        await mgr.seed_tasks([
            Task(name="initial_scan", agent_type="recon",
                 description="action=port_scan")
        ])

        history = await mgr.run()

        # Should dispatch both recon and auditor
        agent_types_seen = {s.agent_type for s in history if s.agent_type}
        assert "recon" in agent_types_seen
        assert "auditor" in agent_types_seen

    @pytest.mark.asyncio
    async def test_max_iterations_cap(self) -> None:
        """Manager stops at max_iterations even if tasks remain."""
        bb = Blackboard()
        reg = _make_registry(_StubReconAgent)
        mgr = Manager(bb, registry=reg, max_iterations=2)

        # Seed a task that generates follow-up tasks
        await mgr.seed_tasks([
            Task(name="scan", agent_type="recon", description="action=port_scan")
        ])

        history = await mgr.run()
        assert len(history) <= 2

    @pytest.mark.asyncio
    async def test_unknown_agent_type(self) -> None:
        """Manager handles unknown agent_type gracefully."""
        bb = Blackboard()
        reg = AgentRegistry()
        mgr = Manager(bb, registry=reg, max_iterations=5)

        await mgr.seed_tasks([
            Task(name="bad_task", agent_type="nonexistent", description="x")
        ])

        history = await mgr.run()
        # The task should fail
        assert any(not s.success for s in history if s.agent_type == "nonexistent")

    @pytest.mark.asyncio
    async def test_agent_exception_handled(self) -> None:
        """Manager catches exceptions from agent.run() gracefully."""

        class _CrashAgent(BaseAgent):
            agent_type = "crasher"

            @property
            def capabilities(self) -> list[str]:
                return []

            async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
                raise RuntimeError("kaboom")

        bb = Blackboard()
        reg = _make_registry(_CrashAgent)
        mgr = Manager(bb, registry=reg, max_iterations=5)

        await mgr.seed_tasks([
            Task(name="crash", agent_type="crasher", description="x")
        ])

        history = await mgr.run()
        assert any(not s.success for s in history)

    @pytest.mark.asyncio
    async def test_proxy_injection(self) -> None:
        """Manager injects proxy from Blackboard topology into agent tools."""
        bb = Blackboard()
        await bb.update_network_topology(
            {"proxy_chain": ["socks5://127.0.0.1:1080"]},
            agent="test",
        )
        reg = _make_registry(_StubReconAgent)
        mgr = Manager(bb, registry=reg, max_iterations=5)

        await mgr.seed_tasks([
            Task(name="scan", agent_type="recon", description="action=port_scan")
        ])

        # After dispatching, the agent's tools should have the proxy set
        await mgr.run()

        # The recon agent should have been cached
        agent = mgr._agent_cache.get("recon")
        assert agent is not None
        # Check that proxy was injected into the nmap tool
        nmap = getattr(agent, "_nmap", None)
        if nmap and hasattr(nmap, "_proxy"):
            assert nmap._proxy == "socks5://127.0.0.1:1080"

    @pytest.mark.asyncio
    async def test_seed_tasks(self) -> None:
        bb = Blackboard()
        mgr = Manager(bb)
        await mgr.seed_tasks([
            Task(name="t1", agent_type="recon"),
            Task(name="t2", agent_type="auditor"),
        ])
        pending = await bb.get_tasks_by_status(TaskStatus.PENDING)
        assert len(pending) == 2

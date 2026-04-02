"""Integration test: 403 Forbidden → Re-scan scenario.

This is the **mandatory** test from prompt.txt §6:

  Scenario:
  - Executioner attempts exploit
  - Receives HTTP 403 Forbidden

  Manager MUST:
  1. Interpret this as potential access control restriction
  2. Trigger a new Recon sub-task (directory brute-force)
  3. Possibly invoke Auditor to detect WAF or auth bypass patterns
  4. Re-plan next steps

We simulate the entire flow end-to-end with mocked subprocesses, verifying
that the Manager's ReAct loop correctly handles the 403, schedules the
follow-up tasks, and dispatches them.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from omnisolver.core.base_agent import AgentResult, BaseAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.manager import Manager
from omnisolver.core.registry import AgentRegistry
from omnisolver.core.task import Task, TaskPriority, TaskStatus


# ---------------------------------------------------------------------------
# Stub agents for the scenario
# ---------------------------------------------------------------------------

class ScenarioExecutioner(BaseAgent):
    """Fake executioner that returns 403 Forbidden."""

    agent_type = "executioner"

    @property
    def capabilities(self) -> list[str]:
        return ["exploit"]

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        """Simulates detecting 403 Forbidden and emitting recon + auditor tasks."""
        return AgentResult(
            success=False,
            data={
                "target": "http://10.0.0.1",
                "vuln_type": "sqli",
                "exit_code": 0,
                "stderr": "",
                "analysis": {
                    "success": False,
                    "failure_type": "access_denied",
                    "errors": ["HTTP 403 Forbidden"],
                    "credentials": [],
                    "proof": "",
                },
            },
            errors=["HTTP 403 Forbidden — possible access control restriction"],
            new_tasks=[
                Task(
                    name="rescan_dirs_http://10.0.0.1",
                    description="action=dir_bruteforce url=http://10.0.0.1",
                    agent_type="recon",
                    priority=TaskPriority.HIGH,
                    parent_id=task.id,
                ),
                Task(
                    name="audit_waf_http://10.0.0.1",
                    description="action=pattern_match target=http://10.0.0.1",
                    agent_type="auditor",
                    priority=TaskPriority.HIGH,
                    parent_id=task.id,
                ),
            ],
        )


class ScenarioRecon(BaseAgent):
    """Fake recon that reports directory brute-force results."""

    agent_type = "recon"

    @property
    def capabilities(self) -> list[str]:
        return ["dir_bruteforce"]

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        await blackboard.update_host(
            "10.0.0.1",
            {"discovered_paths": [
                {"url": "http://10.0.0.1/api/v2", "status": 200},
                {"url": "http://10.0.0.1/admin", "status": 302},
            ]},
            agent=self.name,
        )
        return AgentResult(
            success=True,
            data={"paths_found": 2},
        )


class ScenarioAuditor(BaseAgent):
    """Fake auditor that detects a WAF bypass opportunity."""

    agent_type = "auditor"

    @property
    def capabilities(self) -> list[str]:
        return ["pattern_match"]

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        await blackboard.add_vulnerability(
            {
                "host": "10.0.0.1",
                "type": "waf_bypass",
                "severity": "high",
                "confidence": 0.7,
                "proof": "Pattern match: WAF header detected, X-Forwarded-For bypass possible",
            },
            agent=self.name,
        )
        return AgentResult(
            success=True,
            data={"matches": 1},
        )


# ---------------------------------------------------------------------------
# Integration test
# ---------------------------------------------------------------------------

class Test403Scenario:
    """End-to-end test: Executioner gets 403 → Manager re-plans → dispatches
    Recon dir_bruteforce + Auditor pattern_match → Auditor finds WAF bypass."""

    @pytest.mark.asyncio
    async def test_full_403_replan_flow(self) -> None:
        # Setup
        bb = Blackboard()
        await bb.add_host("10.0.0.1", {
            "ports": [{"port": 80, "state": "open", "service": "http"}],
            "os": "Linux",
        })

        reg = AgentRegistry()
        reg.register(ScenarioExecutioner)
        reg.register(ScenarioRecon)
        reg.register(ScenarioAuditor)

        mgr = Manager(bb, registry=reg, max_iterations=20)

        # Seed: the executioner tries to exploit a SQL injection
        await mgr.seed_tasks([
            Task(
                name="exploit_sqli_10.0.0.1",
                description="action=exploit target=http://10.0.0.1 vuln_type=sqli",
                agent_type="executioner",
                priority=TaskPriority.HIGH,
            )
        ])

        # Execute the full ReAct loop
        history = await mgr.run()

        # ----- Assertions -----

        # 1. Executioner was dispatched and failed
        exec_steps = [s for s in history if s.agent_type == "executioner"]
        assert len(exec_steps) >= 1
        assert exec_steps[0].success is False
        assert "403" in exec_steps[0].observation

        # 2. Recon was dispatched (dir_bruteforce follow-up)
        recon_steps = [s for s in history if s.agent_type == "recon"]
        assert len(recon_steps) >= 1
        assert recon_steps[0].success is True

        # 3. Auditor was dispatched (pattern_match follow-up)
        auditor_steps = [s for s in history if s.agent_type == "auditor"]
        assert len(auditor_steps) >= 1
        assert auditor_steps[0].success is True

        # 4. Blackboard has the discovered paths from recon
        host = await bb.get_host("10.0.0.1")
        assert host is not None
        assert "discovered_paths" in host

        # 5. Blackboard has the WAF bypass vuln from auditor
        vulns = await bb.get_section("vulnerabilities")
        assert any(v.get("type") == "waf_bypass" for v in vulns)

        # 6. The original exploit task should be marked FAILED
        original_task = [
            s for s in history
            if s.task_name == "exploit_sqli_10.0.0.1"
        ]
        assert len(original_task) == 1
        assert original_task[0].success is False

    @pytest.mark.asyncio
    async def test_replan_injects_exploit_for_waf_bypass(self) -> None:
        """After auditor finds WAF bypass (high severity), the RuleBasedPlanner
        should inject an auto_exploit task on the next iteration."""
        bb = Blackboard()
        await bb.add_host("10.0.0.1", {"ports": [{"port": 80}]})

        reg = AgentRegistry()
        reg.register(ScenarioExecutioner)
        reg.register(ScenarioRecon)
        reg.register(ScenarioAuditor)

        mgr = Manager(bb, registry=reg, max_iterations=30)

        await mgr.seed_tasks([
            Task(
                name="exploit_sqli_10.0.0.1",
                description="action=exploit target=http://10.0.0.1 vuln_type=sqli",
                agent_type="executioner",
                priority=TaskPriority.HIGH,
            )
        ])

        history = await mgr.run()

        # The RuleBasedPlanner's _replan_on_new_findings should have injected
        # an auto_exploit task for the high-severity WAF bypass vuln
        state = await bb.get_state()
        task_names = [t["name"] for t in state["tasks"]]
        assert any("auto_exploit" in name for name in task_names), (
            f"Expected auto_exploit task but found: {task_names}"
        )

    @pytest.mark.asyncio
    async def test_history_records_chain(self) -> None:
        """Verify the full chain is in history: executioner → recon → auditor."""
        bb = Blackboard()
        reg = AgentRegistry()
        reg.register(ScenarioExecutioner)
        reg.register(ScenarioRecon)
        reg.register(ScenarioAuditor)
        mgr = Manager(bb, registry=reg, max_iterations=20)

        await mgr.seed_tasks([
            Task(name="exploit", agent_type="executioner",
                 description="action=exploit target=http://10.0.0.1 vuln_type=sqli",
                 priority=TaskPriority.HIGH)
        ])

        history = await mgr.run()
        executed_types = [s.agent_type for s in history if s.agent_type]

        # The chain should be: executioner → (recon or auditor) → ...
        assert executed_types[0] == "executioner"
        # Both recon and auditor should appear after executioner
        remaining = set(executed_types[1:])
        assert "recon" in remaining
        assert "auditor" in remaining

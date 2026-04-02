"""Manager — the central ReAct loop orchestrator for OmniSolver.

The Manager implements a dynamic **ReAct** (Reason + Act) loop:

    Thought → Action → Observation → Update → (repeat)

It never follows a fixed pipeline.  Instead, a pluggable :class:`Planner`
analyses the current Blackboard state on every iteration and decides what
to do next.  The shipped :class:`RuleBasedPlanner` uses heuristics; swap
it for an ``LLMPlanner`` to call Claude / GPT for decision-making.
"""

from __future__ import annotations

import abc
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol, runtime_checkable

from omnisolver.core.base_agent import AgentResult, BaseAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.logging import get_logger
from omnisolver.core.registry import AgentRegistry, get_default_registry
from omnisolver.core.task import Task, TaskPriority, TaskQueue, TaskStatus

log = get_logger("manager")


# ---------------------------------------------------------------------------
# ReAct step record
# ---------------------------------------------------------------------------

@dataclass
class ReActStep:
    """Record of one iteration of the ReAct loop."""

    iteration: int = 0
    thought: str = ""
    action: str = ""
    agent_type: str = ""
    task_name: str = ""
    observation: str = ""
    success: bool = False
    new_tasks_created: int = 0
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "iteration": self.iteration,
            "thought": self.thought,
            "action": self.action,
            "agent_type": self.agent_type,
            "task_name": self.task_name,
            "observation": self.observation,
            "success": self.success,
            "new_tasks_created": self.new_tasks_created,
            "timestamp": self.timestamp,
        }


# ---------------------------------------------------------------------------
# Planner protocol
# ---------------------------------------------------------------------------

@dataclass
class PlannerDecision:
    """Output of a planner's ``think`` method."""

    thought: str = ""
    action: str = ""          # human-readable description of action
    task: Task | None = None  # the task to execute (None → stop)
    should_stop: bool = False
    stop_reason: str = ""


@runtime_checkable
class Planner(Protocol):
    """Interface for the strategy that drives the Manager's decisions."""

    async def think(
        self,
        blackboard: Blackboard,
        history: list[ReActStep],
    ) -> PlannerDecision:
        """Analyse the blackboard and recent history; decide next step."""
        ...


# ---------------------------------------------------------------------------
# Rule-based planner (ships out of the box — no LLM needed)
# ---------------------------------------------------------------------------

class RuleBasedPlanner:
    """Heuristic-driven planner for the ReAct loop.

    Decision priority:
    1. Pop the highest-priority pending task from the queue.
    2. If no pending tasks but there are unexplored hosts → create recon tasks.
    3. If no work remains → signal stop.

    Re-planning triggers (checked each iteration before popping):
    - New high/critical vulns → inject exploitation tasks.
    - New credentials → inject credential-reuse scan tasks.
    """

    async def think(
        self,
        blackboard: Blackboard,
        history: list[ReActStep],
    ) -> PlannerDecision:
        # ---- re-planning checks -------------------------------------------
        await self._replan_on_new_findings(blackboard)

        # ---- try to pop a pending task ------------------------------------
        task = await blackboard.pop_task()

        if task is not None:
            thought = (
                f"Pending task available: [{task.priority.name}] "
                f"'{task.name}' for agent '{task.agent_type}'"
            )
            action = f"Dispatch '{task.name}' to {task.agent_type} agent"
            return PlannerDecision(thought=thought, action=action, task=task)

        # ---- check if there's anything left to do -------------------------
        state = await blackboard.get_state()

        # Are there running tasks we should wait for?
        running = await blackboard.get_tasks_by_status(TaskStatus.RUNNING)
        if running:
            return PlannerDecision(
                thought="Tasks still running — waiting for completion",
                action="wait",
                should_stop=False,
                task=None,
            )

        # Stall detection — if last N steps all failed, stop
        recent_failures = sum(
            1 for s in history[-5:] if not s.success
        ) if history else 0
        if recent_failures >= 5:
            return PlannerDecision(
                thought="Last 5 iterations all failed — stalling",
                action="stop",
                should_stop=True,
                stop_reason="Stall detected: 5 consecutive failures",
            )

        # No more work
        return PlannerDecision(
            thought="No pending tasks and no new opportunities detected",
            action="stop",
            should_stop=True,
            stop_reason="All tasks completed or no further actions available",
        )

    # -- re-planning helpers ------------------------------------------------

    async def _replan_on_new_findings(self, blackboard: Blackboard) -> None:
        """Inject new tasks when high-value findings appear on the Blackboard
        but haven't been acted on yet.

        We check the history to avoid duplicate task creation.
        """
        state = await blackboard.get_state()
        existing_task_names = {t["name"] for t in state.get("tasks", [])}

        # High/critical vulns without corresponding exploit tasks
        for vuln in state.get("vulnerabilities", []):
            if vuln.get("severity") in ("high", "critical") and not vuln.get("exploited"):
                host = vuln.get("host", "")
                vtype = vuln.get("type", "unknown")
                task_name = f"auto_exploit_{vtype}_{host}"
                if task_name not in existing_task_names:
                    await blackboard.add_task(
                        Task(
                            name=task_name,
                            description=(
                                f"action=exploit target={host} "
                                f"vuln_type={vtype}"
                            ),
                            agent_type="executioner",
                            priority=TaskPriority.HIGH,
                        ),
                        agent="manager.replanner",
                    )

        # New credentials → scan for credential reuse
        for cred in state.get("credentials", []):
            user = cred.get("user", "")
            task_name = f"auto_cred_reuse_{user}"
            if task_name not in existing_task_names:
                await blackboard.add_task(
                    Task(
                        name=task_name,
                        description=(
                            f"action=port_scan target=all "
                            f"cred_user={user}"
                        ),
                        agent_type="recon",
                        priority=TaskPriority.MEDIUM,
                    ),
                    agent="manager.replanner",
                )


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------

class Manager:
    """Central orchestrator running the ReAct loop.

    Parameters
    ----------
    blackboard:
        The shared state.
    registry:
        Agent registry to look up and instantiate agents.
    planner:
        Strategy for deciding what to do next.  Defaults to
        :class:`RuleBasedPlanner`.
    max_iterations:
        Safety cap on loop iterations to prevent infinite execution.
    """

    def __init__(
        self,
        blackboard: Blackboard,
        registry: AgentRegistry | None = None,
        planner: Planner | None = None,
        max_iterations: int = 100,
    ) -> None:
        self.blackboard = blackboard
        self.registry = registry or get_default_registry()
        self.planner: Planner = planner or RuleBasedPlanner()
        self.max_iterations = max_iterations
        self.history: list[ReActStep] = []
        self._agent_cache: dict[str, BaseAgent] = {}

    # -- main loop ----------------------------------------------------------

    async def run(self) -> list[ReActStep]:
        """Execute the ReAct loop until the planner signals stop or
        ``max_iterations`` is reached.

        Returns the full history of :class:`ReActStep` records.
        """
        log.info("Manager starting ReAct loop")

        for iteration in range(1, self.max_iterations + 1):
            # 1. THOUGHT — planner analyses state
            decision = await self.planner.think(self.blackboard, self.history)

            step = ReActStep(
                iteration=iteration,
                thought=decision.thought,
                action=decision.action,
            )

            log.info(
                "ReAct: Thought",
                extra={"data": {"iteration": iteration, "thought": decision.thought}},
            )

            if decision.should_stop:
                step.observation = f"Stopping: {decision.stop_reason}"
                self.history.append(step)
                log.info(
                    "ReAct: Stop",
                    extra={"data": {"reason": decision.stop_reason}},
                )
                break

            if decision.task is None:
                # Planner said "wait" (running tasks exist) — skip this iteration
                step.observation = "Waiting for running tasks"
                self.history.append(step)
                continue

            task = decision.task
            step.agent_type = task.agent_type
            step.task_name = task.name

            # 2. ACTION — mark task running
            await self.blackboard.update_task(
                task.id, TaskStatus.RUNNING, agent="manager"
            )

            log.info(
                "ReAct: Action",
                extra={
                    "data": {
                        "iteration": iteration,
                        "agent_type": task.agent_type,
                        "task": task.name,
                    }
                },
            )

            # 3. EXECUTE — dispatch to agent
            result = await self._dispatch(task)

            # 4. OBSERVE
            step.success = result.success
            if result.success:
                step.observation = (
                    f"Agent '{task.agent_type}' completed '{task.name}' successfully. "
                    f"Data keys: {list(result.data.keys())}"
                )
                await self.blackboard.update_task(
                    task.id, TaskStatus.COMPLETED, result.data, agent="manager"
                )
            else:
                step.observation = (
                    f"Agent '{task.agent_type}' failed '{task.name}'. "
                    f"Errors: {result.errors}"
                )
                await self.blackboard.update_task(
                    task.id, TaskStatus.FAILED, result.data, agent="manager"
                )

            log.info(
                "ReAct: Observation",
                extra={"data": {"iteration": iteration, "observation": step.observation}},
            )

            # 5. UPDATE — schedule follow-up tasks emitted by the agent
            for new_task in result.new_tasks:
                await self.blackboard.add_task(new_task, agent=task.agent_type)
                step.new_tasks_created += 1

            log.info(
                "ReAct: Update",
                extra={
                    "data": {
                        "iteration": iteration,
                        "new_tasks": step.new_tasks_created,
                    }
                },
            )

            self.history.append(step)

        log.info(
            "Manager finished",
            extra={"data": {"total_iterations": len(self.history)}},
        )
        return self.history

    # -- agent dispatch -----------------------------------------------------

    async def _dispatch(self, task: Task) -> AgentResult:
        """Instantiate (or reuse) the appropriate agent and run the task."""
        agent_type = task.agent_type

        # Get or create agent instance
        agent = self._agent_cache.get(agent_type)
        if agent is None:
            try:
                agent = self.registry.create(agent_type)
                self._agent_cache[agent_type] = agent
            except KeyError:
                return AgentResult(
                    success=False,
                    errors=[f"No agent registered for type '{agent_type}'"],
                )

        # Set proxy on agent's tools if pivoter has established a chain
        await self._inject_proxy_into_agent(agent)

        try:
            return await agent.run(task, self.blackboard)
        except Exception as exc:
            log.error(
                "Agent raised exception",
                extra={"data": {"agent_type": agent_type, "error": str(exc)}},
                exc_info=True,
            )
            return AgentResult(
                success=False,
                errors=[f"Agent exception: {exc}"],
            )

    async def _inject_proxy_into_agent(self, agent: BaseAgent) -> None:
        """If a proxy chain exists on the Blackboard, inject it into the
        agent's tools (if the agent exposes tool objects)."""
        topo = await self.blackboard.get_section("network_topology")
        proxy_chain = topo.get("proxy_chain", [])
        if not proxy_chain:
            return

        # Use the last (outermost) proxy in the chain
        active_proxy = proxy_chain[-1]

        # Inject into tool attributes (convention: agents expose _toolname)
        for attr_name in dir(agent):
            if attr_name.startswith("_") and not attr_name.startswith("__"):
                tool = getattr(agent, attr_name, None)
                if hasattr(tool, "_proxy"):
                    tool._proxy = active_proxy

    # -- convenience --------------------------------------------------------

    async def seed_tasks(self, tasks: list[Task]) -> None:
        """Add initial tasks to the Blackboard's queue before starting the loop."""
        for task in tasks:
            await self.blackboard.add_task(task, agent="manager.seed")

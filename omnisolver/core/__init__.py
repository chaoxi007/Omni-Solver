"""OmniSolver core infrastructure — Blackboard, BaseAgent, Registry, Tasks, Logging, Manager."""

from omnisolver.core.blackboard import Blackboard
from omnisolver.core.base_agent import BaseAgent, AgentResult
from omnisolver.core.registry import AgentRegistry, register_agent
from omnisolver.core.task import Task, TaskStatus, TaskPriority, TaskQueue
from omnisolver.core.logging import get_logger, configure_logging
from omnisolver.core.manager import Manager, RuleBasedPlanner, ReActStep

__all__ = [
    "Blackboard",
    "BaseAgent",
    "AgentResult",
    "AgentRegistry",
    "register_agent",
    "Task",
    "TaskStatus",
    "TaskPriority",
    "TaskQueue",
    "get_logger",
    "configure_logging",
    "Manager",
    "RuleBasedPlanner",
    "ReActStep",
]


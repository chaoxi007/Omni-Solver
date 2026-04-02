"""Agent Registry with auto-discovery for OmniSolver.

The registry provides two registration mechanisms:

1. **Decorator-based** — use ``@register_agent`` on any :class:`BaseAgent`
   subclass to register it immediately upon import.
2. **Package scanning** — call :meth:`AgentRegistry.discover` with a package
   path (e.g. ``omnisolver.agents``) to automatically import every module in
   that package, which triggers the decorators above.

Example::

    from omnisolver.core.registry import register_agent
    from omnisolver.core.base_agent import BaseAgent, AgentResult
    from omnisolver.core.task import Task
    from omnisolver.core.blackboard import Blackboard

    @register_agent
    class MyAgent(BaseAgent):
        agent_type = "my_agent"

        async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
            return AgentResult(success=True)
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import Any, Type

from omnisolver.core.base_agent import BaseAgent
from omnisolver.core.logging import get_logger

log = get_logger("registry")


# ---------------------------------------------------------------------------
# Global registry singleton
# ---------------------------------------------------------------------------

class AgentRegistry:
    """Central catalogue of agent types available to the Manager."""

    def __init__(self) -> None:
        self._agents: dict[str, Type[BaseAgent]] = {}

    # -- registration -------------------------------------------------------

    def register(self, agent_cls: Type[BaseAgent]) -> None:
        """Manually register an agent class.

        Raises ``ValueError`` if *agent_cls.agent_type* is empty or already
        registered to a **different** class.
        """
        agent_type = getattr(agent_cls, "agent_type", "")
        if not agent_type:
            raise ValueError(
                f"{agent_cls.__name__} must define a non-empty 'agent_type'."
            )
        existing = self._agents.get(agent_type)
        if existing is not None and existing is not agent_cls:
            raise ValueError(
                f"agent_type {agent_type!r} already registered to "
                f"{existing.__name__}; cannot re-register to "
                f"{agent_cls.__name__}."
            )
        self._agents[agent_type] = agent_cls
        log.info(
            "Agent registered",
            extra={"data": {"agent_type": agent_type, "class": agent_cls.__name__}},
        )

    # -- auto-discovery -----------------------------------------------------

    def discover(self, package_name: str) -> list[str]:
        """Import all modules in *package_name* and collect registered agents.

        Returns a list of newly discovered ``agent_type`` strings.

        Under the hood this uses :func:`pkgutil.walk_packages` to iterate
        every module in the package.  Each module's ``@register_agent``
        decorators fire on import, registering into the global default
        registry.  This method then pulls any new agents from the default
        registry into *self* so that ``discover()`` works on non-default
        registry instances as well.
        """
        package = importlib.import_module(package_name)
        before = set(self._agents.keys())
        default_before = set(_default_registry._agents.keys())

        prefix = package.__name__ + "."
        path = getattr(package, "__path__", None)
        if path is None:
            return []

        for _importer, modname, _ispkg in pkgutil.walk_packages(
            path, prefix=prefix
        ):
            try:
                importlib.import_module(modname)
            except Exception:
                log.warning(
                    "Failed to import module during discovery",
                    extra={"data": {"module": modname}},
                    exc_info=True,
                )

        # Pull agents that were registered into the default registry during
        # module imports into *this* registry instance as well.
        default_after = set(_default_registry._agents.keys())
        for agent_type in default_after - default_before:
            if agent_type not in self._agents:
                self._agents[agent_type] = _default_registry._agents[agent_type]

        # Also pull any agents that were already in the default registry
        # before discovery but are new to *this* instance.
        for agent_type, cls in _default_registry._agents.items():
            if agent_type not in self._agents:
                self._agents[agent_type] = cls

        after = set(self._agents.keys())
        discovered = sorted(after - before)
        if discovered:
            log.info(
                "Discovery complete",
                extra={"data": {"new_agent_types": discovered}},
            )
        return discovered

    # -- look-up / factory --------------------------------------------------

    def get(self, agent_type: str) -> Type[BaseAgent] | None:
        """Return the class registered under *agent_type*, or ``None``."""
        return self._agents.get(agent_type)

    def list_agents(self) -> dict[str, Type[BaseAgent]]:
        """Return a copy of the full agent-type → class mapping."""
        return dict(self._agents)

    def create(self, agent_type: str, **kwargs: Any) -> BaseAgent:
        """Instantiate and return an agent of the given type.

        Raises ``KeyError`` if *agent_type* is not registered.
        """
        cls = self._agents.get(agent_type)
        if cls is None:
            raise KeyError(
                f"No agent registered for type {agent_type!r}. "
                f"Available: {sorted(self._agents.keys())}"
            )
        return cls(**kwargs)

    # -- introspection ------------------------------------------------------

    def __contains__(self, agent_type: str) -> bool:
        return agent_type in self._agents

    def __len__(self) -> int:
        return len(self._agents)

    def __repr__(self) -> str:
        types = ", ".join(sorted(self._agents.keys()))
        return f"<AgentRegistry [{types}]>"


# ---------------------------------------------------------------------------
# Module-level default registry + decorator
# ---------------------------------------------------------------------------

_default_registry = AgentRegistry()


def register_agent(cls: Type[BaseAgent]) -> Type[BaseAgent]:
    """Class decorator — registers *cls* into the default global registry."""
    _default_registry.register(cls)
    return cls


def get_default_registry() -> AgentRegistry:
    """Return the module-level default :class:`AgentRegistry`."""
    return _default_registry

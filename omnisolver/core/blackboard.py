"""Global Blackboard — the shared state for all OmniSolver agents.

Every mutation is **append-only**: data is added or fields are extended, but
existing entries are never silently overwritten.  All state changes are
recorded in an internal history log with timestamps and agent attribution.

The Blackboard owns a :class:`TaskQueue` for task lifecycle management and
exposes convenience wrappers so callers need not interact with the queue
directly.
"""

from __future__ import annotations

import asyncio
import copy
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from omnisolver.core.logging import get_logger
from omnisolver.core.task import Task, TaskQueue, TaskStatus

log = get_logger("blackboard")


# ---------------------------------------------------------------------------
# History entry
# ---------------------------------------------------------------------------

@dataclass
class HistoryEntry:
    """Immutable record of a single Blackboard mutation."""

    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    action: str = ""
    agent: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "action": self.action,
            "agent": self.agent,
            "details": self.details,
        }


# ---------------------------------------------------------------------------
# Blackboard
# ---------------------------------------------------------------------------

class Blackboard:
    """Centralised shared state for the OmniSolver multi-agent system.

    Parameters
    ----------
    state:
        Optional starting state dict (useful for deserialisation).
    """

    def __init__(self, state: dict[str, Any] | None = None) -> None:
        init = state or {}
        self._hosts: dict[str, dict[str, Any]] = dict(init.get("hosts", {}))
        self._vulnerabilities: list[dict[str, Any]] = list(
            init.get("vulnerabilities", [])
        )
        self._credentials: list[dict[str, Any]] = list(
            init.get("credentials", [])
        )
        self._network_topology: dict[str, Any] = {
            "pivot_nodes": list(
                init.get("network_topology", {}).get("pivot_nodes", [])
            ),
            "proxy_chain": list(
                init.get("network_topology", {}).get("proxy_chain", [])
            ),
        }
        self._history: list[HistoryEntry] = []
        self._task_queue = TaskQueue()
        self._lock = asyncio.Lock()

    # -- History helper (internal) -----------------------------------------

    def _record(
        self, action: str, agent: str = "", details: dict[str, Any] | None = None
    ) -> None:
        entry = HistoryEntry(action=action, agent=agent, details=details or {})
        self._history.append(entry)
        log.debug(
            "Blackboard mutation",
            extra={"data": entry.to_dict()},
        )

    # =====================================================================
    # Host management
    # =====================================================================

    async def add_host(
        self,
        ip: str,
        data: dict[str, Any],
        *,
        agent: str = "",
    ) -> None:
        """Register a new host or **merge** additional data into an
        existing entry (incremental-only: lists are extended, dicts are
        deep-merged, scalars are updated).
        """
        async with self._lock:
            if ip in self._hosts:
                self._hosts[ip] = _deep_merge(self._hosts[ip], data)
            else:
                self._hosts[ip] = dict(data)
            self._record("add_host", agent, {"ip": ip, "data": data})

    async def update_host(
        self,
        ip: str,
        patch: dict[str, Any],
        *,
        agent: str = "",
    ) -> None:
        """Apply an incremental *patch* to an existing host entry."""
        async with self._lock:
            if ip not in self._hosts:
                self._hosts[ip] = {}
            self._hosts[ip] = _deep_merge(self._hosts[ip], patch)
            self._record("update_host", agent, {"ip": ip, "patch": patch})

    async def get_host(self, ip: str) -> dict[str, Any] | None:
        """Return a snapshot of a single host entry, or None."""
        async with self._lock:
            host = self._hosts.get(ip)
            return copy.deepcopy(host) if host else None

    # =====================================================================
    # Vulnerabilities
    # =====================================================================

    async def add_vulnerability(
        self,
        vuln: dict[str, Any],
        *,
        agent: str = "",
    ) -> None:
        """Append a new vulnerability finding (never overwrites)."""
        async with self._lock:
            self._vulnerabilities.append(dict(vuln))
            self._record("add_vulnerability", agent, {"vuln": vuln})

    # =====================================================================
    # Credentials
    # =====================================================================

    async def add_credential(
        self,
        cred: dict[str, Any],
        *,
        agent: str = "",
    ) -> None:
        """Append a new credential (never overwrites)."""
        async with self._lock:
            self._credentials.append(dict(cred))
            self._record("add_credential", agent, {"cred": cred})

    # =====================================================================
    # Network topology
    # =====================================================================

    async def update_network_topology(
        self,
        patch: dict[str, Any],
        *,
        agent: str = "",
    ) -> None:
        """Incrementally extend the network topology (append to lists)."""
        async with self._lock:
            self._network_topology = _deep_merge(
                self._network_topology, patch
            )
            self._record("update_network_topology", agent, {"patch": patch})

    # =====================================================================
    # Task tracking (delegates to TaskQueue)
    # =====================================================================

    async def add_task(self, task: Task, *, agent: str = "") -> None:
        """Push a task onto the global priority queue."""
        await self._task_queue.push(task)
        self._record("add_task", agent, {"task": task.to_dict()})

    async def update_task(
        self,
        task_id: str,
        status: TaskStatus,
        result: dict[str, Any] | None = None,
        *,
        agent: str = "",
    ) -> Optional[Task]:
        """Transition a task's status, optionally attaching a result."""
        task = await self._task_queue.update_status(task_id, status, result)
        if task:
            self._record(
                "update_task",
                agent,
                {"task_id": task_id, "status": status.name, "result": result},
            )
        return task

    async def pop_task(self) -> Task | None:
        """Pop the highest-priority pending task from the queue."""
        return await self._task_queue.pop()

    async def peek_task(self) -> Task | None:
        """Peek at the next pending task without removing it."""
        return await self._task_queue.peek()

    async def get_task(self, task_id: str) -> Task | None:
        """Retrieve a task by ID."""
        return await self._task_queue.get_by_id(task_id)

    async def get_tasks_by_status(self, status: TaskStatus) -> list[Task]:
        """Return all tasks matching *status*."""
        return await self._task_queue.get_by_status(status)

    # =====================================================================
    # Snapshot / serialisation
    # =====================================================================

    async def get_state(self) -> dict[str, Any]:
        """Return a deep-copy snapshot of the entire blackboard state."""
        async with self._lock:
            all_tasks = await self._task_queue.all_tasks()
            return {
                "hosts": copy.deepcopy(self._hosts),
                "vulnerabilities": copy.deepcopy(self._vulnerabilities),
                "credentials": copy.deepcopy(self._credentials),
                "network_topology": copy.deepcopy(self._network_topology),
                "tasks": [t.to_dict() for t in all_tasks],
                "history": [h.to_dict() for h in self._history],
            }

    async def get_section(self, name: str) -> Any:
        """Return a deep-copy of a single top-level section.

        Valid names: ``hosts``, ``vulnerabilities``, ``credentials``,
        ``network_topology``, ``tasks``, ``history``.
        """
        state = await self.get_state()
        if name not in state:
            raise KeyError(f"Unknown blackboard section: {name!r}")
        return state[name]

    async def to_json(self, *, indent: int = 2) -> str:
        """Serialise the full blackboard to a JSON string."""
        return json.dumps(await self.get_state(), indent=indent, default=str)

    @classmethod
    def from_json(cls, data: str) -> "Blackboard":
        """Deserialise a blackboard from a JSON string.

        Note: history entries from the serialised data are **not** restored
        (they are a log of the original session).  The new instance starts
        with a clean history.
        """
        parsed = json.loads(data)
        return cls(state=parsed)

    # =====================================================================
    # History access
    # =====================================================================

    @property
    def history(self) -> list[HistoryEntry]:
        """Direct read-only access to the history log."""
        return list(self._history)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _deep_merge(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge *patch* into *base* (incremental / append-only).

    * **dicts** are recursively merged.
    * **lists** are extended (appended).
    * Scalars in *patch* override those in *base*.
    """
    merged = dict(base)
    for key, value in patch.items():
        if key in merged:
            existing = merged[key]
            if isinstance(existing, dict) and isinstance(value, dict):
                merged[key] = _deep_merge(existing, value)
            elif isinstance(existing, list) and isinstance(value, list):
                merged[key] = existing + value
            else:
                merged[key] = value
        else:
            merged[key] = value
    return merged

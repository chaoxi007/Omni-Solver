"""Task model and async-safe priority queue for OmniSolver.

Provides the ``Task`` dataclass with lifecycle tracking (status, priority,
parent/dependency relationships) and the ``TaskQueue`` backed by a heap
that yields the highest-priority ready task on each ``pop()``.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum, auto
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class TaskStatus(IntEnum):
    """Lifecycle status of a task."""
    PENDING = auto()
    RUNNING = auto()
    COMPLETED = auto()
    FAILED = auto()


class TaskPriority(IntEnum):
    """Priority level — lower numeric value → higher urgency."""
    CRITICAL = 1
    HIGH = 2
    MEDIUM = 3
    LOW = 4


# ---------------------------------------------------------------------------
# Task dataclass
# ---------------------------------------------------------------------------

@dataclass
class Task:
    """Represents a single unit of work dispatched to an agent."""

    name: str
    description: str = ""
    agent_type: str = ""
    priority: TaskPriority = TaskPriority.MEDIUM
    status: TaskStatus = TaskStatus.PENDING

    # Hierarchy / DAG
    parent_id: Optional[str] = None
    dependencies: list[str] = field(default_factory=list)

    # Result
    result: Optional[dict[str, Any]] = None

    # Metadata
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    updated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    # --- helpers -----------------------------------------------------------

    def touch(self) -> None:
        """Refresh ``updated_at`` to current UTC time."""
        self.updated_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict[str, Any]:
        """Serialise the task to a plain dict (JSON-safe)."""
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "agent_type": self.agent_type,
            "priority": self.priority.name,
            "status": self.status.name,
            "parent_id": self.parent_id,
            "dependencies": list(self.dependencies),
            "result": self.result,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    # Comparison support for heapq (priority, then creation order).
    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Task):
            return NotImplemented
        if self.priority != other.priority:
            return self.priority < other.priority  # lower int → higher prio
        return self.created_at < other.created_at


# ---------------------------------------------------------------------------
# Priority queue
# ---------------------------------------------------------------------------

class TaskQueue:
    """Async-safe priority queue of :class:`Task` objects.

    Internally the queue uses :mod:`heapq` so that ``pop()`` always returns
    the highest-priority (lowest ``TaskPriority`` value) task that is still
    ``PENDING``.
    """

    def __init__(self) -> None:
        self._heap: list[Task] = []
        self._index: dict[str, Task] = {}  # task_id → Task
        self._lock = asyncio.Lock()

    # -- mutators -----------------------------------------------------------

    async def push(self, task: Task) -> None:
        """Add a task to the queue."""
        import heapq

        async with self._lock:
            heapq.heappush(self._heap, task)
            self._index[task.id] = task

    async def pop(self) -> Task | None:
        """Remove and return the highest-priority ``PENDING`` task.

        Returns ``None`` when the queue holds no pending work.
        """
        import heapq

        async with self._lock:
            # Rebuild a clean heap skipping non-pending entries.
            pending: list[Task] = [
                t for t in self._heap if t.status == TaskStatus.PENDING
            ]
            heapq.heapify(pending)
            self._heap = pending
            if not pending:
                return None
            task = heapq.heappop(self._heap)
            return task

    async def peek(self) -> Task | None:
        """Return, without removing, the next pending task."""
        async with self._lock:
            for t in sorted(self._heap):
                if t.status == TaskStatus.PENDING:
                    return t
            return None

    # -- queries ------------------------------------------------------------

    async def get_by_id(self, task_id: str) -> Task | None:
        """Look up a task by its id."""
        async with self._lock:
            return self._index.get(task_id)

    async def get_by_status(self, status: TaskStatus) -> list[Task]:
        """Return all tasks matching *status*, sorted by priority."""
        async with self._lock:
            return sorted(
                [t for t in self._index.values() if t.status == status]
            )

    async def update_status(
        self,
        task_id: str,
        status: TaskStatus,
        result: dict[str, Any] | None = None,
    ) -> Task | None:
        """Transition a task to a new *status*, optionally attaching *result*."""
        async with self._lock:
            task = self._index.get(task_id)
            if task is None:
                return None
            task.status = status
            if result is not None:
                task.result = result
            task.touch()
            return task

    # -- introspection ------------------------------------------------------

    async def all_tasks(self) -> list[Task]:
        """Return every tracked task (all statuses)."""
        async with self._lock:
            return list(self._index.values())

    @property
    def size(self) -> int:
        """Total number of tasks ever pushed (including completed/failed)."""
        return len(self._index)

    def __len__(self) -> int:
        return len(self._index)

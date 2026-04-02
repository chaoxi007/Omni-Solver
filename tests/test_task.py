"""Tests for omnisolver.core.task — Task model and TaskQueue."""

from __future__ import annotations

import asyncio
import pytest

from omnisolver.core.task import Task, TaskPriority, TaskQueue, TaskStatus


# ---------------------------------------------------------------------------
# Task dataclass
# ---------------------------------------------------------------------------

class TestTask:
    def test_default_fields(self) -> None:
        t = Task(name="scan")
        assert t.name == "scan"
        assert t.status == TaskStatus.PENDING
        assert t.priority == TaskPriority.MEDIUM
        assert t.id  # auto-generated
        assert t.created_at
        assert t.dependencies == []

    def test_to_dict_roundtrip(self) -> None:
        t = Task(name="exploit", agent_type="executioner", priority=TaskPriority.HIGH)
        d = t.to_dict()
        assert d["name"] == "exploit"
        assert d["priority"] == "HIGH"
        assert d["status"] == "PENDING"
        assert d["agent_type"] == "executioner"

    def test_touch_updates_timestamp(self) -> None:
        t = Task(name="t")
        old = t.updated_at
        # Tiny sleep to ensure time moves forward
        import time
        time.sleep(0.01)
        t.touch()
        assert t.updated_at >= old

    def test_ordering_by_priority(self) -> None:
        low = Task(name="low", priority=TaskPriority.LOW)
        critical = Task(name="crit", priority=TaskPriority.CRITICAL)
        assert critical < low

    def test_ordering_same_priority_by_creation(self) -> None:
        import time
        a = Task(name="a", priority=TaskPriority.MEDIUM)
        time.sleep(0.01)
        b = Task(name="b", priority=TaskPriority.MEDIUM)
        assert a < b  # earlier creation comes first

    def test_subtask_hierarchy(self) -> None:
        parent = Task(name="parent")
        child = Task(name="child", parent_id=parent.id)
        assert child.parent_id == parent.id

    def test_dependency_tracking(self) -> None:
        dep = Task(name="dependency")
        t = Task(name="dependent", dependencies=[dep.id])
        assert dep.id in t.dependencies


# ---------------------------------------------------------------------------
# TaskQueue
# ---------------------------------------------------------------------------

class TestTaskQueue:
    @pytest.mark.asyncio
    async def test_push_and_pop(self) -> None:
        q = TaskQueue()
        t = Task(name="task1")
        await q.push(t)
        assert q.size == 1
        popped = await q.pop()
        assert popped is not None
        assert popped.id == t.id

    @pytest.mark.asyncio
    async def test_priority_ordering(self) -> None:
        q = TaskQueue()
        low = Task(name="low", priority=TaskPriority.LOW)
        high = Task(name="high", priority=TaskPriority.HIGH)
        crit = Task(name="crit", priority=TaskPriority.CRITICAL)
        # Push in non-priority order
        await q.push(low)
        await q.push(crit)
        await q.push(high)

        first = await q.pop()
        assert first is not None and first.name == "crit"
        second = await q.pop()
        assert second is not None and second.name == "high"
        third = await q.pop()
        assert third is not None and third.name == "low"

    @pytest.mark.asyncio
    async def test_pop_returns_none_when_empty(self) -> None:
        q = TaskQueue()
        assert await q.pop() is None

    @pytest.mark.asyncio
    async def test_peek_does_not_remove(self) -> None:
        q = TaskQueue()
        t = Task(name="peek_me")
        await q.push(t)
        peeked = await q.peek()
        assert peeked is not None and peeked.id == t.id
        # Still available
        popped = await q.pop()
        assert popped is not None and popped.id == t.id

    @pytest.mark.asyncio
    async def test_update_status(self) -> None:
        q = TaskQueue()
        t = Task(name="work")
        await q.push(t)
        updated = await q.update_status(t.id, TaskStatus.RUNNING)
        assert updated is not None
        assert updated.status == TaskStatus.RUNNING

    @pytest.mark.asyncio
    async def test_update_status_with_result(self) -> None:
        q = TaskQueue()
        t = Task(name="work")
        await q.push(t)
        result = {"output": "done"}
        await q.update_status(t.id, TaskStatus.COMPLETED, result)
        task = await q.get_by_id(t.id)
        assert task is not None
        assert task.result == result
        assert task.status == TaskStatus.COMPLETED

    @pytest.mark.asyncio
    async def test_get_by_status(self) -> None:
        q = TaskQueue()
        t1 = Task(name="a")
        t2 = Task(name="b")
        await q.push(t1)
        await q.push(t2)
        await q.update_status(t1.id, TaskStatus.RUNNING)
        running = await q.get_by_status(TaskStatus.RUNNING)
        assert len(running) == 1
        assert running[0].id == t1.id

    @pytest.mark.asyncio
    async def test_pop_skips_non_pending(self) -> None:
        q = TaskQueue()
        t1 = Task(name="done", priority=TaskPriority.CRITICAL)
        t2 = Task(name="pending", priority=TaskPriority.LOW)
        await q.push(t1)
        await q.push(t2)
        await q.update_status(t1.id, TaskStatus.COMPLETED)
        popped = await q.pop()
        assert popped is not None and popped.name == "pending"

    @pytest.mark.asyncio
    async def test_all_tasks(self) -> None:
        q = TaskQueue()
        await q.push(Task(name="a"))
        await q.push(Task(name="b"))
        all_t = await q.all_tasks()
        assert len(all_t) == 2

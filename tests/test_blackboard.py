"""Tests for omnisolver.core.blackboard — shared state management."""

from __future__ import annotations

import json
import pytest

from omnisolver.core.blackboard import Blackboard, HistoryEntry, _deep_merge
from omnisolver.core.task import Task, TaskPriority, TaskStatus


# ---------------------------------------------------------------------------
# Deep merge helper
# ---------------------------------------------------------------------------

class TestDeepMerge:
    def test_merge_dicts(self) -> None:
        base = {"a": {"x": 1}}
        patch = {"a": {"y": 2}, "b": 3}
        result = _deep_merge(base, patch)
        assert result == {"a": {"x": 1, "y": 2}, "b": 3}

    def test_merge_lists_appends(self) -> None:
        base = {"items": [1, 2]}
        patch = {"items": [3]}
        result = _deep_merge(base, patch)
        assert result["items"] == [1, 2, 3]

    def test_scalar_override(self) -> None:
        base = {"key": "old"}
        patch = {"key": "new"}
        result = _deep_merge(base, patch)
        assert result["key"] == "new"


# ---------------------------------------------------------------------------
# HistoryEntry
# ---------------------------------------------------------------------------

class TestHistoryEntry:
    def test_to_dict(self) -> None:
        entry = HistoryEntry(action="add_host", agent="recon", details={"ip": "1.2.3.4"})
        d = entry.to_dict()
        assert d["action"] == "add_host"
        assert d["agent"] == "recon"
        assert "timestamp" in d


# ---------------------------------------------------------------------------
# Blackboard
# ---------------------------------------------------------------------------

class TestBlackboard:
    @pytest.mark.asyncio
    async def test_initial_state_is_empty(self) -> None:
        bb = Blackboard()
        state = await bb.get_state()
        assert state["hosts"] == {}
        assert state["vulnerabilities"] == []
        assert state["credentials"] == []
        assert state["network_topology"]["pivot_nodes"] == []
        assert state["tasks"] == []
        assert state["history"] == []

    # -- Hosts --------------------------------------------------------------

    @pytest.mark.asyncio
    async def test_add_host(self) -> None:
        bb = Blackboard()
        await bb.add_host("10.0.0.1", {"ports": [22, 80], "os": "Linux"}, agent="recon")
        host = await bb.get_host("10.0.0.1")
        assert host is not None
        assert host["ports"] == [22, 80]
        assert host["os"] == "Linux"

    @pytest.mark.asyncio
    async def test_add_host_merges_incrementally(self) -> None:
        bb = Blackboard()
        await bb.add_host("10.0.0.1", {"ports": [22]})
        await bb.add_host("10.0.0.1", {"ports": [80], "os": "Linux"})
        host = await bb.get_host("10.0.0.1")
        assert host is not None
        assert host["ports"] == [22, 80]  # lists extended
        assert host["os"] == "Linux"

    @pytest.mark.asyncio
    async def test_update_host(self) -> None:
        bb = Blackboard()
        await bb.add_host("10.0.0.1", {"os": "Linux"})
        await bb.update_host("10.0.0.1", {"services": {"http": "nginx"}})
        host = await bb.get_host("10.0.0.1")
        assert host is not None
        assert host["services"]["http"] == "nginx"

    @pytest.mark.asyncio
    async def test_get_host_returns_none_for_unknown(self) -> None:
        bb = Blackboard()
        assert await bb.get_host("192.168.1.1") is None

    # -- Vulnerabilities ----------------------------------------------------

    @pytest.mark.asyncio
    async def test_add_vulnerability(self) -> None:
        bb = Blackboard()
        vuln = {
            "host": "10.0.0.1",
            "type": "sqli",
            "severity": "high",
            "confidence": 0.9,
            "proof": "error-based",
        }
        await bb.add_vulnerability(vuln, agent="auditor")
        vulns = await bb.get_section("vulnerabilities")
        assert len(vulns) == 1
        assert vulns[0]["type"] == "sqli"

    # -- Credentials --------------------------------------------------------

    @pytest.mark.asyncio
    async def test_add_credential(self) -> None:
        bb = Blackboard()
        cred = {"service": "ssh", "user": "root", "pass": "123", "type": "cleartext"}
        await bb.add_credential(cred, agent="executioner")
        creds = await bb.get_section("credentials")
        assert len(creds) == 1
        assert creds[0]["user"] == "root"

    # -- Network topology ---------------------------------------------------

    @pytest.mark.asyncio
    async def test_update_network_topology(self) -> None:
        bb = Blackboard()
        await bb.update_network_topology(
            {"pivot_nodes": ["10.0.0.1"], "proxy_chain": ["socks5://10.0.0.1:1080"]}
        )
        topo = await bb.get_section("network_topology")
        assert "10.0.0.1" in topo["pivot_nodes"]

    # -- Task integration ---------------------------------------------------

    @pytest.mark.asyncio
    async def test_add_and_pop_task(self) -> None:
        bb = Blackboard()
        task = Task(name="scan_ports", agent_type="recon", priority=TaskPriority.HIGH)
        await bb.add_task(task, agent="manager")
        popped = await bb.pop_task()
        assert popped is not None
        assert popped.name == "scan_ports"

    @pytest.mark.asyncio
    async def test_update_task_status(self) -> None:
        bb = Blackboard()
        task = Task(name="exploit")
        await bb.add_task(task)
        updated = await bb.update_task(task.id, TaskStatus.COMPLETED, {"flag": "found"})
        assert updated is not None
        assert updated.status == TaskStatus.COMPLETED
        assert updated.result == {"flag": "found"}

    @pytest.mark.asyncio
    async def test_get_tasks_by_status(self) -> None:
        bb = Blackboard()
        t1 = Task(name="a")
        t2 = Task(name="b")
        await bb.add_task(t1)
        await bb.add_task(t2)
        await bb.update_task(t1.id, TaskStatus.RUNNING)
        running = await bb.get_tasks_by_status(TaskStatus.RUNNING)
        assert len(running) == 1

    # -- History ------------------------------------------------------------

    @pytest.mark.asyncio
    async def test_history_recorded(self) -> None:
        bb = Blackboard()
        await bb.add_host("1.1.1.1", {"ports": [53]}, agent="recon")
        assert len(bb.history) == 1
        assert bb.history[0].action == "add_host"
        assert bb.history[0].agent == "recon"

    @pytest.mark.asyncio
    async def test_multiple_mutations_recorded(self) -> None:
        bb = Blackboard()
        await bb.add_host("10.0.0.1", {})
        await bb.add_vulnerability({"type": "xss"})
        await bb.add_credential({"user": "admin"})
        assert len(bb.history) == 3

    # -- Snapshot / serialisation -------------------------------------------

    @pytest.mark.asyncio
    async def test_get_state_returns_deep_copy(self) -> None:
        bb = Blackboard()
        await bb.add_host("10.0.0.1", {"ports": [22]})
        state = await bb.get_state()
        # Mutating the snapshot must not affect the blackboard
        state["hosts"]["10.0.0.1"]["ports"].append(9999)
        host = await bb.get_host("10.0.0.1")
        assert host is not None
        assert 9999 not in host["ports"]

    @pytest.mark.asyncio
    async def test_json_roundtrip(self) -> None:
        bb = Blackboard()
        await bb.add_host("10.0.0.1", {"ports": [22, 80], "os": "Linux"})
        await bb.add_vulnerability({"type": "rce", "severity": "critical"})

        json_str = await bb.to_json()
        parsed = json.loads(json_str)
        assert "10.0.0.1" in parsed["hosts"]

        bb2 = Blackboard.from_json(json_str)
        host = await bb2.get_host("10.0.0.1")
        assert host is not None
        assert host["ports"] == [22, 80]

    @pytest.mark.asyncio
    async def test_get_section_raises_for_unknown(self) -> None:
        bb = Blackboard()
        with pytest.raises(KeyError, match="Unknown blackboard section"):
            await bb.get_section("nonexistent")

    # -- Constructor with initial state -------------------------------------

    @pytest.mark.asyncio
    async def test_init_with_state(self) -> None:
        bb = Blackboard(state={
            "hosts": {"192.168.1.1": {"ports": [443]}},
            "vulnerabilities": [{"type": "ssrf"}],
            "credentials": [{"user": "test"}],
            "network_topology": {"pivot_nodes": ["gw"], "proxy_chain": []},
        })
        host = await bb.get_host("192.168.1.1")
        assert host is not None
        assert host["ports"] == [443]
        vulns = await bb.get_section("vulnerabilities")
        assert len(vulns) == 1

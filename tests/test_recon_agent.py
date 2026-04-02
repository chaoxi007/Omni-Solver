"""Tests for omnisolver.agents.recon_agent — ReconAgent with mocked tools."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from omnisolver.agents.recon_agent import ReconAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.task import Task
from omnisolver.tools.base_tool import ToolResult


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

NMAP_PARSED = {
    "hosts": {
        "10.0.0.1": {
            "status": "up",
            "ports": [
                {"port": 22, "protocol": "tcp", "state": "open",
                 "service": "ssh", "product": "OpenSSH", "version": "8.9"},
                {"port": 80, "protocol": "tcp", "state": "open",
                 "service": "http", "product": "nginx", "version": "1.18"},
            ],
            "os": "Linux",
            "hostnames": ["target.local"],
        }
    },
    "scan_info": {"scanner": "nmap"},
}

DIRSEARCH_PARSED = {
    "paths": [
        {"url": "http://10.0.0.1/admin", "status": 200, "size": 512, "redirect": ""},
        {"url": "http://10.0.0.1/api", "status": 200, "size": 128, "redirect": ""},
        {"url": "http://10.0.0.1/assets", "status": 301, "size": 0, "redirect": ""},
    ]
}


def _make_tool_result(success: bool, parsed: dict) -> ToolResult:
    return ToolResult(
        success=success,
        exit_code=0 if success else 1,
        stdout="raw",
        stderr="" if success else "error",
        parsed_data=parsed,
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestReconAgent:
    def test_agent_type(self) -> None:
        agent = ReconAgent()
        assert agent.agent_type == "recon"
        assert "port_scan" in agent.capabilities

    @pytest.mark.asyncio
    async def test_port_scan(self) -> None:
        agent = ReconAgent()
        bb = Blackboard()
        task = Task(name="scan", description="action=port_scan target=10.0.0.1")

        with patch.object(
            agent._nmap, "execute",
            new_callable=AsyncMock,
            return_value=_make_tool_result(True, NMAP_PARSED),
        ):
            result = await agent.run(task, bb)

        assert result.success is True
        assert result.data["hosts_discovered"] == 1

        # Blackboard should contain the host
        host = await bb.get_host("10.0.0.1")
        assert host is not None
        assert host["os"] == "Linux"
        assert len(host["ports"]) == 2

        # Should emit audit tasks for HTTP services
        assert any(t.agent_type == "auditor" for t in result.new_tasks)

    @pytest.mark.asyncio
    async def test_port_scan_tool_failure(self) -> None:
        agent = ReconAgent()
        bb = Blackboard()
        task = Task(name="scan", description="action=port_scan target=10.0.0.1")

        with patch.object(
            agent._nmap, "execute",
            new_callable=AsyncMock,
            return_value=_make_tool_result(False, {}),
        ):
            result = await agent.run(task, bb)

        assert result.success is False
        assert len(result.errors) > 0

    @pytest.mark.asyncio
    async def test_dir_bruteforce(self) -> None:
        agent = ReconAgent()
        bb = Blackboard()
        # Pre-populate host
        await bb.add_host("10.0.0.1", {"ports": [{"port": 80}]})
        task = Task(
            name="dirscan",
            description="action=dir_bruteforce url=http://10.0.0.1 ip=10.0.0.1",
        )

        with patch.object(
            agent._dirsearch, "execute",
            new_callable=AsyncMock,
            return_value=_make_tool_result(True, DIRSEARCH_PARSED),
        ):
            result = await agent.run(task, bb)

        assert result.success is True
        assert result.data["paths_found"] == 3

        # Host should now have discovered_paths
        host = await bb.get_host("10.0.0.1")
        assert host is not None
        assert "discovered_paths" in host

        # Interesting paths should trigger audit tasks
        admin_tasks = [t for t in result.new_tasks if "admin" in t.name]
        assert len(admin_tasks) > 0

    @pytest.mark.asyncio
    async def test_unknown_action(self) -> None:
        agent = ReconAgent()
        bb = Blackboard()
        task = Task(name="bad", description="action=foobar")
        result = await agent.run(task, bb)
        assert result.success is False

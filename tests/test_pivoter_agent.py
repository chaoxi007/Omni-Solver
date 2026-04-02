"""Tests for omnisolver.agents.pivoter_agent — PivoterAgent."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from omnisolver.agents.pivoter_agent import PivoterAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.task import Task


class TestPivoterAgent:
    def test_agent_type(self) -> None:
        agent = PivoterAgent()
        assert agent.agent_type == "pivoter"
        assert "setup_tunnel" in agent.capabilities
        assert "manage_proxy_chain" in agent.capabilities
        assert "check_reachability" in agent.capabilities

    # ---- setup_tunnel -----

    @pytest.mark.asyncio
    async def test_setup_tunnel_success(self) -> None:
        agent = PivoterAgent()
        bb = Blackboard()
        task = Task(
            name="pivot",
            description="action=setup_tunnel pivot_host=10.0.0.2 listen_port=1080",
        )

        with patch.object(
            agent, "_run_tunnel_command",
            new_callable=AsyncMock,
            return_value={"success": True, "stdout": "", "stderr": "", "exit_code": 0},
        ):
            result = await agent.run(task, bb)

        assert result.success is True
        assert result.data["proxy_url"] == "socks5://127.0.0.1:1080"
        assert result.data["pivot_host"] == "10.0.0.2"

        # Topology should be updated
        topo = await bb.get_section("network_topology")
        assert len(topo["proxy_chain"]) >= 1
        assert "socks5://127.0.0.1:1080" in topo["proxy_chain"]
        assert len(topo["pivot_nodes"]) >= 1

    @pytest.mark.asyncio
    async def test_setup_tunnel_failure(self) -> None:
        agent = PivoterAgent()
        bb = Blackboard()
        task = Task(
            name="pivot",
            description="action=setup_tunnel pivot_host=10.0.0.2",
        )

        with patch.object(
            agent, "_run_tunnel_command",
            new_callable=AsyncMock,
            return_value={"success": False, "stderr": "Connection refused", "exit_code": 1},
        ):
            result = await agent.run(task, bb)

        assert result.success is False

    @pytest.mark.asyncio
    async def test_setup_tunnel_no_host(self) -> None:
        agent = PivoterAgent()
        bb = Blackboard()
        task = Task(name="pivot", description="action=setup_tunnel")
        result = await agent.run(task, bb)
        assert result.success is False

    # ---- manage_proxy_chain -----

    @pytest.mark.asyncio
    async def test_manage_proxy_chain_add_hop(self) -> None:
        agent = PivoterAgent()
        bb = Blackboard()
        # Pre-existing chain
        await bb.update_network_topology(
            {"proxy_chain": ["socks5://127.0.0.1:1080"]},
            agent="test",
        )

        task = Task(
            name="chain",
            description="action=manage_proxy_chain new_hop=socks5://127.0.0.1:2080",
        )
        result = await agent.run(task, bb)

        assert result.success is True
        assert result.data["chain_length"] == 2

        topo = await bb.get_section("network_topology")
        assert "socks5://127.0.0.1:2080" in topo["proxy_chain"]

    @pytest.mark.asyncio
    async def test_manage_proxy_chain_no_duplicate(self) -> None:
        agent = PivoterAgent()
        bb = Blackboard()
        await bb.update_network_topology(
            {"proxy_chain": ["socks5://127.0.0.1:1080"]},
            agent="test",
        )
        task = Task(
            name="chain",
            description="action=manage_proxy_chain new_hop=socks5://127.0.0.1:1080",
        )
        result = await agent.run(task, bb)
        assert result.data["chain_length"] == 1  # no duplicate added

    @pytest.mark.asyncio
    async def test_manage_proxy_chain_optimize(self) -> None:
        """Optimize removes dead hops."""
        agent = PivoterAgent()
        bb = Blackboard()
        await bb.update_network_topology(
            {"proxy_chain": ["socks5://127.0.0.1:1080", "socks5://127.0.0.1:2080"]},
            agent="test",
        )

        # Mock _test_proxy to say first is alive, second is dead
        call_count = 0

        async def mock_test(proxy_url: str) -> bool:
            nonlocal call_count
            call_count += 1
            return call_count == 1  # first alive, second dead

        task = Task(name="chain", description="action=manage_proxy_chain optimize=true")
        with patch.object(agent, "_test_proxy", side_effect=mock_test):
            result = await agent.run(task, bb)

        assert result.data["chain_length"] == 1

    # ---- check_reachability -----

    @pytest.mark.asyncio
    async def test_check_reachability_reachable(self) -> None:
        agent = PivoterAgent()
        bb = Blackboard()

        task = Task(
            name="check",
            description="action=check_reachability target=10.0.0.5:80",
        )
        with patch.object(agent, "_test_direct", new_callable=AsyncMock, return_value=True):
            result = await agent.run(task, bb)

        assert result.success is True
        assert result.data["reachable"] is True
        # Should suggest scanning the reachable target
        assert len(result.new_tasks) >= 1
        assert result.new_tasks[0].agent_type == "recon"

    @pytest.mark.asyncio
    async def test_check_reachability_unreachable(self) -> None:
        agent = PivoterAgent()
        bb = Blackboard()

        task = Task(
            name="check",
            description="action=check_reachability target=10.0.0.5:80",
        )
        with patch.object(agent, "_test_direct", new_callable=AsyncMock, return_value=False):
            result = await agent.run(task, bb)

        assert result.data["reachable"] is False
        assert len(result.new_tasks) == 0

    @pytest.mark.asyncio
    async def test_check_reachability_no_target(self) -> None:
        agent = PivoterAgent()
        bb = Blackboard()
        task = Task(name="check", description="action=check_reachability")
        result = await agent.run(task, bb)
        assert result.success is False

    @pytest.mark.asyncio
    async def test_unknown_action(self) -> None:
        agent = PivoterAgent()
        bb = Blackboard()
        task = Task(name="bad", description="action=unknown")
        result = await agent.run(task, bb)
        assert result.success is False

    # ---- helpers -----

    def test_build_tunnel_command_ssh(self) -> None:
        cmd = PivoterAgent._build_tunnel_command("socks5", "10.0.0.2", 1080, {"user": "admin"})
        assert "ssh" in cmd
        assert "-D 1080" in cmd
        assert "admin@10.0.0.2" in cmd

    def test_build_tunnel_command_chisel(self) -> None:
        cmd = PivoterAgent._build_tunnel_command("chisel", "10.0.0.2", 1080, {})
        assert "chisel" in cmd
        assert "10.0.0.2" in cmd

    def test_get_active_proxy(self) -> None:
        topo = {"proxy_chain": ["socks5://a:1", "socks5://b:2"]}
        assert PivoterAgent.get_active_proxy(topo) == "socks5://b:2"

    def test_get_active_proxy_empty(self) -> None:
        assert PivoterAgent.get_active_proxy({"proxy_chain": []}) is None

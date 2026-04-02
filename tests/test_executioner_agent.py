"""Tests for omnisolver.agents.executioner_agent — ExecutionerAgent with mocked subprocess."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from omnisolver.agents.executioner_agent import ExecutionerAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.task import Task


class TestExecutionerAgent:
    def test_agent_type(self) -> None:
        agent = ExecutionerAgent()
        assert agent.agent_type == "executioner"
        assert "exploit" in agent.capabilities

    @pytest.mark.asyncio
    async def test_exploit_success(self) -> None:
        """Simulates a successful exploit that outputs credentials."""
        agent = ExecutionerAgent()
        bb = Blackboard()
        task = Task(
            name="exploit_sqli",
            description="action=exploit target=http://10.0.0.1 vuln_type=sqli command=echo success",
        )

        mock_result = {
            "stdout": "success\nusername=admin password=s3cret\n",
            "stderr": "",
            "exit_code": 0,
            "elapsed": 0.5,
            "timed_out": False,
        }

        with patch.object(
            agent, "_run_sandboxed",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            result = await agent.run(task, bb)

        assert result.success is True
        assert result.data["credentials_found"] >= 1

        # Credentials should be on the blackboard
        creds = await bb.get_section("credentials")
        assert len(creds) >= 1
        assert creds[0]["user"] == "admin"

    @pytest.mark.asyncio
    async def test_exploit_403_forbidden(self) -> None:
        """Simulates HTTP 403 → should emit recon + audit follow-up tasks."""
        agent = ExecutionerAgent()
        bb = Blackboard()
        task = Task(
            name="exploit_rce",
            description="action=exploit target=http://10.0.0.1 vuln_type=rce command=curl http://10.0.0.1",
        )

        mock_result = {
            "stdout": "403 Forbidden\n",
            "stderr": "",
            "exit_code": 0,
            "elapsed": 0.3,
            "timed_out": False,
        }

        with patch.object(
            agent, "_run_sandboxed",
            new_callable=AsyncMock,
            return_value=mock_result,
        ):
            result = await agent.run(task, bb)

        assert result.success is False
        assert result.data["analysis"]["failure_type"] == "access_denied"

        # Should suggest dir_bruteforce + audit tasks
        assert len(result.new_tasks) >= 2
        agent_types = {t.agent_type for t in result.new_tasks}
        assert "recon" in agent_types
        assert "auditor" in agent_types

    @pytest.mark.asyncio
    async def test_exploit_waf_detected(self) -> None:
        """Simulates WAF blocking the exploit."""
        agent = ExecutionerAgent()
        bb = Blackboard()
        task = Task(
            name="exploit",
            description="action=exploit target=http://10.0.0.1 vuln_type=sqli command=curl x",
        )

        with patch.object(
            agent, "_run_sandboxed",
            new_callable=AsyncMock,
            return_value={
                "stdout": "WAF blocked request",
                "stderr": "",
                "exit_code": 1,
                "elapsed": 1,
                "timed_out": False,
            },
        ):
            result = await agent.run(task, bb)

        assert result.success is False
        assert result.data["analysis"]["failure_type"] == "waf_detected"
        assert any(t.agent_type == "auditor" for t in result.new_tasks)

    @pytest.mark.asyncio
    async def test_exploit_connection_error(self) -> None:
        agent = ExecutionerAgent()
        bb = Blackboard()
        task = Task(
            name="exploit",
            description="action=exploit target=10.0.0.1 vuln_type=rce command=curl x",
        )

        with patch.object(
            agent, "_run_sandboxed",
            new_callable=AsyncMock,
            return_value={
                "stdout": "",
                "stderr": "Connection refused",
                "exit_code": 1,
                "elapsed": 0.1,
                "timed_out": False,
            },
        ):
            result = await agent.run(task, bb)

        assert result.data["analysis"]["failure_type"] == "connection_error"
        assert any(t.agent_type == "recon" for t in result.new_tasks)

    @pytest.mark.asyncio
    async def test_exploit_no_command(self) -> None:
        """Without a command or enough params to generate one, should fail."""
        agent = ExecutionerAgent()
        bb = Blackboard()
        task = Task(name="exploit", description="action=exploit")

        result = await agent.run(task, bb)
        assert result.success is False
        assert any("No exploit command" in e for e in result.errors)

    @pytest.mark.asyncio
    async def test_generate_exploit_command_sqli(self) -> None:
        cmd = ExecutionerAgent._generate_exploit_command({
            "target": "http://10.0.0.1",
            "vuln_type": "sqli",
            "matched_at": "http://10.0.0.1/search",
        })
        assert "curl" in cmd
        assert "10.0.0.1/search" in cmd

    @pytest.mark.asyncio
    async def test_generate_exploit_command_path_traversal(self) -> None:
        cmd = ExecutionerAgent._generate_exploit_command({
            "target": "http://10.0.0.1",
            "vuln_type": "path_traversal",
        })
        assert "etc/passwd" in cmd

    def test_analyse_output_auth_failed(self) -> None:
        agent = ExecutionerAgent()
        analysis = agent._analyse_output("", "401 Unauthorized", 1)
        assert analysis["failure_type"] == "auth_failed"

    def test_analyse_output_success_with_shell(self) -> None:
        agent = ExecutionerAgent()
        analysis = agent._analyse_output("session opened\nuid=0(root)", "", 0)
        assert analysis["success"] is True
        assert analysis["proof"]

    @pytest.mark.asyncio
    async def test_unknown_action(self) -> None:
        agent = ExecutionerAgent()
        bb = Blackboard()
        task = Task(name="bad", description="action=unknown")
        result = await agent.run(task, bb)
        assert result.success is False

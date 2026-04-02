"""Tests for omnisolver.agents.auditor_agent — AuditorAgent with mocked tools."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from omnisolver.agents.auditor_agent import AuditorAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.task import Task
from omnisolver.tools.base_tool import ToolResult


NUCLEI_PARSED = {
    "findings": [
        {
            "template_id": "cve-2021-44228",
            "name": "Log4Shell RCE",
            "severity": "critical",
            "type": "http",
            "host": "http://10.0.0.1",
            "matched_at": "http://10.0.0.1/api",
            "description": "Apache Log4j2 RCE",
            "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
            "extracted_results": [],
            "curl_command": "",
        },
        {
            "template_id": "cve-2023-1234",
            "name": "Medium vuln",
            "severity": "medium",
            "type": "http",
            "host": "http://10.0.0.1",
            "matched_at": "http://10.0.0.1/login",
            "description": "Some medium finding",
            "reference": [],
            "extracted_results": [],
            "curl_command": "",
        },
    ]
}


class TestAuditorAgent:
    def test_agent_type(self) -> None:
        agent = AuditorAgent()
        assert agent.agent_type == "auditor"
        assert "vuln_scan" in agent.capabilities

    @pytest.mark.asyncio
    async def test_vuln_scan(self) -> None:
        agent = AuditorAgent()
        bb = Blackboard()
        task = Task(name="audit", description="action=vuln_scan target=http://10.0.0.1")

        with patch.object(
            agent._nuclei, "execute",
            new_callable=AsyncMock,
            return_value=ToolResult(
                success=True, exit_code=0,
                stdout="", stderr="",
                parsed_data=NUCLEI_PARSED,
            ),
        ):
            result = await agent.run(task, bb)

        assert result.success is True
        assert result.data["findings_count"] == 2

        # Vulnerabilities written to blackboard
        vulns = await bb.get_section("vulnerabilities")
        assert len(vulns) == 2
        crit = [v for v in vulns if v["severity"] == "critical"]
        assert len(crit) == 1
        assert crit[0]["confidence"] == 0.95

        # Critical finding → executioner task
        exec_tasks = [t for t in result.new_tasks if t.agent_type == "executioner"]
        assert len(exec_tasks) >= 1

    @pytest.mark.asyncio
    async def test_vuln_scan_tool_failure(self) -> None:
        agent = AuditorAgent()
        bb = Blackboard()
        task = Task(name="audit", description="action=vuln_scan target=http://10.0.0.1")

        with patch.object(
            agent._nuclei, "execute",
            new_callable=AsyncMock,
            return_value=ToolResult(success=False, exit_code=1, stderr="fail"),
        ):
            result = await agent.run(task, bb)

        assert result.success is False

    @pytest.mark.asyncio
    async def test_pattern_match(self) -> None:
        agent = AuditorAgent()
        bb = Blackboard()
        # Add a host with a vulnerable service version
        await bb.add_host("10.0.0.1", {
            "ports": [
                {"port": 80, "state": "open", "service": "http",
                 "product": "Apache", "version": "2.4.49"},
            ],
            "services": {"80": "http (Apache 2.4.49)"},
        })
        task = Task(name="pattern", description="action=pattern_match")

        result = await agent.run(task, bb)

        assert result.success is True
        assert result.data["matches"] >= 1

        # Should have written vuln to blackboard
        vulns = await bb.get_section("vulnerabilities")
        assert len(vulns) >= 1
        assert any("CVE-2021-41773" in str(v) for v in vulns)

    @pytest.mark.asyncio
    async def test_pattern_match_no_matches(self) -> None:
        agent = AuditorAgent()
        bb = Blackboard()
        await bb.add_host("10.0.0.1", {
            "ports": [{"port": 22, "state": "open", "service": "ssh",
                       "product": "OpenSSH", "version": "9.0"}],
        })
        task = Task(name="pattern", description="action=pattern_match")

        result = await agent.run(task, bb)
        assert result.success is True
        assert result.data["matches"] == 0

    @pytest.mark.asyncio
    async def test_unknown_action(self) -> None:
        agent = AuditorAgent()
        bb = Blackboard()
        task = Task(name="bad", description="action=unknown_thing")
        result = await agent.run(task, bb)
        assert result.success is False

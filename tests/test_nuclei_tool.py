"""Tests for omnisolver.tools.nuclei_tool — command building and JSONL parsing."""

from __future__ import annotations

import json

import pytest

from omnisolver.tools.nuclei_tool import NucleiTool


class TestNucleiTool:
    def test_build_command_default(self) -> None:
        tool = NucleiTool()
        cmd = tool.build_command({"target": "http://10.0.0.1"})
        assert cmd[0] == "nuclei"
        assert "-u" in cmd
        assert "-jsonl" in cmd
        assert "http://10.0.0.1" in cmd

    def test_build_command_with_templates(self) -> None:
        tool = NucleiTool()
        cmd = tool.build_command({
            "target": "http://10.0.0.1",
            "templates": ["cves/", "misconfigs/"],
        })
        assert cmd.count("-t") == 2

    def test_build_command_with_severity(self) -> None:
        tool = NucleiTool()
        cmd = tool.build_command({
            "target": "http://x",
            "severity": "high,critical",
        })
        assert "-severity" in cmd
        assert "high,critical" in cmd

    def test_parse_output_single_finding(self) -> None:
        tool = NucleiTool()
        line = json.dumps({
            "template-id": "cve-2021-44228",
            "info": {
                "name": "Log4Shell RCE",
                "severity": "critical",
                "description": "Apache Log4j2 RCE",
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
            },
            "type": "http",
            "host": "http://10.0.0.1",
            "matched-at": "http://10.0.0.1/api",
        })
        result = tool.parse_output(line, "")
        assert len(result["findings"]) == 1
        f = result["findings"][0]
        assert f["template_id"] == "cve-2021-44228"
        assert f["severity"] == "critical"
        assert f["matched_at"] == "http://10.0.0.1/api"
        assert f["name"] == "Log4Shell RCE"

    def test_parse_output_multiple_findings(self) -> None:
        tool = NucleiTool()
        lines = "\n".join([
            json.dumps({"template-id": "vuln-a", "info": {"name": "A", "severity": "high"}, "host": "x"}),
            json.dumps({"template-id": "vuln-b", "info": {"name": "B", "severity": "medium"}, "host": "y"}),
        ])
        result = tool.parse_output(lines, "")
        assert len(result["findings"]) == 2

    def test_parse_output_empty(self) -> None:
        tool = NucleiTool()
        result = tool.parse_output("", "")
        assert result["findings"] == []

    def test_parse_output_mixed_lines(self) -> None:
        """Lines that aren't valid JSON should be skipped."""
        tool = NucleiTool()
        lines = "some log output\n" + json.dumps({
            "template-id": "cve-123",
            "info": {"name": "Test", "severity": "low"},
            "host": "h",
        }) + "\nmore noise\n"
        result = tool.parse_output(lines, "")
        assert len(result["findings"]) == 1

    def test_proxy_injection_native(self) -> None:
        tool = NucleiTool()
        args = tool.inject_proxy(["nuclei", "-u", "http://x"], "http://proxy:8080")
        assert "-proxy" in args
        assert "http://proxy:8080" in args

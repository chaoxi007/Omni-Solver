"""Tests for omnisolver.tools.nmap_tool — command building and XML parsing."""

from __future__ import annotations

import pytest

from omnisolver.tools.nmap_tool import NmapTool

# ---------------------------------------------------------------------------
# Sample nmap XML output
# ---------------------------------------------------------------------------

SAMPLE_NMAP_XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sS -oX - 10.0.0.1" startstr="Mon Mar 30 12:00:00 2026">
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <hostnames>
      <hostname name="target.local" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="filtered"/>
        <service name="mysql"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.4" accuracy="95"/>
    </os>
  </host>
</nmaprun>
"""


class TestNmapTool:
    def test_build_command_default(self) -> None:
        tool = NmapTool()
        cmd = tool.build_command({"target": "10.0.0.1"})
        assert cmd[0] == "nmap"
        assert "-sS" in cmd
        assert "-oX" in cmd
        assert "10.0.0.1" in cmd

    def test_build_command_with_ports(self) -> None:
        tool = NmapTool()
        cmd = tool.build_command({"target": "10.0.0.1", "ports": "1-1000"})
        assert "-p" in cmd
        idx = cmd.index("-p")
        assert cmd[idx + 1] == "1-1000"

    def test_build_command_with_extra_flags(self) -> None:
        tool = NmapTool()
        cmd = tool.build_command({"target": "10.0.0.1", "flags": ["-A", "-T4"]})
        assert "-A" in cmd
        assert "-T4" in cmd

    def test_parse_output_full(self) -> None:
        tool = NmapTool()
        result = tool.parse_output(SAMPLE_NMAP_XML, "")

        assert "10.0.0.1" in result["hosts"]
        host = result["hosts"]["10.0.0.1"]
        assert host["status"] == "up"
        assert host["os"] == "Linux 5.4"
        assert "target.local" in host["hostnames"]
        assert len(host["ports"]) == 4

        # Check specific port
        ssh = [p for p in host["ports"] if p["port"] == 22][0]
        assert ssh["state"] == "open"
        assert ssh["service"] == "ssh"
        assert ssh["product"] == "OpenSSH"

    def test_parse_output_empty(self) -> None:
        tool = NmapTool()
        result = tool.parse_output("", "")
        assert result["hosts"] == {}

    def test_parse_output_malformed(self) -> None:
        tool = NmapTool()
        result = tool.parse_output("not xml at all", "")
        assert "raw_stdout" in result

    def test_parse_output_scan_info(self) -> None:
        tool = NmapTool()
        result = tool.parse_output(SAMPLE_NMAP_XML, "")
        assert result["scan_info"]["scanner"] == "nmap"

    def test_default_retry_strategy(self) -> None:
        assert NmapTool.default_retry.max_retries == 2
        assert len(NmapTool.default_retry.alternative_flags) == 2

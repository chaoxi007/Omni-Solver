"""Tests for omnisolver.tools.dirsearch_tool — command building and JSON parsing."""

from __future__ import annotations

import json

import pytest

from omnisolver.tools.dirsearch_tool import DirsearchTool


class TestDisearchTool:
    def test_build_command_default(self) -> None:
        tool = DirsearchTool()
        cmd = tool.build_command({"url": "http://10.0.0.1"})
        assert cmd[0] == "dirsearch"
        assert "-u" in cmd
        assert "http://10.0.0.1" in cmd

    def test_build_command_with_wordlist(self) -> None:
        tool = DirsearchTool()
        cmd = tool.build_command({"url": "http://x", "wordlist": "/opt/wl.txt"})
        assert "-w" in cmd
        assert "/opt/wl.txt" in cmd

    def test_build_command_with_extensions(self) -> None:
        tool = DirsearchTool()
        cmd = tool.build_command({"url": "http://x", "extensions": "php,html"})
        assert "-e" in cmd
        assert "php,html" in cmd

    def test_parse_output_list_format(self) -> None:
        tool = DirsearchTool()
        data = json.dumps([
            {"url": "http://10.0.0.1/admin", "status": 200, "content-length": 512},
            {"url": "http://10.0.0.1/login", "status": 302, "content-length": 0, "redirect": "/dashboard"},
        ])
        result = tool.parse_output(data, "")
        assert len(result["paths"]) == 2
        assert result["paths"][0]["url"] == "http://10.0.0.1/admin"
        assert result["paths"][0]["status"] == 200
        assert result["paths"][1]["redirect"] == "/dashboard"

    def test_parse_output_dict_format(self) -> None:
        tool = DirsearchTool()
        data = json.dumps({
            "http://10.0.0.1": [
                {"url": "http://10.0.0.1/api", "status": 200, "content-length": 100},
            ]
        })
        result = tool.parse_output(data, "")
        assert len(result["paths"]) == 1
        assert result["paths"][0]["url"] == "http://10.0.0.1/api"

    def test_parse_output_jsonl_fallback(self) -> None:
        tool = DirsearchTool()
        lines = "\n".join([
            json.dumps({"url": "/a", "status": 200}),
            json.dumps({"url": "/b", "status": 403}),
        ])
        result = tool.parse_output(lines, "")
        assert len(result["paths"]) == 2

    def test_parse_output_empty(self) -> None:
        tool = DirsearchTool()
        result = tool.parse_output("", "")
        assert result["paths"] == []

    def test_parse_output_garbage(self) -> None:
        tool = DirsearchTool()
        result = tool.parse_output("not json\ngarbage", "")
        assert result["paths"] == []

"""Nuclei tool wrapper — vulnerability scanning via templates.

Wraps ``nuclei`` with JSONL output for per-finding structured parsing.
Each line of output is an independent JSON object describing a single match.
"""

from __future__ import annotations

import json
from typing import Any

from omnisolver.core.logging import get_logger
from omnisolver.tools.base_tool import BaseTool, RetryStrategy

log = get_logger("tool.nuclei")


class NucleiTool(BaseTool):
    """Async wrapper around the ``nuclei`` CLI."""

    tool_name = "nuclei"

    default_retry = RetryStrategy(
        max_retries=1,
        retry_delay=3.0,
        alternative_flags=[
            ["-u", "-jsonl", "-silent", "-rate-limit", "50"],
        ],
        timeout=300.0,
    )

    def build_command(self, task_params: dict[str, Any]) -> list[str]:
        """Build a nuclei command.

        Expected keys:
        - ``target`` (str): URL or IP to scan.
        - ``templates`` (list[str], optional): specific template IDs or paths.
        - ``severity`` (str, optional): filter by severity (e.g. ``"high,critical"``).
        - ``rate_limit`` (int, optional): requests per second.
        """
        target = task_params.get("target", "http://127.0.0.1")
        templates: list[str] = task_params.get("templates", [])
        severity = task_params.get("severity", "")
        rate_limit = task_params.get("rate_limit", 100)

        args = ["nuclei", "-u", target, "-jsonl", "-silent"]
        if templates:
            for tmpl in templates:
                args.extend(["-t", tmpl])
        if severity:
            args.extend(["-severity", severity])
        args.extend(["-rate-limit", str(rate_limit)])
        return args

    def parse_output(self, stdout: str, stderr: str) -> dict[str, Any]:
        """Parse nuclei JSONL output into structured vulnerability findings.

        Returns::

            {
                "findings": [
                    {
                        "template_id": "cve-2021-44228",
                        "name": "Log4j RCE",
                        "severity": "critical",
                        "type": "http",
                        "host": "http://10.0.0.1",
                        "matched_at": "http://10.0.0.1/api",
                        "description": "...",
                        "reference": ["..."],
                        "extracted_results": [],
                        "curl_command": ""
                    }
                ]
            }
        """
        findings: list[dict[str, Any]] = []

        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            if not isinstance(obj, dict):
                continue

            # Nuclei JSON fields can vary; extract common ones
            info = obj.get("info", {})
            finding: dict[str, Any] = {
                "template_id": obj.get("template-id", obj.get("templateID", "")),
                "name": info.get("name", obj.get("name", "")),
                "severity": info.get("severity", obj.get("severity", "unknown")),
                "type": obj.get("type", ""),
                "host": obj.get("host", ""),
                "matched_at": obj.get("matched-at", obj.get("matched", "")),
                "description": info.get("description", ""),
                "reference": info.get("reference", []),
                "extracted_results": obj.get("extracted-results", []),
                "curl_command": obj.get("curl-command", ""),
            }
            findings.append(finding)

        return {"findings": findings}

    def inject_proxy(self, args: list[str], proxy: str) -> list[str]:
        """Nuclei natively supports ``-proxy``."""
        return args + ["-proxy", proxy]

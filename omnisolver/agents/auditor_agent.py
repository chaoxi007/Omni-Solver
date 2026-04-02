"""Auditor Agent — vulnerability scanning and pattern matching.

The Auditor Agent is the "Filter" of OmniSolver.  It uses nuclei for
template-based scanning and performs lightweight pattern matching against
data already on the Blackboard (e.g. matching known-vulnerable service
versions).  Findings are written to the Blackboard as vulnerability leads
with confidence scores.
"""

from __future__ import annotations

import re
from typing import Any

from omnisolver.core.base_agent import AgentResult, BaseAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.logging import get_logger
from omnisolver.core.registry import register_agent
from omnisolver.core.task import Task, TaskPriority
from omnisolver.tools.nuclei_tool import NucleiTool

log = get_logger("agent.auditor")

# ---------------------------------------------------------------------------
# Known-vulnerable patterns (simplified / illustrative)
# ---------------------------------------------------------------------------

KNOWN_VULNERABLE_PATTERNS: list[dict[str, Any]] = [
    {
        "pattern": r"Apache[/\s]2\.4\.(49|50)",
        "vuln_type": "path_traversal",
        "cve": "CVE-2021-41773",
        "severity": "critical",
        "confidence": 0.85,
        "description": "Apache 2.4.49/50 path traversal and RCE",
    },
    {
        "pattern": r"OpenSSH[/\s_ ]([0-7]\.\d|8\.[0-3])",
        "vuln_type": "auth_bypass",
        "cve": "CVE-2023-25136",
        "severity": "high",
        "confidence": 0.6,
        "description": "OpenSSH pre-authentication double-free (versions < 8.4)",
    },
    {
        "pattern": r"nginx[/\s]1\.1[0-7]\.",
        "vuln_type": "http_smuggling",
        "cve": "CVE-2021-23017",
        "severity": "medium",
        "confidence": 0.5,
        "description": "nginx DNS resolver off-by-one heap write",
    },
    {
        "pattern": r"ProFTPD[/\s]+1\.3\.[0-5]",
        "vuln_type": "rce",
        "cve": "CVE-2019-12815",
        "severity": "high",
        "confidence": 0.7,
        "description": "ProFTPD mod_copy arbitrary file copy",
    },
    {
        "pattern": r"Microsoft-IIS[/\s]([5-7]\.|8\.0)",
        "vuln_type": "rce",
        "cve": "CVE-2017-7269",
        "severity": "critical",
        "confidence": 0.75,
        "description": "IIS 6.0 WebDAV ScStoragePathFromUrl buffer overflow",
    },
]


@register_agent
class AuditorAgent(BaseAgent):
    """Vulnerability auditor — template scanning and pattern matching."""

    agent_type = "auditor"

    @property
    def capabilities(self) -> list[str]:
        return ["vuln_scan", "pattern_match"]

    def __init__(self) -> None:
        self._nuclei = NucleiTool()

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        params = self._parse_params(task)
        action = params.get("action", "vuln_scan")

        log.info(
            "Auditor starting",
            extra={"data": {"action": action, "task_id": task.id}},
        )

        if action == "vuln_scan":
            return await self._vuln_scan(params, blackboard)
        elif action == "pattern_match":
            return await self._pattern_match(params, blackboard)
        else:
            return AgentResult(
                success=False,
                errors=[f"Unknown auditor action: {action}"],
            )

    # -- sub-actions --------------------------------------------------------

    async def _vuln_scan(
        self, params: dict[str, Any], blackboard: Blackboard
    ) -> AgentResult:
        """Run nuclei against a target and record findings."""
        target = params.get("target", "http://127.0.0.1")
        severity = params.get("severity", "")
        templates: list[str] = []
        if "templates" in params:
            templates = params["templates"] if isinstance(params["templates"], list) else [params["templates"]]

        tool_result = await self._nuclei.execute(
            {
                "target": target,
                "severity": severity,
                "templates": templates,
            },
            retry_strategy=NucleiTool.default_retry,
        )

        if not tool_result.success:
            return AgentResult(
                success=False,
                data={"stderr": tool_result.stderr},
                errors=[f"nuclei failed: {tool_result.stderr[:300]}"],
            )

        findings = tool_result.parsed_data.get("findings", [])
        new_tasks: list[Task] = []

        for finding in findings:
            severity_str = finding.get("severity", "info")
            confidence = self._severity_to_confidence(severity_str)

            await blackboard.add_vulnerability(
                {
                    "host": finding.get("host", target),
                    "type": finding.get("template_id", "unknown"),
                    "severity": severity_str,
                    "confidence": confidence,
                    "proof": finding.get("matched_at", ""),
                    "name": finding.get("name", ""),
                    "description": finding.get("description", ""),
                    "reference": finding.get("reference", []),
                },
                agent=self.name,
            )

            # High/critical findings → suggest exploitation
            if severity_str in ("high", "critical"):
                new_tasks.append(Task(
                    name=f"exploit_{finding.get('template_id', 'vuln')}",
                    description=(
                        f"action=exploit "
                        f"target={finding.get('host', target)} "
                        f"vuln_type={finding.get('template_id', '')} "
                        f"matched_at={finding.get('matched_at', '')}"
                    ),
                    agent_type="executioner",
                    priority=TaskPriority.HIGH,
                ))

        return AgentResult(
            success=True,
            data={
                "findings_count": len(findings),
                "findings": findings,
            },
            new_tasks=new_tasks,
        )

    async def _pattern_match(
        self, params: dict[str, Any], blackboard: Blackboard
    ) -> AgentResult:
        """Match known-vulnerable patterns against Blackboard host data."""
        hosts = await blackboard.get_section("hosts")
        target_ip = params.get("target", None)  # optional: restrict to one host

        total_matches = 0
        new_tasks: list[Task] = []

        for ip, host_data in hosts.items():
            if target_ip and ip != target_ip:
                continue

            # Build a searchable text blob from the host's service data
            searchable = self._build_searchable(host_data)

            for rule in KNOWN_VULNERABLE_PATTERNS:
                if re.search(rule["pattern"], searchable, re.IGNORECASE):
                    total_matches += 1
                    log.info(
                        "Pattern match found",
                        extra={"data": {"ip": ip, "cve": rule["cve"]}},
                    )

                    await blackboard.add_vulnerability(
                        {
                            "host": ip,
                            "type": rule["vuln_type"],
                            "severity": rule["severity"],
                            "confidence": rule["confidence"],
                            "proof": f"Pattern match: {rule['cve']}",
                            "name": rule.get("description", ""),
                            "cve": rule["cve"],
                        },
                        agent=self.name,
                    )

                    if rule["severity"] in ("high", "critical"):
                        new_tasks.append(Task(
                            name=f"exploit_{rule['cve']}_{ip}",
                            description=(
                                f"action=exploit target={ip} "
                                f"vuln_type={rule['vuln_type']} "
                                f"cve={rule['cve']}"
                            ),
                            agent_type="executioner",
                            priority=TaskPriority.HIGH,
                        ))

        return AgentResult(
            success=True,
            data={"matches": total_matches},
            new_tasks=new_tasks,
        )

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _severity_to_confidence(severity: str) -> float:
        """Map nuclei severity label to a confidence score."""
        mapping = {
            "critical": 0.95,
            "high": 0.80,
            "medium": 0.60,
            "low": 0.40,
            "info": 0.20,
        }
        return mapping.get(severity.lower(), 0.5)

    @staticmethod
    def _build_searchable(host_data: dict[str, Any]) -> str:
        """Flatten host data into a single string for regex matching."""
        parts: list[str] = []
        for port_info in host_data.get("ports", []):
            parts.append(port_info.get("service", ""))
            parts.append(port_info.get("product", ""))
            parts.append(port_info.get("version", ""))
        services = host_data.get("services", {})
        if isinstance(services, dict):
            parts.extend(services.values())
        return " ".join(parts)

    @staticmethod
    def _parse_params(task: Task) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if task.result and isinstance(task.result, dict):
            params.update(task.result)
        for part in task.description.split():
            if "=" in part:
                k, v = part.split("=", 1)
                params[k] = v
        return params

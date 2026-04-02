"""Recon Agent — network reconnaissance using nmap and dirsearch.

The Recon Agent is the "Eyes" of OmniSolver.  It discovers hosts, ports,
services, OS fingerprints, and web paths, writing all findings to the
Blackboard.  It can also emit follow-up tasks for auditing discovered
services.
"""

from __future__ import annotations

from typing import Any

from omnisolver.core.base_agent import AgentResult, BaseAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.logging import get_logger
from omnisolver.core.registry import register_agent
from omnisolver.core.task import Task, TaskPriority
from omnisolver.tools.dirsearch_tool import DirsearchTool
from omnisolver.tools.nmap_tool import NmapTool

log = get_logger("agent.recon")


@register_agent
class ReconAgent(BaseAgent):
    """Reconnaissance agent — port scanning and directory brute-forcing."""

    agent_type = "recon"

    @property
    def capabilities(self) -> list[str]:
        return ["port_scan", "dir_bruteforce", "service_fingerprint"]

    def __init__(self) -> None:
        self._nmap = NmapTool()
        self._dirsearch = DirsearchTool()

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        """Dispatch to the appropriate sub-action based on task params."""
        # Parse task params from description (string) or from result dict
        params = self._parse_params(task)
        action = params.get("action", "port_scan")

        log.info(
            "Recon starting",
            extra={"data": {"action": action, "task_id": task.id}},
        )

        if action == "port_scan":
            return await self._port_scan(params, blackboard)
        elif action == "dir_bruteforce":
            return await self._dir_bruteforce(params, blackboard)
        else:
            return AgentResult(
                success=False,
                errors=[f"Unknown recon action: {action}"],
            )

    # -- sub-actions --------------------------------------------------------

    async def _port_scan(
        self, params: dict[str, Any], blackboard: Blackboard
    ) -> AgentResult:
        """Run nmap and write discovered hosts/ports to the Blackboard."""
        target = params.get("target", "127.0.0.1")
        ports = params.get("ports", "")

        tool_result = await self._nmap.execute(
            {"target": target, "ports": ports},
            retry_strategy=NmapTool.default_retry,
        )

        if not tool_result.success:
            return AgentResult(
                success=False,
                data={"stderr": tool_result.stderr},
                errors=[f"nmap failed: {tool_result.stderr[:300]}"],
            )

        hosts_data = tool_result.parsed_data.get("hosts", {})
        new_tasks: list[Task] = []

        for ip, host_info in hosts_data.items():
            # Write to blackboard
            await blackboard.add_host(
                ip,
                {
                    "ports": host_info.get("ports", []),
                    "os": host_info.get("os", ""),
                    "services": self._extract_services(host_info),
                    "hostnames": host_info.get("hostnames", []),
                    "status": host_info.get("status", "up"),
                },
                agent=self.name,
            )

            # Suggest audit tasks for interesting services
            for port_info in host_info.get("ports", []):
                if port_info.get("state") == "open":
                    service = port_info.get("service", "")
                    port = port_info.get("port", 0)

                    # Suggest vulnerability audit for web services
                    if service in ("http", "https", "http-proxy"):
                        scheme = "https" if port in (443, 8443) else "http"
                        new_tasks.append(Task(
                            name=f"audit_{ip}:{port}",
                            description=f"action=vuln_scan target={scheme}://{ip}:{port}",
                            agent_type="auditor",
                            priority=TaskPriority.HIGH,
                            parent_id=None,
                        ))

        return AgentResult(
            success=True,
            data={
                "hosts_discovered": len(hosts_data),
                "scan_info": tool_result.parsed_data.get("scan_info", {}),
            },
            new_tasks=new_tasks,
        )

    async def _dir_bruteforce(
        self, params: dict[str, Any], blackboard: Blackboard
    ) -> AgentResult:
        """Run dirsearch and add discovered paths to the host's Blackboard entry."""
        url = params.get("url", params.get("target", "http://127.0.0.1"))
        target_ip = params.get("ip", self._ip_from_url(url))

        tool_result = await self._dirsearch.execute(
            {"url": url},
            retry_strategy=DirsearchTool.default_retry,
        )

        if not tool_result.success:
            return AgentResult(
                success=False,
                data={"stderr": tool_result.stderr},
                errors=[f"dirsearch failed: {tool_result.stderr[:300]}"],
            )

        paths = tool_result.parsed_data.get("paths", [])

        # Write discovered paths to the host's entry
        if target_ip and paths:
            await blackboard.update_host(
                target_ip,
                {"discovered_paths": paths},
                agent=self.name,
            )

        # Interesting paths may warrant further investigation
        new_tasks: list[Task] = []
        for p in paths:
            status = p.get("status", 0)
            path_url = p.get("url", "")
            if status in (200, 301, 302) and any(
                kw in path_url.lower()
                for kw in ("admin", "login", "api", "dashboard", "config")
            ):
                new_tasks.append(Task(
                    name=f"audit_path_{path_url}",
                    description=f"action=vuln_scan target={path_url}",
                    agent_type="auditor",
                    priority=TaskPriority.MEDIUM,
                ))

        return AgentResult(
            success=True,
            data={
                "paths_found": len(paths),
                "paths": paths,
            },
            new_tasks=new_tasks,
        )

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _extract_services(host_info: dict[str, Any]) -> dict[str, str]:
        """Build a port→service mapping from parsed port data."""
        services: dict[str, str] = {}
        for p in host_info.get("ports", []):
            if p.get("state") == "open":
                svc = p.get("service", "unknown")
                product = p.get("product", "")
                version = p.get("version", "")
                label = svc
                if product:
                    label += f" ({product}"
                    if version:
                        label += f" {version}"
                    label += ")"
                services[str(p.get("port", 0))] = label
        return services

    @staticmethod
    def _parse_params(task: Task) -> dict[str, Any]:
        """Parse a simple ``key=value`` description string into a dict."""
        params: dict[str, Any] = {}
        if task.result and isinstance(task.result, dict):
            params.update(task.result)
        for part in task.description.split():
            if "=" in part:
                k, v = part.split("=", 1)
                params[k] = v
        return params

    @staticmethod
    def _ip_from_url(url: str) -> str:
        """Best-effort extraction of an IP / hostname from a URL."""
        from urllib.parse import urlparse
        parsed = urlparse(url)
        return parsed.hostname or ""

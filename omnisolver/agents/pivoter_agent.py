"""Pivoter Agent — network pivoting and multi-hop proxy chain management.

The Pivoter Agent is the "Navigator" of OmniSolver.  It manages SOCKS5 /
chisel tunnels, maintains a dynamic multi-hop proxy chain, and updates the
``network_topology`` section of the Blackboard.  All other tools
automatically pick up the active proxy via the Manager's injection
mechanism.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from omnisolver.core.base_agent import AgentResult, BaseAgent
from omnisolver.core.blackboard import Blackboard
from omnisolver.core.logging import get_logger
from omnisolver.core.registry import register_agent
from omnisolver.core.task import Task, TaskPriority

log = get_logger("agent.pivoter")


@register_agent
class PivoterAgent(BaseAgent):
    """Network pivoting agent — tunnel management and proxy chain orchestration."""

    agent_type = "pivoter"

    # Safety limits
    TUNNEL_TIMEOUT: float = 30.0
    REACHABILITY_TIMEOUT: float = 10.0

    @property
    def capabilities(self) -> list[str]:
        return ["setup_tunnel", "manage_proxy_chain", "check_reachability"]

    async def run(self, task: Task, blackboard: Blackboard) -> AgentResult:
        params = self._parse_params(task)
        action = params.get("action", "setup_tunnel")

        log.info(
            "Pivoter starting",
            extra={"data": {"action": action, "task_id": task.id}},
        )

        if action == "setup_tunnel":
            return await self._setup_tunnel(params, blackboard)
        elif action == "manage_proxy_chain":
            return await self._manage_proxy_chain(params, blackboard)
        elif action == "check_reachability":
            return await self._check_reachability(params, blackboard)
        else:
            return AgentResult(
                success=False,
                errors=[f"Unknown pivoter action: {action}"],
            )

    # =====================================================================
    # Setup tunnel
    # =====================================================================

    async def _setup_tunnel(
        self,
        params: dict[str, Any],
        blackboard: Blackboard,
    ) -> AgentResult:
        """Establish a SOCKS5 / chisel tunnel to a pivot node.

        Expected params:
        - ``pivot_host``: IP of the compromised host to pivot through.
        - ``listen_port``: local port for the SOCKS proxy (default 1080).
        - ``tunnel_type``: ``"socks5"`` | ``"chisel"`` (default socks5).
        - ``credentials``: optional dict with user/pass for the pivot host.
        """
        pivot_host = params.get("pivot_host", "")
        listen_port = int(params.get("listen_port", "1080"))
        tunnel_type = params.get("tunnel_type", "socks5")

        if not pivot_host:
            return AgentResult(
                success=False,
                errors=["No pivot_host specified"],
            )

        # Build tunnel command
        command = self._build_tunnel_command(
            tunnel_type, pivot_host, listen_port, params
        )

        log.info(
            "Setting up tunnel",
            extra={
                "data": {
                    "pivot_host": pivot_host,
                    "listen_port": listen_port,
                    "tunnel_type": tunnel_type,
                    "command": command,
                }
            },
        )

        # Execute the tunnel setup
        result = await self._run_tunnel_command(command)

        if not result["success"]:
            return AgentResult(
                success=False,
                data={"stderr": result.get("stderr", "")},
                errors=[f"Tunnel setup failed: {result.get('stderr', 'unknown error')}"],
            )

        # Build the proxy URL
        proxy_url = f"socks5://127.0.0.1:{listen_port}"

        # Update Blackboard topology
        await blackboard.update_network_topology(
            {
                "pivot_nodes": [
                    {
                        "host": pivot_host,
                        "proxy_url": proxy_url,
                        "tunnel_type": tunnel_type,
                        "listen_port": listen_port,
                        "status": "active",
                    }
                ],
                "proxy_chain": [proxy_url],
            },
            agent=self.name,
        )

        log.info(
            "Tunnel established",
            extra={"data": {"proxy_url": proxy_url, "pivot_host": pivot_host}},
        )

        return AgentResult(
            success=True,
            data={
                "proxy_url": proxy_url,
                "pivot_host": pivot_host,
                "tunnel_type": tunnel_type,
            },
        )

    # =====================================================================
    # Manage proxy chain
    # =====================================================================

    async def _manage_proxy_chain(
        self,
        params: dict[str, Any],
        blackboard: Blackboard,
    ) -> AgentResult:
        """Build or extend a multi-hop proxy chain.

        Reads current ``network_topology.pivot_nodes`` from the Blackboard
        and constructs an ordered proxy chain based on reachability.

        Expected params:
        - ``new_hop``: optional proxy URL to append to the chain.
        - ``optimize``: if ``"true"``, remove dead hops (default ``"false"``).
        """
        topo = await blackboard.get_section("network_topology")
        current_chain: list[str] = list(topo.get("proxy_chain", []))
        pivot_nodes: list[Any] = list(topo.get("pivot_nodes", []))

        new_hop = params.get("new_hop", "")
        optimize = params.get("optimize", "false").lower() == "true"

        if new_hop:
            if new_hop not in current_chain:
                current_chain.append(new_hop)
                log.info(
                    "Adding hop to proxy chain",
                    extra={"data": {"new_hop": new_hop, "chain_length": len(current_chain)}},
                )

        # Optimization: test each hop and remove dead ones
        if optimize and current_chain:
            alive_chain: list[str] = []
            for hop in current_chain:
                reachable = await self._test_proxy(hop)
                if reachable:
                    alive_chain.append(hop)
                else:
                    log.warning(
                        "Removing dead hop from proxy chain",
                        extra={"data": {"dead_hop": hop}},
                    )
            current_chain = alive_chain

        # Write updated chain back to Blackboard
        # We overwrite proxy_chain but append-merge pivot_nodes
        await blackboard.update_network_topology(
            {"proxy_chain": current_chain},
            agent=self.name,
        )

        return AgentResult(
            success=True,
            data={
                "proxy_chain": current_chain,
                "chain_length": len(current_chain),
                "pivot_nodes_count": len(pivot_nodes),
            },
        )

    # =====================================================================
    # Check reachability
    # =====================================================================

    async def _check_reachability(
        self,
        params: dict[str, Any],
        blackboard: Blackboard,
    ) -> AgentResult:
        """Test if a target is reachable through the current proxy chain.

        Expected params:
        - ``target``: IP or host:port to test.
        - ``proxy``: optional specific proxy to test through (otherwise uses chain).
        """
        target = params.get("target", "")
        proxy = params.get("proxy", "")

        if not target:
            return AgentResult(
                success=False,
                errors=["No target specified for reachability check"],
            )

        if not proxy:
            # Use the active proxy from the chain
            topo = await blackboard.get_section("network_topology")
            chain = topo.get("proxy_chain", [])
            proxy = chain[-1] if chain else ""

        if not proxy:
            # No proxy available — try direct connection
            reachable = await self._test_direct(target)
        else:
            reachable = await self._test_via_proxy(target, proxy)

        # If target is reachable, suggest scanning it
        new_tasks: list[Task] = []
        if reachable:
            new_tasks.append(Task(
                name=f"scan_pivoted_{target}",
                description=f"action=port_scan target={target}",
                agent_type="recon",
                priority=TaskPriority.HIGH,
            ))

        return AgentResult(
            success=True,
            data={
                "target": target,
                "reachable": reachable,
                "proxy_used": proxy,
            },
            new_tasks=new_tasks,
        )

    # =====================================================================
    # Internal helpers
    # =====================================================================

    @staticmethod
    def _build_tunnel_command(
        tunnel_type: str,
        pivot_host: str,
        listen_port: int,
        params: dict[str, Any],
    ) -> str:
        """Generate the CLI command to establish a tunnel."""
        if tunnel_type == "chisel":
            # chisel client <server>:<port> --proxy socks
            server_port = params.get("server_port", "8080")
            return (
                f"chisel client {pivot_host}:{server_port} "
                f"socks5://0.0.0.0:{listen_port}"
            )
        else:
            # SSH dynamic port forwarding (SOCKS5)
            user = params.get("user", "root")
            key = params.get("key", "")
            cmd = f"ssh -D {listen_port} -N -f"
            if key:
                cmd += f" -i {key}"
            cmd += f" {user}@{pivot_host}"
            return cmd

    async def _run_tunnel_command(self, command: str) -> dict[str, Any]:
        """Execute a tunnel setup command.

        The tunnel runs in the background (``-f`` for SSH, or we detach).
        We wait briefly to see if it starts successfully.
        """
        try:
            proc = await asyncio.create_subprocess_shell(
                command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            # Wait briefly for the tunnel to establish or fail fast
            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    proc.communicate(), timeout=self.TUNNEL_TIMEOUT
                )
                exit_code = proc.returncode or 0
                return {
                    "success": exit_code == 0,
                    "stdout": stdout_bytes.decode(errors="replace"),
                    "stderr": stderr_bytes.decode(errors="replace"),
                    "exit_code": exit_code,
                }
            except asyncio.TimeoutError:
                # Timeout usually means the tunnel is running in background
                return {
                    "success": True,
                    "stdout": "",
                    "stderr": "",
                    "exit_code": 0,
                }
        except FileNotFoundError as exc:
            return {
                "success": False,
                "stderr": f"Tunnel binary not found: {exc}",
                "exit_code": -1,
            }
        except Exception as exc:
            return {
                "success": False,
                "stderr": str(exc),
                "exit_code": -1,
            }

    async def _test_proxy(self, proxy_url: str) -> bool:
        """Test if a SOCKS proxy is responding."""
        try:
            # Extract host:port from proxy URL
            parts = proxy_url.replace("socks5://", "").replace("socks4://", "").replace("http://", "")
            host, port_str = parts.rsplit(":", 1)
            port = int(port_str)

            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.REACHABILITY_TIMEOUT,
            )
            writer.close()
            await writer.wait_closed()
            return True
        except Exception:
            return False

    async def _test_direct(self, target: str) -> bool:
        """Test direct TCP connectivity to a target."""
        try:
            if ":" in target:
                host, port_str = target.rsplit(":", 1)
                port = int(port_str)
            else:
                host = target
                port = 80  # default to HTTP

            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.REACHABILITY_TIMEOUT,
            )
            writer.close()
            await writer.wait_closed()
            return True
        except Exception:
            return False

    async def _test_via_proxy(self, target: str, proxy: str) -> bool:
        """Test connectivity to *target* through a SOCKS proxy.

        In a full implementation, this would use a SOCKS client.
        For simplicity, we test that the proxy itself is reachable.
        """
        return await self._test_proxy(proxy)

    @staticmethod
    def get_active_proxy(topology: dict[str, Any]) -> str | None:
        """Extract the outermost active proxy from a topology dict.

        Utility used by the Manager to inject proxies into tools.
        """
        chain = topology.get("proxy_chain", [])
        return chain[-1] if chain else None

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

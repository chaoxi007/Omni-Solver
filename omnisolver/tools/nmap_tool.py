"""Nmap tool wrapper — port scanning and service fingerprinting.

Wraps ``nmap`` with XML output (``-oX -``) for reliable machine parsing.
Provides a default :class:`RetryStrategy` that falls back through
progressively more aggressive scan modes when the initial SYN scan fails
(e.g. due to permissions or firewalls).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from omnisolver.core.logging import get_logger
from omnisolver.tools.base_tool import BaseTool, RetryStrategy

log = get_logger("tool.nmap")


class NmapTool(BaseTool):
    """Async wrapper around the ``nmap`` CLI."""

    tool_name = "nmap"

    # Default retry: SYN scan → TCP connect → TCP connect + skip host discovery
    default_retry = RetryStrategy(
        max_retries=2,
        retry_delay=2.0,
        alternative_flags=[
            ["-sT", "-oX", "-"],
            ["-Pn", "-sT", "-oX", "-"],
        ],
        timeout=300.0,
    )

    def build_command(self, task_params: dict[str, Any]) -> list[str]:
        """Build an nmap command from *task_params*.

        Expected keys:
        - ``target`` (str): IP or CIDR to scan.
        - ``ports`` (str, optional): port specification, e.g. ``"1-1000"``
        - ``flags`` (list[str], optional): extra flags.
        """
        target = task_params.get("target", "127.0.0.1")
        ports = task_params.get("ports", "")
        extra_flags: list[str] = list(task_params.get("flags", []))

        args = ["nmap", "-sS", "-oX", "-"]
        if ports:
            args.extend(["-p", ports])
        args.extend(extra_flags)
        args.append(target)
        return args

    def parse_output(self, stdout: str, stderr: str) -> dict[str, Any]:
        """Parse nmap XML output into structured host data.

        Returns::

            {
                "hosts": {
                    "10.0.0.1": {
                        "status": "up",
                        "ports": [
                            {"port": 22, "protocol": "tcp", "state": "open",
                             "service": "ssh", "product": "OpenSSH", "version": "8.9"}
                        ],
                        "os": "Linux",
                        "hostnames": ["host.example.com"]
                    }
                },
                "scan_info": {...}
            }
        """
        result: dict[str, Any] = {"hosts": {}, "scan_info": {}}

        if not stdout.strip():
            return result

        try:
            root = ET.fromstring(stdout)
        except ET.ParseError as exc:
            log.warning("Failed to parse nmap XML", extra={"data": {"error": str(exc)}})
            return {"hosts": {}, "raw_stdout": stdout}

        # Scan metadata
        result["scan_info"] = {
            "scanner": root.attrib.get("scanner", "nmap"),
            "args": root.attrib.get("args", ""),
            "start": root.attrib.get("startstr", ""),
        }

        for host_el in root.findall("host"):
            addr_el = host_el.find("address")
            if addr_el is None:
                continue
            ip = addr_el.attrib.get("addr", "unknown")

            status_el = host_el.find("status")
            status = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"

            # Hostnames
            hostnames: list[str] = []
            hostnames_el = host_el.find("hostnames")
            if hostnames_el is not None:
                for hn in hostnames_el.findall("hostname"):
                    hostnames.append(hn.attrib.get("name", ""))

            # Ports
            ports: list[dict[str, Any]] = []
            ports_el = host_el.find("ports")
            if ports_el is not None:
                for port_el in ports_el.findall("port"):
                    port_info: dict[str, Any] = {
                        "port": int(port_el.attrib.get("portid", 0)),
                        "protocol": port_el.attrib.get("protocol", "tcp"),
                    }
                    state_el = port_el.find("state")
                    if state_el is not None:
                        port_info["state"] = state_el.attrib.get("state", "unknown")

                    service_el = port_el.find("service")
                    if service_el is not None:
                        port_info["service"] = service_el.attrib.get("name", "")
                        port_info["product"] = service_el.attrib.get("product", "")
                        port_info["version"] = service_el.attrib.get("version", "")
                    ports.append(port_info)

            # OS detection
            os_str = ""
            os_el = host_el.find("os")
            if os_el is not None:
                osmatch = os_el.find("osmatch")
                if osmatch is not None:
                    os_str = osmatch.attrib.get("name", "")

            result["hosts"][ip] = {
                "status": status,
                "ports": ports,
                "os": os_str,
                "hostnames": hostnames,
            }

        return result

    def inject_proxy(self, args: list[str], proxy: str) -> list[str]:
        """Nmap supports proxychains but also has ``--proxies`` since 7.70."""
        return ["proxychains4", "-q"] + args

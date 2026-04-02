"""Dirsearch tool wrapper — directory / path brute-forcing.

Wraps ``dirsearch`` (or compatible tools) with JSON output for structured
path discovery results.
"""

from __future__ import annotations

import json
from typing import Any

from omnisolver.core.logging import get_logger
from omnisolver.tools.base_tool import BaseTool, RetryStrategy

log = get_logger("tool.dirsearch")


class DirsearchTool(BaseTool):
    """Async wrapper around the ``dirsearch`` CLI."""

    tool_name = "dirsearch"

    default_retry = RetryStrategy(
        max_retries=1,
        retry_delay=2.0,
        alternative_flags=[
            ["-u", "--format=json", "--quiet", "-t", "10"],
        ],
        timeout=180.0,
    )

    def build_command(self, task_params: dict[str, Any]) -> list[str]:
        """Build a dirsearch command.

        Expected keys:
        - ``url`` (str): target URL (e.g. ``"http://10.0.0.1"``).
        - ``wordlist`` (str, optional): path to wordlist.
        - ``extensions`` (str, optional): comma-separated extensions.
        - ``threads`` (int, optional): concurrency.
        """
        url = task_params.get("url", "http://127.0.0.1")
        wordlist = task_params.get("wordlist", "")
        extensions = task_params.get("extensions", "")
        threads = task_params.get("threads", 25)

        args = ["dirsearch", "-u", url, "--format=json", "--quiet"]
        if wordlist:
            args.extend(["-w", wordlist])
        if extensions:
            args.extend(["-e", extensions])
        args.extend(["-t", str(threads)])
        return args

    def parse_output(self, stdout: str, stderr: str) -> dict[str, Any]:
        """Parse dirsearch JSON output.

        Returns::

            {
                "paths": [
                    {"url": "http://…/admin", "status": 200, "size": 1234,
                     "redirect": ""},
                ]
            }
        """
        result: dict[str, Any] = {"paths": []}

        if not stdout.strip():
            return result

        try:
            # dirsearch JSON output may be a list or wrapped in an object
            data = json.loads(stdout)
        except json.JSONDecodeError:
            # Try line-by-line parsing (sometimes one JSON object per line)
            return self._parse_lines(stdout)

        # Handle both list format and dict format
        entries: list[Any] = []
        if isinstance(data, list):
            entries = data
        elif isinstance(data, dict):
            # dirsearch sometimes nests results under a "results" key or
            # under the target URL key
            for key, val in data.items():
                if isinstance(val, list):
                    entries.extend(val)

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            result["paths"].append({
                "url": entry.get("url", entry.get("path", "")),
                "status": entry.get("status", entry.get("status-code", 0)),
                "size": entry.get("content-length", entry.get("size", 0)),
                "redirect": entry.get("redirect", ""),
            })

        return result

    def _parse_lines(self, stdout: str) -> dict[str, Any]:
        """Fallback: try newline-delimited JSON."""
        paths: list[dict[str, Any]] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    paths.append({
                        "url": obj.get("url", obj.get("path", "")),
                        "status": obj.get("status", 0),
                        "size": obj.get("content-length", 0),
                        "redirect": obj.get("redirect", ""),
                    })
            except json.JSONDecodeError:
                continue
        return {"paths": paths}

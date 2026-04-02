"""Base tool abstraction for OmniSolver.

Every external CLI tool (nmap, dirsearch, nuclei, sqlmap, …) is wrapped in a
:class:`BaseTool` subclass that handles:

* CLI command generation (``build_command``)
* Async subprocess execution with timeout (``execute``)
* Structured output parsing (``parse_output``)
* Configurable retry strategies with alternative flag sets
* Proxy injection for pivoted network access
"""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from omnisolver.core.logging import get_logger

log = get_logger("tool")


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class ToolResult:
    """Outcome of a single tool invocation."""

    success: bool = False
    exit_code: int = -1
    stdout: str = ""
    stderr: str = ""
    parsed_data: dict[str, Any] = field(default_factory=dict)
    execution_time: float = 0.0  # seconds
    command: str = ""  # the command string that was run
    attempt: int = 1  # which retry attempt produced this result


@dataclass
class RetryStrategy:
    """Configurable retry policy for tool execution.

    *alternative_flags* is a list of flag-sets to try on sequential failures.
    For example nmap might try ``["-sS"]``, then ``["-sT"]``, then
    ``["-Pn", "-sT"]``.

    The first attempt always uses the original command; subsequent attempts
    replace the flags section of the command with the next alternative.
    """

    max_retries: int = 2
    retry_delay: float = 1.0  # seconds between retries
    alternative_flags: list[list[str]] = field(default_factory=list)
    timeout: float = 120.0  # per-attempt timeout in seconds


# ---------------------------------------------------------------------------
# Abstract base
# ---------------------------------------------------------------------------

class BaseTool(ABC):
    """Abstract wrapper for an external CLI tool.

    Subclasses must implement:
    * :meth:`build_command` — turn task parameters into a CLI argument list.
    * :meth:`parse_output` — turn raw stdout/stderr into structured data.
    """

    tool_name: str = ""
    """Short identifier for logging / display."""

    def __init__(self, proxy: str | None = None) -> None:
        self._proxy = proxy

    # -- subclass hooks -----------------------------------------------------

    @abstractmethod
    def build_command(self, task_params: dict[str, Any]) -> list[str]:
        """Return the full CLI argument list (program + args).

        Parameters
        ----------
        task_params:
            Arbitrary dict coming from the ``Task.description`` or parsed
            task data specifying what the tool should do (target, flags, …).
        """
        ...

    @abstractmethod
    def parse_output(self, stdout: str, stderr: str) -> dict[str, Any]:
        """Parse raw tool output into a structured dict.

        Implementations should be lenient — if the output is malformed,
        return whatever can be salvaged and log a warning.
        """
        ...

    # -- proxy injection ----------------------------------------------------

    def inject_proxy(self, args: list[str], proxy: str) -> list[str]:
        """Insert proxy flags into *args*.

        Override in subclasses for tool-specific proxy syntax.  The default
        implementation prepends ``proxychains4`` to the command.
        """
        return ["proxychains4", "-q"] + args

    # -- execution ----------------------------------------------------------

    async def execute(
        self,
        task_params: dict[str, Any],
        *,
        retry_strategy: RetryStrategy | None = None,
    ) -> ToolResult:
        """Build, run, and parse the tool, honouring retries and timeouts.

        Returns the :class:`ToolResult` from the first successful attempt, or
        the last failed attempt if all retries are exhausted.
        """
        strategy = retry_strategy or RetryStrategy()
        base_args = self.build_command(task_params)

        # Attempt 0 uses original args; attempts 1..N use alternative flags.
        flag_sets: list[list[str] | None] = [None] + [
            flags for flags in strategy.alternative_flags
        ]

        last_result: ToolResult | None = None
        total_attempts = min(1 + strategy.max_retries, len(flag_sets))

        for attempt_idx in range(total_attempts):
            args = list(base_args)
            if attempt_idx > 0 and flag_sets[attempt_idx] is not None:
                args = self._replace_flags(args, flag_sets[attempt_idx])  # type: ignore[arg-type]

            # Proxy injection
            if self._proxy:
                args = self.inject_proxy(args, self._proxy)

            cmd_str = " ".join(args)
            log.info(
                "Executing tool",
                extra={
                    "data": {
                        "tool": self.tool_name,
                        "attempt": attempt_idx + 1,
                        "command": cmd_str,
                    }
                },
            )

            result = await self._run_subprocess(args, strategy.timeout, attempt_idx + 1)
            result.command = cmd_str

            if result.success:
                try:
                    result.parsed_data = self.parse_output(result.stdout, result.stderr)
                except Exception as exc:
                    log.warning(
                        "Output parsing failed",
                        extra={"data": {"tool": self.tool_name, "error": str(exc)}},
                    )
                    result.parsed_data = {"raw_stdout": result.stdout}
                return result

            last_result = result
            log.warning(
                "Tool attempt failed",
                extra={
                    "data": {
                        "tool": self.tool_name,
                        "attempt": attempt_idx + 1,
                        "exit_code": result.exit_code,
                        "stderr": result.stderr[:500],
                    }
                },
            )

            # Delay before next retry (skip on final attempt)
            if attempt_idx < total_attempts - 1:
                await asyncio.sleep(strategy.retry_delay)

        return last_result or ToolResult(success=False, stderr="No attempts executed")

    # -- internal -----------------------------------------------------------

    async def _run_subprocess(
        self, args: list[str], timeout: float, attempt: int
    ) -> ToolResult:
        """Execute *args* as an async subprocess with *timeout*."""
        start = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
            elapsed = time.monotonic() - start
            exit_code = proc.returncode or 0
            return ToolResult(
                success=exit_code == 0,
                exit_code=exit_code,
                stdout=stdout_bytes.decode(errors="replace"),
                stderr=stderr_bytes.decode(errors="replace"),
                execution_time=elapsed,
                attempt=attempt,
            )
        except asyncio.TimeoutError:
            elapsed = time.monotonic() - start
            log.error(
                "Tool timed out",
                extra={"data": {"tool": self.tool_name, "timeout": timeout}},
            )
            # Try to kill the process
            try:
                proc.kill()  # type: ignore[possibly-undefined]
            except Exception:
                pass
            return ToolResult(
                success=False,
                exit_code=-1,
                stderr=f"Timed out after {timeout}s",
                execution_time=elapsed,
                attempt=attempt,
            )
        except FileNotFoundError:
            elapsed = time.monotonic() - start
            return ToolResult(
                success=False,
                exit_code=-1,
                stderr=f"Tool binary not found: {args[0]}",
                execution_time=elapsed,
                attempt=attempt,
            )
        except Exception as exc:
            elapsed = time.monotonic() - start
            return ToolResult(
                success=False,
                exit_code=-1,
                stderr=str(exc),
                execution_time=elapsed,
                attempt=attempt,
            )

    @staticmethod
    def _replace_flags(args: list[str], new_flags: list[str]) -> list[str]:
        """Replace flag arguments (starting with ``-``) in *args* with
        *new_flags*, keeping the program name and positional arguments.

        Simple heuristic: the first element is the program, then flags
        (start with ``-``) are replaced, and everything after the first
        non-flag argument is kept as-is.
        """
        program = [args[0]]
        positional: list[str] = []
        found_positional = False
        for arg in args[1:]:
            if found_positional or not arg.startswith("-"):
                found_positional = True
                positional.append(arg)
        return program + new_flags + positional

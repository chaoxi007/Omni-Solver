"""Tests for omnisolver.tools.base_tool — BaseTool, ToolResult, RetryStrategy."""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from omnisolver.tools.base_tool import BaseTool, RetryStrategy, ToolResult


# ---------------------------------------------------------------------------
# Concrete test tool
# ---------------------------------------------------------------------------

class _EchoTool(BaseTool):
    """Minimal tool for unit testing."""

    tool_name = "echo"

    def build_command(self, task_params: dict[str, Any]) -> list[str]:
        msg = task_params.get("message", "hello")
        return ["echo", msg]

    def parse_output(self, stdout: str, stderr: str) -> dict[str, Any]:
        return {"output": stdout.strip()}


class _FailParseTool(BaseTool):
    """Tool whose parse_output always raises."""

    tool_name = "failparse"

    def build_command(self, task_params: dict[str, Any]) -> list[str]:
        return ["echo", "ok"]

    def parse_output(self, stdout: str, stderr: str) -> dict[str, Any]:
        raise ValueError("parse boom")


# ---------------------------------------------------------------------------
# ToolResult
# ---------------------------------------------------------------------------

class TestToolResult:
    def test_defaults(self) -> None:
        r = ToolResult()
        assert r.success is False
        assert r.exit_code == -1
        assert r.parsed_data == {}

    def test_custom_values(self) -> None:
        r = ToolResult(success=True, exit_code=0, stdout="data", execution_time=1.5)
        assert r.success is True
        assert r.execution_time == 1.5


# ---------------------------------------------------------------------------
# RetryStrategy
# ---------------------------------------------------------------------------

class TestRetryStrategy:
    def test_defaults(self) -> None:
        s = RetryStrategy()
        assert s.max_retries == 2
        assert s.alternative_flags == []

    def test_with_alternatives(self) -> None:
        s = RetryStrategy(
            max_retries=2,
            alternative_flags=[["-sT"], ["-Pn", "-sT"]],
        )
        assert len(s.alternative_flags) == 2


# ---------------------------------------------------------------------------
# BaseTool
# ---------------------------------------------------------------------------

class TestBaseTool:
    def test_cannot_instantiate_abstract(self) -> None:
        with pytest.raises(TypeError):
            BaseTool()  # type: ignore[abstract]

    def test_concrete_builds_command(self) -> None:
        tool = _EchoTool()
        cmd = tool.build_command({"message": "world"})
        assert cmd == ["echo", "world"]

    def test_parse_output(self) -> None:
        tool = _EchoTool()
        parsed = tool.parse_output("hello\n", "")
        assert parsed == {"output": "hello"}

    def test_default_proxy_injection(self) -> None:
        tool = _EchoTool()
        args = tool.inject_proxy(["echo", "hi"], "socks5://proxy:1080")
        assert args[0] == "proxychains4"

    def test_replace_flags(self) -> None:
        result = BaseTool._replace_flags(
            ["nmap", "-sS", "-oX", "-", "10.0.0.1"],
            ["-sT", "-oX", "-"],
        )
        assert result == ["nmap", "-sT", "-oX", "-", "10.0.0.1"]

    @pytest.mark.asyncio
    async def test_execute_success(self) -> None:
        """Mock subprocess to simulate successful execution."""
        tool = _EchoTool()

        mock_proc = AsyncMock()
        mock_proc.communicate = AsyncMock(return_value=(b"hello\n", b""))
        mock_proc.returncode = 0
        mock_proc.kill = MagicMock()

        with patch("asyncio.create_subprocess_exec", return_value=mock_proc):
            result = await tool.execute({"message": "hello"})

        assert result.success is True
        assert result.parsed_data == {"output": "hello"}

    @pytest.mark.asyncio
    async def test_execute_failure_with_retry(self) -> None:
        """Simulate first attempt failing, second succeeding."""
        tool = _EchoTool()
        strategy = RetryStrategy(
            max_retries=1,
            retry_delay=0,
            alternative_flags=[["-v"]],
        )

        call_count = 0

        async def mock_create(*args: Any, **kwargs: Any) -> AsyncMock:
            nonlocal call_count
            call_count += 1
            proc = AsyncMock()
            if call_count == 1:
                proc.communicate = AsyncMock(return_value=(b"", b"error"))
                proc.returncode = 1
            else:
                proc.communicate = AsyncMock(return_value=(b"ok\n", b""))
                proc.returncode = 0
            proc.kill = MagicMock()
            return proc

        with patch("asyncio.create_subprocess_exec", side_effect=mock_create):
            result = await tool.execute({"message": "test"}, retry_strategy=strategy)

        assert result.success is True
        assert call_count == 2

    @pytest.mark.asyncio
    async def test_execute_all_retries_exhausted(self) -> None:
        """All retries fail."""
        tool = _EchoTool()
        strategy = RetryStrategy(max_retries=1, retry_delay=0, alternative_flags=[["-v"]])

        mock_proc = AsyncMock()
        mock_proc.communicate = AsyncMock(return_value=(b"", b"fail"))
        mock_proc.returncode = 1
        mock_proc.kill = MagicMock()

        with patch("asyncio.create_subprocess_exec", return_value=mock_proc):
            result = await tool.execute({"message": "test"}, retry_strategy=strategy)

        assert result.success is False

    @pytest.mark.asyncio
    async def test_execute_timeout(self) -> None:
        """Simulate a timeout."""
        tool = _EchoTool()
        strategy = RetryStrategy(max_retries=0, timeout=0.01)

        async def mock_create(*args: Any, **kwargs: Any) -> AsyncMock:
            proc = AsyncMock()

            async def slow_communicate() -> tuple[bytes, bytes]:
                await asyncio.sleep(10)
                return b"", b""

            proc.communicate = slow_communicate
            proc.kill = MagicMock()
            return proc

        with patch("asyncio.create_subprocess_exec", side_effect=mock_create):
            result = await tool.execute({"message": "test"}, retry_strategy=strategy)

        assert result.success is False
        assert "Timed out" in result.stderr

    @pytest.mark.asyncio
    async def test_execute_binary_not_found(self) -> None:
        """Simulate tool binary not being installed."""
        tool = _EchoTool()
        strategy = RetryStrategy(max_retries=0)

        with patch("asyncio.create_subprocess_exec", side_effect=FileNotFoundError("nope")):
            result = await tool.execute({"message": "test"}, retry_strategy=strategy)

        assert result.success is False
        assert "not found" in result.stderr

    @pytest.mark.asyncio
    async def test_execute_with_proxy(self) -> None:
        """Proxy should be injected into the command."""
        tool = _EchoTool(proxy="socks5://proxy:1080")

        mock_proc = AsyncMock()
        mock_proc.communicate = AsyncMock(return_value=(b"hi\n", b""))
        mock_proc.returncode = 0
        mock_proc.kill = MagicMock()

        captured_args: list[str] = []

        async def mock_create(*args: Any, **kwargs: Any) -> AsyncMock:
            captured_args.extend(args)
            return mock_proc

        with patch("asyncio.create_subprocess_exec", side_effect=mock_create):
            result = await tool.execute({"message": "hi"})

        assert result.success is True
        assert "proxychains4" in captured_args

    @pytest.mark.asyncio
    async def test_parse_failure_returns_raw(self) -> None:
        """If parse_output raises, we still get raw stdout."""
        tool = _FailParseTool()

        mock_proc = AsyncMock()
        mock_proc.communicate = AsyncMock(return_value=(b"raw data\n", b""))
        mock_proc.returncode = 0
        mock_proc.kill = MagicMock()

        with patch("asyncio.create_subprocess_exec", return_value=mock_proc):
            result = await tool.execute({})

        assert result.success is True
        assert result.parsed_data == {"raw_stdout": "raw data\n"}

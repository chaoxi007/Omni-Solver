"""Tests for omnisolver.core.logging — structured JSON logging."""

from __future__ import annotations

import json
import logging

from omnisolver.core.logging import (
    JsonFormatter,
    configure_logging,
    get_logger,
)


class TestJsonFormatter:
    def test_format_produces_valid_json(self) -> None:
        formatter = JsonFormatter()
        record = logging.LogRecord(
            name="test",
            level=logging.INFO,
            pathname="",
            lineno=0,
            msg="hello",
            args=(),
            exc_info=None,
        )
        output = formatter.format(record)
        parsed = json.loads(output)
        assert parsed["level"] == "INFO"
        assert parsed["message"] == "hello"
        assert "timestamp" in parsed

    def test_format_includes_component(self) -> None:
        formatter = JsonFormatter()
        record = logging.LogRecord(
            name="test",
            level=logging.DEBUG,
            pathname="",
            lineno=0,
            msg="msg",
            args=(),
            exc_info=None,
        )
        record.component = "blackboard"  # type: ignore[attr-defined]
        parsed = json.loads(formatter.format(record))
        assert parsed["component"] == "blackboard"

    def test_format_includes_data_payload(self) -> None:
        formatter = JsonFormatter()
        record = logging.LogRecord(
            name="test",
            level=logging.INFO,
            pathname="",
            lineno=0,
            msg="event",
            args=(),
            exc_info=None,
        )
        record.data = {"key": "value"}  # type: ignore[attr-defined]
        parsed = json.loads(formatter.format(record))
        assert parsed["data"] == {"key": "value"}


class TestGetLogger:
    def test_returns_logger_with_component(self) -> None:
        log = get_logger("mycomp")
        assert log.name == "omnisolver.mycomp"

    def test_logger_has_component_filter(self) -> None:
        log = get_logger("filtered")
        # The component filter should be present
        from omnisolver.core.logging import _ComponentFilter

        filters = [f for f in log.filters if isinstance(f, _ComponentFilter)]
        assert len(filters) == 1
        assert filters[0].component == "filtered"


class TestConfigureLogging:
    def test_debug_mode(self) -> None:
        configure_logging(debug=True)
        root = logging.getLogger("omnisolver")
        assert root.level == logging.DEBUG

    def test_info_mode(self) -> None:
        configure_logging(debug=False)
        root = logging.getLogger("omnisolver")
        assert root.level == logging.INFO

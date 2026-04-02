"""Structured JSON logging for OmniSolver.

Provides a ``get_logger`` factory that returns loggers with JSON-formatted
output.  Every log record includes *timestamp*, *level*, *component*, and
*message* fields.  An optional *data* dict carries structured payloads.

Usage::

    from omnisolver.core.logging import get_logger, configure_logging

    configure_logging(debug=True)
    log = get_logger("blackboard")
    log.info("Host added", extra={"data": {"ip": "10.0.0.1"}})
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any


class JsonFormatter(logging.Formatter):
    """Emit each log record as a single-line JSON object."""

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "component": getattr(record, "component", record.name),
            "message": record.getMessage(),
        }
        # Attach structured payload when provided via `extra={"data": …}`
        data = getattr(record, "data", None)
        if data is not None:
            entry["data"] = data
        # Preserve exception information when present
        if record.exc_info and record.exc_info[0] is not None:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


# ---------------------------------------------------------------------------
# Module-level state
# ---------------------------------------------------------------------------
_root_logger_name = "omnisolver"
_configured = False


def configure_logging(*, debug: bool = False) -> None:
    """Configure the OmniSolver root logger.

    Parameters
    ----------
    debug:
        When *True*, set log level to ``DEBUG`` for verbose tracing of
        Manager decisions, Agent actions, and Blackboard updates.
    """
    global _configured  # noqa: PLW0603
    root = logging.getLogger(_root_logger_name)
    root.setLevel(logging.DEBUG if debug else logging.INFO)

    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(JsonFormatter())
        root.addHandler(handler)

    _configured = True


def get_logger(component: str) -> logging.Logger:
    """Return a child logger for *component* under the OmniSolver namespace.

    The logger automatically injects ``component`` into every log record so
    the JSON formatter can include it.
    """
    if not _configured:
        configure_logging()

    logger = logging.getLogger(f"{_root_logger_name}.{component}")
    # Use a LoggerAdapter-like approach — inject component via a filter.
    _ensure_component_filter(logger, component)
    return logger


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

class _ComponentFilter(logging.Filter):
    """Inject a *component* attribute into every record."""

    def __init__(self, component: str) -> None:
        super().__init__()
        self.component = component

    def filter(self, record: logging.LogRecord) -> bool:
        record.component = self.component  # type: ignore[attr-defined]
        return True


def _ensure_component_filter(logger: logging.Logger, component: str) -> None:
    """Add a ``_ComponentFilter`` only if not already attached."""
    for f in logger.filters:
        if isinstance(f, _ComponentFilter) and f.component == component:
            return
    logger.addFilter(_ComponentFilter(component))

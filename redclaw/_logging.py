"""Logging setup.

RedClaw logs through loguru. The library is silent by default
(``logger.disable("redclaw")`` in the package ``__init__``) so importing it
never spams the host application's stderr; the CLI calls
:func:`configure_logging` to turn output on at the requested level.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING

from loguru import logger

from redclaw.safety import printable

if TYPE_CHECKING:
    from loguru import Record


def _clean(record: Record) -> None:
    """Show control characters in a log line as escapes.

    Log messages quote what a target sent (an error text, a server name), and
    they go straight to the terminal.
    """
    record["message"] = printable(record["message"])


def configure_logging(level: str = "WARNING", log_file: Path | None = None) -> None:
    """Route RedClaw logs to stderr (and optionally a file) at ``level``."""
    logger.remove()
    logger.configure(patcher=_clean)
    logger.enable("redclaw")
    logger.add(sys.stderr, level=level.upper(), format="<level>{level: <8}</level> {message}")
    if log_file is not None:
        logger.add(log_file, level="DEBUG", rotation="10 MB", retention=3)

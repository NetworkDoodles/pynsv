"""An MCP server for pyNSV, so an MCP client can read and compare network state.

Needs the ``mcp`` extra: ``pip install "pynsv[mcp]"``. Start it with ``pynsv-mcp``
(or ``python -m pynsv.mcp``). It speaks MCP on standard input and output.

It is as read-only as the rest of pyNSV: devices get show commands and nothing
else. The testbed and the snapshot directory are fixed when the server starts,
and no tool takes a path.
"""
from __future__ import annotations

import logging
import sys
from collections.abc import Sequence

from .config import Settings, parse

__all__ = ["Settings", "main"]


def main(argv: Sequence[str] | None = None) -> int:
    settings = parse(argv)
    try:
        from .server import build_server, configure_logging
    except ModuleNotFoundError as exc:
        if (exc.name or "").split(".")[0] != "mcp":
            raise
        print('pynsv-mcp needs the MCP SDK: pip install "pynsv[mcp]"', file=sys.stderr)
        return 2
    from ..redact import Redactor

    redactor = Redactor()
    configure_logging(settings.log_level, redactor)
    log = logging.getLogger(__name__)
    if settings.testbed is not None and not settings.testbed.is_file():
        log.warning("testbed not found: %s", settings.testbed)
    if settings.replay is not None and not settings.replay.is_dir():
        log.warning("replay directory not found: %s", settings.replay)
    try:
        build_server(settings, redactor=redactor).run()     # stdio, until the client hangs up
    except KeyboardInterrupt:
        return 130
    return 0

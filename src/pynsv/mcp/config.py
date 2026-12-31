"""The server's settings. They are fixed at start-up, from the command line or the
environment, and no tool takes a path: a client can't point the server at a file.
"""
from __future__ import annotations

import argparse
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .. import __version__

FORMATS = ("auto", "pynsv", "pyats")
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
MAX_WORKERS = 16


@dataclass(frozen=True)
class Settings:
    testbed: Path | None = None         # pyNSV YAML or CSV, or a pyATS testbed
    testbed_format: str = "auto"
    snapshot_dir: Path | None = None    # where named snapshots are kept
    replay: Path | None = None          # answer from recordings here; no network
    workers: int = 4                    # devices read at once
    log_level: str = "WARNING"
    checks: Path | None = None          # the operator's YAML checks: a file or a folder of them
    firewall_dir: Path | None = None    # saved firewall configs, asked about by name


def _path(value: str | None) -> Path | None:
    return Path(value).expanduser() if value else None


def _workers(value: str) -> int:
    count = int(value)
    if not 1 <= count <= MAX_WORKERS:
        raise argparse.ArgumentTypeError(f"between 1 and {MAX_WORKERS}")
    return count


def parse(argv: Sequence[str] | None = None,
          environ: Mapping[str, str] | None = None) -> Settings:
    """Settings from the command line, falling back to the environment."""
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        prog="pynsv-mcp",
        description="MCP server for pyNSV, on stdio. Reads network state with show "
                    "commands, keeps named snapshots and compares them.",
        epilog="Each option can also be set in the environment: PYNSV_TESTBED, "
               "PYNSV_TESTBED_FORMAT, PYNSV_SNAPSHOT_DIR, PYNSV_CHECKS, "
               "PYNSV_FIREWALL_DIR, PYNSV_REPLAY, PYNSV_MCP_WORKERS, PYNSV_MCP_LOG_LEVEL. "
               "Device logins are read from the environment, or from the vault it names.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--testbed", metavar="FILE", default=env.get("PYNSV_TESTBED") or None,
                        help="the devices to read: a pyNSV testbed (YAML or CSV) or a pyATS one")
    parser.add_argument("--testbed-format", choices=FORMATS,
                        default=env.get("PYNSV_TESTBED_FORMAT") or "auto",
                        help="what kind of file the testbed is (default: work it out)")
    parser.add_argument("--snapshot-dir", metavar="DIR",
                        default=env.get("PYNSV_SNAPSHOT_DIR") or None,
                        help="where named snapshots are written and read")
    parser.add_argument("--checks", metavar="FILE", default=env.get("PYNSV_CHECKS") or None,
                        help="the checks pynsv_run_checks makes: a YAML file, or a folder of them")
    parser.add_argument("--firewall-dir", metavar="DIR",
                        default=env.get("PYNSV_FIREWALL_DIR") or None,
                        help="saved ASA and FTD configs, for the firewall tools to go by")
    parser.add_argument("--replay", metavar="DIR", default=env.get("PYNSV_REPLAY") or None,
                        help="answer from recordings in DIR instead of connecting")
    parser.add_argument("--workers", type=_workers, metavar="N",
                        default=env.get("PYNSV_MCP_WORKERS") or "4",
                        help="how many devices to read at once (default: 4)")
    parser.add_argument("--log-level", choices=LOG_LEVELS, type=str.upper,
                        default=env.get("PYNSV_MCP_LOG_LEVEL") or "WARNING",
                        help="what to log to standard error (default: WARNING)")
    args = parser.parse_args(argv)
    # argparse checks choices on the command line but not on a default from the environment.
    if args.testbed_format not in FORMATS:
        parser.error(f"PYNSV_TESTBED_FORMAT must be one of {', '.join(FORMATS)}")
    if args.log_level not in LOG_LEVELS:
        parser.error(f"PYNSV_MCP_LOG_LEVEL must be one of {', '.join(LOG_LEVELS)}")
    return Settings(
        testbed=_path(args.testbed), testbed_format=args.testbed_format,
        snapshot_dir=_path(args.snapshot_dir), checks=_path(args.checks),
        firewall_dir=_path(args.firewall_dir), replay=_path(args.replay),
        workers=args.workers, log_level=args.log_level)

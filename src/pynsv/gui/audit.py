"""Who did what: one line of JSON for everything that isn't just looking.

A line is written before something is done, and another one says how it went, with the same
``id``. If the first can't be written, nothing is done. What somebody typed is never in it, only
which snapshot, change or device it was about.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .security import Person


class Audit:
    """Into a file, or to standard output for a journal or a container's log."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path

    def write(self, event: str, outcome: str, who: Person | None, address: str,
              **about: Any) -> None:
        """Raises OSError if it can't be kept."""
        entry: dict[str, Any] = {"time": datetime.now(UTC).isoformat(timespec="milliseconds"),
                                 "event": event, "outcome": outcome, "address": address}
        if who:
            entry["who"] = {"name": who.name, "role": who.role, "subject": who.subject,
                            "issuer": who.issuer}
        # ASCII only, so no name can draw a line of its own on somebody's screen.
        line = json.dumps(entry | about) + "\n"
        if self.path is None:
            sys.stdout.write(line)
            sys.stdout.flush()
            return
        # Opened for every line: whatever moves old logs away then needn't tell pyNSV. One write
        # at the end of the file, so two lines never end up in each other.
        number = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            raw = line.encode()
            if os.write(number, raw) != len(raw):
                raise OSError(f"{self.path} is full")
        finally:
            os.close(number)

    def after(self, *given: Any, **about: Any) -> None:
        """How something went that has been done already. Not being able to write that down
        doesn't undo it, so it goes to where pyNSV's errors go."""
        try:
            self.write(*given, **about)
        except OSError as exc:
            print(f"pynsv: can't write the audit log: {exc}; {given} {about}", file=sys.stderr)


def new_id() -> str:
    return secrets.token_hex(6)

"""Record what devices say, and play it back without a network.

A recording is a folder per device with one text file per command:

    recordings/leaf1/show_interfaces_json.txt
"""
from __future__ import annotations

import re
from pathlib import Path

from .transport import (
    CommandNotSupported,
    NotRecorded,
    Transport,
    TransportError,
    ensure_read_only,
    unknown_command_reply,
)

_CONFIG_SECRET = re.compile(
    r"(?im)\b(password|secret|snmp-server community|key-string|pre-shared-key|"
    r"authentication-key|encrypted-password)\b(\s+\d)?\s+\"?[^\s\"]+\"?"
)
_JSON_SECRET = re.compile(r'(?i)("[\w-]*(?:password|secret|community)[\w-]*"\s*:\s*)"[^"]*"')


def scrub(text: str) -> str:
    """Remove passwords, keys and SNMP communities before output is written to disk.

    A safety net, not a guarantee: read a recording before sharing it.
    """
    text = _CONFIG_SECRET.sub(lambda m: f"{m.group(1)} <removed>", text)
    return _JSON_SECRET.sub(lambda m: f'{m.group(1)}"<removed>"', text)


def filename(command: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", command.strip().lower()).strip("_") + ".txt"


class ReplayTransport:
    """Answers commands from a recording folder."""

    def __init__(self, root: str | Path, device_name: str) -> None:
        self.folder = Path(root) / device_name
        self.device_name = device_name

    def open(self) -> None:
        if not self.folder.is_dir():
            raise TransportError(f"{self.device_name}: no recording at {self.folder}")

    def send(self, command: str) -> str:
        path = self.folder / filename(ensure_read_only(command))
        if not path.is_file():
            raise NotRecorded(f"{self.device_name}: '{command}' was not recorded ({path.name})")
        text = path.read_text(encoding="utf-8")
        if unknown_command_reply(text):
            raise CommandNotSupported(text)
        return text

    def close(self) -> None:
        pass


class RecordingTransport:
    """Wraps a live transport and saves every answer, scrubbed, as it goes by."""

    def __init__(self, inner: Transport, root: str | Path, device_name: str) -> None:
        self.inner = inner
        self.folder = Path(root) / device_name

    def open(self) -> None:
        self.inner.open()
        self.folder.mkdir(parents=True, exist_ok=True)

    def send(self, command: str) -> str:
        try:
            output = scrub(self.inner.send(command))
        except CommandNotSupported as exc:
            # Keep the refusal, so a replay reports the same thing the live run did.
            (self.folder / filename(command)).write_text(str(exc), encoding="utf-8")
            raise
        (self.folder / filename(command)).write_text(output, encoding="utf-8")
        return output      # what a replay will see, so both kinds of run parse the same text

    def close(self) -> None:
        self.inner.close()

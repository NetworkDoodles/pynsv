"""How commands reach a device. Everything above this layer sees only ``Transport``."""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Protocol

from ..inventory import Device


class TransportError(RuntimeError):
    """Couldn't connect, or the device didn't answer the command."""


class CommandNotSupported(TransportError):
    """The device doesn't know the command: its image has no such feature."""


class NotRecorded(TransportError):
    """A replay was asked for a command its recording doesn't hold.

    Usually the recording was made by an earlier pyNSV that asked a different
    question, so a collector treats it as a command the device didn't know and
    moves on to the next one it can use.
    """


# How each CLI says "I don't have that command": IOS-XE/NX-OS/EOS/ASA, then Junos.
_UNKNOWN_COMMAND = re.compile(
    r"^\s*((?:error: )?% ?(Invalid|Incomplete|Unknown) (input|command).*"
    r"|(?:error: )?(?:syntax error|unknown command).*)$",
    re.IGNORECASE | re.MULTILINE,
)


def unknown_command_reply(text: str) -> str | None:
    """The line where the device says it doesn't know the command, if it does."""
    match = _UNKNOWN_COMMAND.search(text[:2000])
    return match.group(1).strip() if match else None


class ReadOnlyError(TransportError):
    """Something tried to send a command that isn't a show command."""


class Transport(Protocol):
    def open(self) -> None: ...
    def send(self, command: str) -> str: ...
    def close(self) -> None: ...


TransportFactory = Callable[[Device], Transport]


def ensure_read_only(command: str) -> str:
    """pyNSV only reads. Refuse anything but a single show command."""
    text = command.strip()
    if not text.lower().startswith("show ") or "\n" in text or ";" in text:
        raise ReadOnlyError(f"refusing to send '{command}': only show commands are sent")
    return text

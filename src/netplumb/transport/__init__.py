"""How commands reach a device. Everything above this layer sees only ``Transport``."""
from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from ..inventory import Device


class TransportError(RuntimeError):
    """Couldn't connect, or the device didn't answer the command."""


class ReadOnlyError(TransportError):
    """Something tried to send a command that isn't a show command."""


class Transport(Protocol):
    def open(self) -> None: ...
    def send(self, command: str) -> str: ...
    def close(self) -> None: ...


TransportFactory = Callable[[Device], Transport]


def ensure_read_only(command: str) -> str:
    """netplumb only reads. Refuse anything but a single show command."""
    text = command.strip()
    if not text.lower().startswith("show ") or "\n" in text or ";" in text:
        raise ReadOnlyError(f"refusing to send '{command}': only show commands are sent")
    return text

"""SSH transport, on Scrapli. Needs the ``ssh`` extra: ``pip install netplumb[ssh]``."""
from __future__ import annotations

from typing import Any

from ..inventory import Device
from . import TransportError, ensure_read_only

_DEFINITIONS = {
    "iosxe": "cisco_iosxe", "nxos": "cisco_nxos", "eos": "arista_eos", "junos": "juniper_junos",
}


class SshTransport:
    def __init__(self, device: Device) -> None:
        self.device = device
        self._cli: Any = None

    def open(self) -> None:
        try:
            from scrapli import AuthOptions, Cli
        except ImportError as exc:
            raise TransportError("SSH needs Scrapli: pip install 'netplumb[ssh]'") from exc
        username, password = self.device.credentials()
        try:
            self._cli = Cli(
                self.device.host,
                port=self.device.port,
                definition_file_or_name=_DEFINITIONS[self.device.platform],
                auth_options=AuthOptions(username=username, password=password),
            )
            self._cli.open()
        except Exception as exc:    # Scrapli raises its own family plus OS errors
            self._cli = None
            raise TransportError(f"{self.device.name}: could not connect: {exc}") from exc

    def send(self, command: str) -> str:
        command = ensure_read_only(command)
        if self._cli is None:
            raise TransportError(f"{self.device.name}: not connected")
        try:
            result = self._cli.send_input(command)
        except Exception as exc:
            raise TransportError(f"{self.device.name}: '{command}' failed: {exc}") from exc
        if result.failed:
            raise TransportError(f"{self.device.name}: the device rejected '{command}'")
        return result.result

    def close(self) -> None:
        if self._cli is not None:
            try:
                self._cli.close()
            finally:
                self._cli = None

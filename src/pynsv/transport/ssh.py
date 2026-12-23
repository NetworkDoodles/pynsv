"""SSH transport, on Scrapli. Needs the ``ssh`` extra: ``pip install pynsv[ssh]``."""
from __future__ import annotations

from typing import Any

from ..inventory import Device
from . import CommandNotSupported, TransportError, ensure_read_only, unknown_command_reply

# What OpenSSH no longer offers by default but IOS 15 and older still require.
_LEGACY_SSH_ARGS = [
    "-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1",
    "-o", "HostKeyAlgorithms=+ssh-rsa",
    "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
]

_NO_HOST_KEY_CHECK_ARGS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
]

_DEFINITIONS = {
    "iosxe": "cisco_iosxe", "nxos": "cisco_nxos", "eos": "arista_eos", "junos": "juniper_junos",
}


class SshTransport:
    def __init__(self, device: Device) -> None:
        self.device = device
        self._cli: Any = None

    def open(self) -> None:
        try:
            from scrapli import AuthOptions, Cli, TransportBinOptions
        except ImportError as exc:
            raise TransportError("SSH needs Scrapli: pip install 'pynsv[ssh]'") from exc
        username, password = self.device.credentials()
        extra = (_LEGACY_SSH_ARGS if self.device.legacy_ssh else []) + (
            [] if self.device.check_host_key else _NO_HOST_KEY_CHECK_ARGS)
        try:
            self._cli = Cli(
                self.device.host,
                port=self.device.port,
                definition_file_or_name=_DEFINITIONS[self.device.platform],
                auth_options=AuthOptions(username=username, password=password),
                transport_options=TransportBinOptions(extra_open_args=extra) if extra else None,
            )
            self._cli.open()
        except Exception as exc:    # Scrapli raises its own family plus OS errors
            self._cli = None
            hint = ""
            if "no matching" in str(exc) and not self.device.legacy_ssh:
                hint = " (an old device? set 'legacy_ssh: true' for it in the testbed)"
            raise TransportError(f"{self.device.name}: could not connect: {exc}{hint}") from exc

    def send(self, command: str) -> str:
        command = ensure_read_only(command)
        if self._cli is None:
            raise TransportError(f"{self.device.name}: not connected")
        try:
            result = self._cli.send_input(command)
        except Exception as exc:
            raise TransportError(f"{self.device.name}: '{command}' failed: {exc}") from exc
        text = str(result.result)
        unknown = unknown_command_reply(text)
        if unknown:
            raise CommandNotSupported(f"{unknown}\n")
        if result.failed:
            said = next((line.strip() for line in text.splitlines()
                         if line.strip().startswith("%")), "")
            detail = f": {said}" if said else ""
            raise TransportError(f"{self.device.name}: the device rejected '{command}'{detail}")
        return result.result

    def close(self) -> None:
        if self._cli is not None:
            try:
                self._cli.close()
            finally:
                self._cli = None

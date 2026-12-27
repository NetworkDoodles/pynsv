"""SSH transport, on Scrapli. Needs the ``ssh`` extra: ``pip install pynsv[ssh]``."""
from __future__ import annotations

import shutil
from typing import Any

from ..inventory import Device
from . import CommandNotSupported, TransportError, ensure_read_only, unknown_command_reply

# What OpenSSH no longer offers by default but IOS 15 and older still require.
_LEGACY_SSH_ARGS = [
    "-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1",
    "-o", "HostKeyAlgorithms=+ssh-rsa",
    "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
]

# What check_host_key means to OpenSSH.
_HOST_KEY_ARGS: dict[bool | str, list[str]] = {
    "strict": ["-o", "StrictHostKeyChecking=yes"],
    True: ["-o", "StrictHostKeyChecking=accept-new"],
    False: ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"],
}

_DEFINITIONS = {
    "iosxe": "cisco_iosxe", "nxos": "cisco_nxos", "eos": "arista_eos", "junos": "juniper_junos",
}


def ssh_command(device: Device, username: str) -> list[str]:
    """How ``ssh`` is called for a device.

    Written out here because the call Scrapli makes by itself accepts any host key.
    """
    for what, value in (("host", device.host), ("username", username)):
        if value.split() != [value]:    # Scrapli takes the call as one string and splits it
            raise TransportError(f"{device.name}: SSH can't use a {what} with a space in it")
    return ["ssh", "-p", str(device.port), "-l", username,
            "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10",
            *_HOST_KEY_ARGS[device.check_host_key],
            *(_LEGACY_SSH_ARGS if device.legacy_ssh else []),
            "--", device.host]


def _why(device: Device, exc: Exception) -> str:
    """What went wrong, in words that say what to do about it."""
    said = str(exc).strip()
    where = f"{device.host} port {device.port}"
    if "host key verification failed" in said:
        name = device.host if device.port == 22 else f"[{device.host}]:{device.port}"
        if device.check_host_key == "strict":
            return (f"the SSH key of {where} isn't in known_hosts, or isn't the one there. "
                    "Compare it with the device before you add it")
        return (f"the SSH key of {where} has changed since it was last seen. If the device was "
                f"replaced or rebuilt, forget the old key with: ssh-keygen -R '{name}'")
    if "assuming authentication failed" in said:
        return f"{where} refused the username or password"
    if "could not resolve hostname" in said:
        return f"there is no host named {device.host}"
    if "no matching" in said and not device.legacy_ssh:
        return f"{said} (an old device? set 'legacy_ssh: true' for it in the testbed)"
    if said.endswith("open failed") or not said.split(":")[-1].strip():
        return f"no SSH login at {where}: nothing answered, or it closed the connection"
    return said


class SshTransport:
    def __init__(self, device: Device) -> None:
        self.device = device
        self._cli: Any = None

    def open(self) -> None:
        try:
            from scrapli import AuthOptions, Cli, TransportBinOptions
        except ImportError as exc:
            raise TransportError("SSH needs Scrapli: pip install 'pynsv[ssh]'") from exc
        if shutil.which("ssh") is None:
            raise TransportError(f"{self.device.name}: could not connect: the ssh program isn't "
                                 "installed. Slim containers leave it out: install the package "
                                 "openssh-client (openssh-clients on Red Hat)")
        username, password = self.device.credentials()
        command = ssh_command(self.device, username)
        try:
            self._cli = Cli(
                self.device.host,
                port=self.device.port,
                definition_file_or_name=_DEFINITIONS[self.device.platform],
                auth_options=AuthOptions(username=username, password=password),
                transport_options=TransportBinOptions(override_open_args=command),
            )
            self._cli.open()
        except Exception as exc:    # Scrapli raises its own family plus OS errors
            self._cli = None
            raise TransportError(
                f"{self.device.name}: could not connect: {_why(self.device, exc)}") from exc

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

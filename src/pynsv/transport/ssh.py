"""SSH transport, on Scrapli. Needs the ``ssh`` extra: ``pip install pynsv[ssh]``.

Scrapli isn't made for Windows. There, ``ssh_transport`` gives the one on Netmiko instead."""
from __future__ import annotations

import logging
import shutil
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from ..inventory import Device, JumpHost
from . import (
    CommandNotSupported,
    Transport,
    TransportError,
    ensure_read_only,
    unknown_command_reply,
)
from ._jump import JumpSetup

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
    "iosxr": "cisco_iosxr", "asa": "cisco_asa",
}


class _Turns(logging.Filter):
    """Starts logins one after another, because two at the same moment can get mixed up.

    Scrapli runs ``ssh`` in a terminal of its own and asks the C library for that terminal's
    name. The answer is in a buffer the whole program shares. So when two threads ask at the
    same moment, one login can end up on the other's terminal: one device seems not to answer,
    and what the other is asked can go to the wrong device.

    The next login starts as soon as Scrapli logs that this one has its terminal. If Scrapli
    ever stops saying so, the next one waits for the whole login: slower, and still right.
    """

    HAS_ITS_TERMINAL = "session.Session authenticate requested"

    def __init__(self) -> None:
        super().__init__()
        self._starting = threading.Lock()
        self._end_turn: Callable[[], None] = lambda: None

    @contextmanager
    def turn(self, device: Device) -> Iterator[None]:
        self._starting.acquire()
        ended = False

        def end() -> None:
            nonlocal ended
            if not ended:
                ended = True
                self._starting.release()

        self._end_turn = end
        try:
            logger = logging.getLogger(f"scrapli.cli.{device.host}:{device.port}")
            logger.setLevel(min(logging.INFO, self._wanted()))
            logger.addFilter(self)      # adding it a second time changes nothing
            yield
        finally:
            end()

    def filter(self, record: logging.LogRecord) -> bool:
        if record.getMessage() == self.HAS_ITS_TERMINAL:
            self._end_turn()
        # Scrapli says more than it was asked to, for our sake. Keep that out of the log.
        return record.levelno >= self._wanted()

    @staticmethod
    def _wanted() -> int:
        return logging.getLogger("scrapli.cli").getEffectiveLevel()


_turns = _Turns()

# pyNSV says itself why a login failed. Where nobody has set up logging, Python would print what
# Scrapli logs about it as well.
logging.getLogger("scrapli").addHandler(logging.NullHandler())

# Logins that even force couldn't close. Kept, because their threads may still be running.
_never_closed: list[Any] = []


def _host_key_args(checked: Device | JumpHost, known_hosts: str | None,
                   add_keys: bool) -> list[str]:
    if known_hosts is None:
        return _HOST_KEY_ARGS[checked.check_host_key]
    # A file named for this run counts for every device, whatever the testbed says of one.
    add = add_keys and checked.check_host_key != "strict"
    return ["-o", f"StrictHostKeyChecking={'accept-new' if add else 'yes'}",
            "-o", f"UserKnownHostsFile={known_hosts.replace('%', '%%')}",
            "-o", "GlobalKnownHostsFile=/dev/null"]


def ssh_command(device: Device, username: str, known_hosts: str | None = None,
                add_keys: bool = False) -> list[str]:
    """How ``ssh`` is called for a device.

    Written out here because the call Scrapli makes by itself accepts any host key.
    """
    for what, value in (("host", device.host), ("username", username),
                        ("known hosts file", known_hosts)):
        if value is not None and value.split() != [value]:
            # Scrapli takes the call as one string and splits it
            raise TransportError(f"{device.name}: SSH can't use a {what} with a space in it")
    return ["ssh", "-p", str(device.port), "-l", username,
            "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10",
            *_host_key_args(device, known_hosts, add_keys),
            *(_LEGACY_SSH_ARGS if device.legacy_ssh else []),
            "--", device.host]


def _why(device: Device, exc: Exception, known_hosts: str | None = None,
         add_keys: bool = False) -> str:
    """What went wrong, in words that say what to do about it."""
    said = str(exc).strip()
    where = f"{device.host} port {device.port}"
    if "host key verification failed" in said:
        name = device.host if device.port == 22 else f"[{device.host}]:{device.port}"
        if device.check_host_key == "strict" or (known_hosts and not add_keys):
            return (f"the SSH key of {where} isn't in {known_hosts or 'known_hosts'}, or isn't "
                    "the one there. Compare it with the device before you add it")
        return (f"the SSH key of {where} has changed since it was last seen. If the device was "
                f"replaced or rebuilt, forget the old key with: ssh-keygen -R '{name}'"
                + (f" -f {known_hosts}" if known_hosts else ""))
    if "assuming authentication failed" in said or "permission denied" in said:
        return f"{where} refused the username or password"
    if "connection refused" in said:
        return f"{where} refused the connection"
    if "could not resolve hostname" in said:
        return f"there is no host named {device.host}"
    if "no matching" in said and not device.legacy_ssh:
        return f"{said} (an old device? set 'legacy_ssh: true' for it in the testbed)"
    if device.platform == "asa" and "timeout exceeded" in said:
        return (f"{where} did not get to enable mode in time. If its enable password isn't the "
                f"login's own, set {device.enable_env}")
    if said.endswith("open failed") or not said.split(":")[-1].strip():
        return f"no SSH login at {where}: nothing answered, or it closed the connection"
    return said


def answer(device: Device, command: str, text: str, failed: bool) -> str:
    """What a device answered, or the right exception if it didn't take the command."""
    unknown = unknown_command_reply(text)
    if unknown:
        raise CommandNotSupported(f"{unknown}\n")
    if failed:
        said = next((line.strip() for line in text.splitlines()
                     if line.strip().startswith("%")), "")
        detail = f": {said}" if said else ""
        raise TransportError(f"{device.name}: the device rejected '{command}'{detail}")
    return text


def ssh_transport(device: Device, known_hosts: str | None = None,
                  add_keys: bool = False) -> Transport:
    """A login over SSH, with what works on this computer. See ``SshTransport``."""
    if sys.platform == "win32":
        from .netmiko import NetmikoTransport
        return NetmikoTransport(device, known_hosts, add_keys)
    return SshTransport(device, known_hosts, add_keys)


class SshTransport:
    """A login over SSH.

    ``known_hosts`` names the one file whose keys are accepted, in place of the user's own.
    With ``add_keys``, the key of a device that isn't in it yet is added.
    """

    def __init__(self, device: Device, known_hosts: str | None = None,
                 add_keys: bool = False) -> None:
        self.device = device
        self._keys = (known_hosts, add_keys)
        self._cli: Any = None

    def open(self) -> None:
        try:
            from scrapli import AuthOptions, Cli, LookupKeyValue, TransportBinOptions
        except ImportError as exc:
            raise TransportError("SSH needs Scrapli: pip install 'pynsv[ssh]'") from exc
        if shutil.which("ssh") is None:
            raise TransportError(f"{self.device.name}: could not connect: the ssh program isn't "
                                 "installed. Slim containers leave it out: install the package "
                                 "openssh-client (openssh-clients on Red Hat)")
        username, password = self.device.credentials()
        command = ssh_command(self.device, username, *self._keys)
        hop = None
        if self.device.jump:
            hop = JumpSetup(self.device, self.device.jump,
                            _host_key_args(self.device.jump, *self._keys))
            command[1:1] = hop.args
        try:
            self._cli = Cli(
                self.device.host,
                port=self.device.port,
                definition_file_or_name=_DEFINITIONS[self.device.platform],
                auth_options=AuthOptions(
                    username=username, password=password,
                    lookups=[LookupKeyValue("enable", self.device.enable_password())]),
                transport_options=TransportBinOptions(override_open_args=command),
            )
            with _turns.turn(self.device):
                self._cli.open()
        except Exception as exc:    # Scrapli raises its own family plus OS errors
            self._end(force=True)
            why = (hop and hop.why()) or _why(self.device, exc, *self._keys)
            raise TransportError(f"{self.device.name}: could not connect: {why}") from exc
        finally:
            if hop:
                hop.close()

    def send(self, command: str) -> str:
        command = ensure_read_only(command)
        if self._cli is None:
            raise TransportError(f"{self.device.name}: not connected")
        try:
            result = self._cli.send_input(command)
        except Exception as exc:
            raise TransportError(f"{self.device.name}: '{command}' failed: {exc}") from exc
        return answer(self.device, command, str(result.result), bool(result.failed))

    def close(self) -> None:
        self._end(force=False)

    def _end(self, force: bool) -> None:
        """Close the login, also one that failed: left open, it can crash the whole program.

        Scrapli has threads running until a close that works. They call back into its Python
        object, which mustn't be gone by then.
        """
        cli, self._cli = self._cli, None
        if cli is None:
            return
        for way in (force, True):
            try:
                cli.close(force=way)
                return
            except Exception:       # the connection was lost, for one: force doesn't use it
                continue
        _never_closed.append(cli)

"""SSH transport on Netmiko, for Windows. It needs no ``ssh`` program.

Use ``pynsv.transport.ssh.ssh_transport``, which picks the right one for this computer.
"""
from __future__ import annotations

import base64
import getpass
import re
import threading
from pathlib import Path
from typing import Any

from .. import logins
from ..inventory import Device, JumpHost
from . import TransportError, ensure_read_only
from .ssh import answer

_KINDS = {
    "iosxe": "cisco_xe", "nxos": "cisco_nxos", "eos": "arista_eos", "junos": "juniper_junos",
    "iosxr": "cisco_xr", "asa": "cisco_asa",
}

# What a device says when it takes a command wrongly, beyond what every transport looks for.
_REJECTED = re.compile(
    r"^\s*(% ?(Ambiguous|Error|Unavailable|Cannot|Permission|Authorization)\b"
    r"|Command authorization failed|error: .*(ambiguous|missing mandatory|No valid completions))",
    re.IGNORECASE | re.MULTILINE)

_SHA1 = {
    "kex": ["diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group1-sha1"],
    "keys": ["ssh-rsa"],
    "pubkeys": ["ssh-rsa"],
}

_adding = threading.Lock()


class _KeyNotKnown(Exception):
    pass


def _entry(hostname: str, key: Any) -> str:
    return f"{hostname} {key.get_name()} {base64.b64encode(key.asbytes()).decode()}\n"


class _Keys:
    """Which host keys are accepted, with the same rules as ``ssh_command`` gives to ssh."""

    def __init__(self, checked: Device | JumpHost, known_hosts: str | None,
                 add_keys: bool) -> None:
        self.setting = checked.check_host_key
        self.file: Path | None = Path(known_hosts or Path.home() / ".ssh" / "known_hosts")
        self.add = self.setting is True
        if known_hosts is not None:
            self.add = add_keys and self.setting != "strict"
        elif self.setting is False:
            self.file = None

    def apply(self, client: Any) -> None:
        if self.file and self.file.is_file():
            client.load_system_host_keys(str(self.file))
        client.set_missing_host_key_policy(self)

    def missing_host_key(self, client: Any, hostname: str, key: Any) -> None:
        """Paramiko asks this about a host it has no key of."""
        if self.file is None:
            return
        if not self.add:
            raise _KeyNotKnown(hostname)
        with _adding:       # two logins at once mustn't write into each other's line
            self.file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            old = self.file.read_bytes() if self.file.is_file() else b""
            with self.file.open("a", encoding="utf-8", newline="\n") as file:
                file.write(("\n" if old and not old.endswith(b"\n") else "")
                           + _entry(hostname, key))


def _why(device: Device, exc: BaseException, hop: JumpHost | None,
         known_hosts: str | None) -> str:
    """What went wrong at a device, or at the jump host ``hop``, and what to do about it."""
    from paramiko import AuthenticationException, BadHostKeyException, ChannelException
    host, port = (hop.host, hop.port) if hop else (device.host, device.port)
    where = f"{'the jump host ' if hop else ''}{host} port {port}"
    seen: BaseException | None = exc
    chain: list[BaseException] = []
    while seen is not None and seen not in chain:       # Netmiko wraps what Paramiko raised
        chain.append(seen)
        seen = seen.__cause__ or seen.__context__
    said = " ".join(str(one) for one in chain)
    if any(isinstance(one, _KeyNotKnown) for one in chain):
        return (f"the SSH key of {where} isn't in {known_hosts or 'known_hosts'}. Compare it "
                f"with the {'jump host' if hop else 'device'} before you add it")
    if any(isinstance(one, BadHostKeyException) for one in chain):
        name = host if port == 22 else f"[{host}]:{port}"
        return (f"the SSH key of {where} has changed since it was last seen. If it was replaced "
                f"or rebuilt, forget the old key with: ssh-keygen -R \"{name}\""
                + (f" -f {known_hosts}" if known_hosts else ""))
    if "ncompatible" in said or "no acceptable" in said:
        if hop is None and device.legacy_ssh:
            return (f"{where} only offers old kinds of SSH that Paramiko 5 has dropped. Install "
                    "an older one, pip install \"paramiko<5\", or run pyNSV in WSL")
        return f"{said} (an old device? set 'legacy_ssh: true' for it in the testbed)"
    # The second is what Paramiko says where there is no key and no password to try.
    if (any(isinstance(one, AuthenticationException) for one in chain)
            or "No authentication methods" in said):
        if hop:
            return (f"{where} refused the login. pyNSV uses your SSH key, or the password in "
                    f"{hop.password_env}")
        return f"{where} refused the username or password"
    if any(isinstance(one, ChannelException) for one in chain):
        return f"can't reach it: {said}"
    if "getaddrinfo" in said or "not known" in said:
        return f"there is no host named {host}" + (" (the jump host)" if hop else "")
    if "refused" in said:
        return f"{where} refused the connection"
    if hop or "timed out" in said or "TCP connection to device failed" in said:
        return f"no SSH login at {where}: nothing answered, or it closed the connection"
    if device.platform == "asa" and "enable" in said:
        return (f"{where} did not get to enable mode. If its enable password isn't the login's "
                f"own, set {device.enable_env}")
    return str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__


class NetmikoTransport:
    """A login over SSH. ``known_hosts`` and ``add_keys`` are as in ``SshTransport``."""

    def __init__(self, device: Device, known_hosts: str | None = None,
                 add_keys: bool = False) -> None:
        self.device = device
        self._keys = (known_hosts, add_keys)
        self._login: Any = None
        self._hop: Any = None

    def open(self) -> None:
        try:
            from netmiko import ssh_dispatcher
        except ImportError as exc:
            raise TransportError("SSH needs Netmiko on Windows: pip install \"pynsv[ssh]\"") \
                from exc
        device = self.device
        username, password = device.credentials()
        keys = _Keys(device, *self._keys)
        kind: Any = ssh_dispatcher(_KINDS[device.platform])

        class Login(kind):
            def _build_ssh_client(self) -> Any:
                # Netmiko's own choice is to accept any key
                client = self._get_ssh_client_instance()
                keys.apply(client)
                return client

        try:
            sock = self._through(device.jump) if device.jump else None
            self._login = Login(
                host=device.host, port=device.port, username=username, password=password,
                secret=device.enable_password() if device.platform == "asa" else "",
                device_type=_KINDS[device.platform], sock=sock, keepalive=10,
                conn_timeout=10, auth_timeout=15, banner_timeout=15,
                disabled_algorithms=None if device.legacy_ssh else _SHA1)
            if device.platform in ("iosxe", "nxos", "eos") and not self._login.check_enable_mode():
                self._login.secret = password
                self._login.enable()
        except TransportError:
            self.close()
            raise
        except Exception as exc:    # Netmiko's own family, Paramiko's, and OS errors
            self.close()
            raise TransportError(f"{device.name}: could not connect: "
                                 f"{_why(device, exc, None, self._keys[0])}") from exc

    def _through(self, jump: JumpHost) -> Any:
        """A connection to the device that starts at the jump host."""
        from paramiko import ChannelException, SSHClient
        client = self._hop = SSHClient()
        try:
            _Keys(jump, *self._keys).apply(client)
            client.connect(jump.host, port=jump.port, timeout=10, auth_timeout=15,
                           username=logins.get(jump.username_env) or getpass.getuser(),
                           password=logins.get(jump.password_env) or None,
                           disabled_algorithms=_SHA1)
            transport = client.get_transport()
            assert transport is not None
            transport.set_keepalive(10)
        except Exception as exc:
            raise TransportError(f"{self.device.name}: could not connect: "
                                 f"{_why(self.device, exc, jump, self._keys[0])}") from exc
        try:
            return transport.open_channel("direct-tcpip", (self.device.host, self.device.port),
                                          ("127.0.0.1", 0), timeout=15)
        except Exception as exc:
            said = exc.args[-1] if isinstance(exc, ChannelException) else exc
            raise TransportError(
                f"{self.device.name}: could not connect: the jump host {jump.host} port "
                f"{jump.port} let pyNSV in, but can't reach {self.device.host} port "
                f"{self.device.port}: {said}") from exc

    def send(self, command: str) -> str:
        command = ensure_read_only(command)
        if self._login is None:
            raise TransportError(f"{self.device.name}: not connected")
        try:
            text = str(self._login.send_command(command, read_timeout=60)).strip("\r\n")
        except Exception as exc:
            said = str(exc).strip().splitlines()
            raise TransportError(f"{self.device.name}: '{command}' failed: "
                                 f"{said[0] if said else type(exc).__name__}") from exc
        return answer(self.device, command, text, bool(_REJECTED.search(text[:2000])))

    def close(self) -> None:
        login, self._login = self._login, None
        hop, self._hop = self._hop, None
        for one, way in ((login, "disconnect"), (hop, "close")):
            if one is not None:
                try:
                    getattr(one, way)()
                except Exception:       # it was lost already
                    continue

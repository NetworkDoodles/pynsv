"""Read a pyATS testbed file as a pyNSV testbed, so one inventory can serve both.

Written from the published testbed schema. It takes the four things pyNSV needs
from each device (its OS, an SSH address and port, and which environment
variables hold the login) and reads nothing else. No markup is evaluated, no
class named in the file is imported, and a password written in the file is
never read: a device whose login isn't an ``%ENV{NAME}`` reference is left out,
with the reason.

Settings pyATS has no field for go under the device's ``custom`` block:

    custom:
      pynsv:
        check_host_key: false    # lab nodes rebuilt with new host keys
        legacy_ssh: true         # old devices that need SHA-1 key exchange
        platform: eos            # if ``os`` isn't one of pyNSV's names
        jump: bastion.example.net    # as in pyNSV's own testbed
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from .collectors import PLATFORMS
from .inventory import Device, InventoryError, Testbed

_ENV = re.compile(r"^%ENV\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}$")
_OWN_KEYS = {"platform", "check_host_key", "legacy_ssh", "jump"}


@dataclass(frozen=True)
class PyatsTestbed:
    testbed: Testbed
    skipped: dict[str, str] = field(default_factory=dict)   # device -> why it was left out


class _Skip(Exception):
    """This device can't be used; the message says why."""


def looks_like_pyats(raw: object) -> bool:
    """Whether parsed YAML is a pyATS testbed and not pyNSV's own format."""
    if not isinstance(raw, dict):
        return False
    devices = raw.get("devices")
    if not isinstance(devices, dict):
        return False
    return "testbed" in raw or any(
        isinstance(body, dict) and ("connections" in body or "os" in body)
        for body in devices.values())


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _connection(body: dict[str, Any]) -> dict[str, Any]:
    connections = _mapping(body.get("connections"))
    choices = {k: v for k, v in connections.items() if k != "defaults" and isinstance(v, dict)}
    if not choices:
        raise _Skip("it has no connections")
    via = _mapping(connections.get("defaults")).get("via")
    if via is not None:
        if via not in choices:
            raise _Skip(f"its default connection '{via}' isn't defined")
        chosen = choices[via]
        if str(chosen.get("protocol", "")).lower() != "ssh":
            raise _Skip(f"its default connection '{via}' isn't SSH")
        return chosen
    for chosen in choices.values():
        if str(chosen.get("protocol", "")).lower() == "ssh":
            return chosen
    raise _Skip("none of its connections is SSH")


def _login(levels: list[dict[str, Any]]) -> dict[str, str]:
    """The login's environment variable names, from the nearest ``default`` credential."""
    found: dict[str, str] = {}
    for key, setting in (("username", "username_env"), ("password", "password_env")):
        for level in levels:
            value = _mapping(_mapping(level.get("credentials")).get("default")).get(key)
            if value is None:
                continue
            match = _ENV.match(value) if isinstance(value, str) else None
            if not match:
                # Not echoed: it may be the password itself.
                raise _Skip(f"its {key} is written in the file; pyNSV only takes a login "
                            "from the environment (write it as %ENV{NAME})")
            found[setting] = match.group(1)
            break
    return found


def _device(name: str, body: Any, shared: dict[str, Any]) -> Device:
    if not isinstance(body, dict):
        raise _Skip("its entry isn't a mapping")
    own = _mapping(body.get("custom")).get("pynsv", {})
    if not isinstance(own, dict) or set(own) - _OWN_KEYS:
        raise _Skip("custom.pynsv takes only " + ", ".join(sorted(_OWN_KEYS)))
    platform = str(own.get("platform") or body.get("os") or "").lower()
    if platform not in PLATFORMS:
        raise _Skip(f"its os is '{platform or 'not set'}'; pyNSV reads {', '.join(PLATFORMS)}")
    connection = _connection(body)
    if connection.get("proxy") and "jump" not in own:
        raise _Skip("its connection goes through a proxy; name that host in custom.pynsv.jump")
    host = connection.get("ip") or connection.get("host")
    if not isinstance(host, str) or not host.strip() or "%" in host:
        raise _Skip("its SSH connection has no plain ip or host")
    settings: dict[str, Any] = {
        "name": name, "host": host.strip(), "platform": platform,
        "port": connection.get("port", 22),
        **{k: own[k] for k in ("check_host_key", "legacy_ssh", "jump") if k in own},
        **_login([connection, body, shared]),
    }
    try:
        return Device.model_validate(settings)
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        raise _Skip(problems) from None


def load_pyats_testbed(path: str | Path) -> PyatsTestbed:
    """Load the devices pyNSV can use from a pyATS testbed file, and say which it can't."""
    path = Path(path)
    if not path.is_file():
        raise InventoryError(f"testbed file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        # Where, but not what: the parser's own message quotes the line it stopped at.
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise InventoryError(f"{path}: not valid YAML{where}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("devices"), dict):
        raise InventoryError(f"{path}: no 'devices' block")
    if raw.get("extends"):
        raise InventoryError(f"{path}: it extends another file, which pyNSV doesn't follow; "
                             "point it at one complete testbed")
    shared = _mapping(raw.get("testbed"))
    devices: dict[str, Device] = {}
    skipped: dict[str, str] = {}
    for name, body in raw["devices"].items():
        try:
            devices[str(name)] = _device(str(name), body, shared)
        except _Skip as why:
            skipped[str(name)] = str(why)
    return PyatsTestbed(Testbed(devices=devices), skipped)

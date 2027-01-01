"""The testbed: which devices to talk to. Passwords are never in the file."""
from __future__ import annotations

import csv
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from . import logins, sources
from .collectors import PLATFORMS
from .sources import Source


class InventoryError(ValueError):
    pass


# A name or an address, and for an IPv6 address also the interface it is on. It ends up in calls
# of ssh and, behind a jump host, of a shell.
_HOST = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*|[0-9A-Fa-f]*:[0-9A-Fa-f.:]+(%[A-Za-z0-9_.-]+)?")


def plain_host(value: str) -> str:
    if not _HOST.fullmatch(value):
        raise ValueError("this isn't the name or the address of a host")
    return value


def without_values(exc: Exception) -> str:
    """What is wrong with a file, without quoting it: a password may have ended up where it
    doesn't belong, and this is read by more people than the file."""
    if isinstance(exc, ValidationError):
        return "; ".join(
            f"{'.'.join(map(str, one['loc'])) or 'device'}: "
            f"{one['msg'].removeprefix('Value error, ')}"
            for one in exc.errors(include_input=False, include_url=False))
    if isinstance(exc, yaml.YAMLError):
        mark = getattr(exc, "problem_mark", None)
        return "not valid YAML" + (
            f" at line {mark.line + 1}, column {mark.column + 1}" if mark else "")
    return str(exc)


class JumpHost(BaseModel):
    """A host the login to a device goes through.

    Without a user name in the environment, ssh decides: ``~/.ssh/config``, or who you are here.
    Without a password there, only an SSH key gets in.
    """

    model_config = ConfigDict(extra="forbid")

    host: str
    port: int = 22
    # As for a device, but never taken over from one: a lab node whose key isn't checked says
    # nothing about the host in front of it.
    check_host_key: bool | Literal["strict"] = True
    username_env: str = "PYNSV_JUMP_USERNAME"
    password_env: str = "PYNSV_JUMP_PASSWORD"

    @field_validator("host")
    @classmethod
    def _plain_host(cls, value: str) -> str:
        if not value or value.split() != [value]:
            raise ValueError("a jump host is one name or address")
        if "@" in value:
            raise ValueError("leave the user name out: it goes in PYNSV_JUMP_USERNAME, or in "
                             "the variable that username_env names")
        return plain_host(value)

    @field_validator("username_env", "password_env")
    @classmethod
    def _variable_name(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
            raise ValueError("this is the name of an environment variable, not the login itself")
        return value


class Device(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    host: str
    platform: str
    port: int = 22
    # Old switches that only offer SHA-1 key exchange and ssh-rsa host keys. Off unless
    # asked for: these algorithms are weak, so allow them per device, not everywhere.
    legacy_ssh: bool = False
    # true: remember a device's SSH key the first time, and refuse to log in if it changes.
    # strict: also refuse a device whose key isn't known yet. false: accept any key, for lab
    # nodes that are rebuilt with a new one each time.
    check_host_key: bool | Literal["strict"] = True
    # Names of the environment variables that hold the login, not the login itself.
    username_env: str = "PYNSV_USERNAME"
    password_env: str = "PYNSV_PASSWORD"
    # The enable password of an ASA. Without that variable, it is the login's own password.
    enable_env: str = "PYNSV_ENABLE"
    # Just its name, or a mapping with more. false: not through the one the testbed names for all.
    jump: JumpHost | None = None

    @field_validator("host")
    @classmethod
    def _plain_host(cls, value: str) -> str:
        return plain_host(value)

    @field_validator("jump", mode="before")
    @classmethod
    def _short_jump(cls, value: Any) -> Any:
        if value is False or value == "":
            return None
        return {"host": value} if isinstance(value, str) else value

    @field_validator("platform")
    @classmethod
    def _known_platform(cls, value: str) -> str:
        if value not in PLATFORMS:
            raise ValueError(f"unknown platform '{value}'. Supported: {', '.join(PLATFORMS)}")
        return value

    def credentials(self) -> tuple[str, str]:
        names = self.username_env, self.password_env
        username, password = map(logins.get, names)
        if not username or not password:
            missing = [name for name, value in zip(names, (username, password), strict=True)
                       if not value]
            raise InventoryError(f"{self.name}: set {' and '.join(missing)} to log in")
        return username, password

    def enable_password(self) -> str:
        return logins.get(self.enable_env) or self.credentials()[1]


class Testbed(BaseModel):
    model_config = ConfigDict(extra="forbid")

    devices: dict[str, Device] = {}
    # What a source has and pyNSV can't read, and why. Not something to write in a testbed.
    skipped: dict[str, str] = Field(default={}, exclude=True)
    sources: dict[str, Source] = Field(default={}, exclude=True)


def _from_sources(named: dict[str, Source], path: Path) -> tuple[dict[str, dict[str, Any]],
                                                                 dict[str, str]]:
    found: dict[str, dict[str, Any]] = {}
    skipped: dict[str, str] = {}
    owner: dict[str, str] = {}
    for product, source in named.items():
        some, out = sources.devices(product, source, path.parent)
        if twice := found.keys() & some.keys():
            one = min(twice)
            raise InventoryError(f"{one} is in both {sources.NAMES[owner[one]]} and "
                                 f"{sources.NAMES[product]}")
        owner |= dict.fromkeys(some, product)
        found |= some
        skipped |= out
    return found, {name: why for name, why in skipped.items() if name not in found}


def _raw(path: Path) -> dict[str, Any]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return raw if isinstance(raw, dict) else {}


def _named(raw: dict[str, Any]) -> dict[str, Source]:
    return {product: kind.model_validate(raw[product])
            for product, kind in sources.KINDS.items() if product in raw}


def named_sources(path: Path) -> dict[str, Source]:
    """The NetBox, ServiceNow and so on that a testbed names. None of them is asked anything."""
    if path.suffix.lower() == ".csv":
        return {}
    try:
        return _named(_raw(path))
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        raise InventoryError(f"{path}: {without_values(exc)}") from exc


def load_testbed(path: str | Path) -> Testbed:
    """Load a testbed: YAML (``devices: {name: {host, platform}}``) or CSV (name,host,platform).
    In YAML, the devices can also come from ``netbox:``, ``nautobot:``, ``solarwinds:`` or
    ``servicenow:``, and ``jump:`` names the jump host for all of them."""
    path = Path(path)
    if not path.is_file():
        raise InventoryError(f"testbed file not found: {path}")
    try:
        if path.suffix.lower() == ".csv":
            with path.open(encoding="utf-8-sig", newline="") as handle:
                rows = [{k: v for k, v in row.items() if v not in (None, "")}
                        for row in csv.DictReader(handle)]
            return Testbed(devices={
                r.get("name", r.get("host", "")): Device.model_validate(
                    {"name": r.get("host", ""), **r})
                for r in rows})
        raw = _raw(path)
        named = _named(raw)
        found, skipped = _from_sources(named, path)
        for name, body in (raw.get("devices") or {}).items():
            # What is written here goes before what a source says.
            found[name] = {**found.get(name, {}), **(body or {})}
            skipped.pop(name, None)
        shared = {"jump": raw["jump"]} if "jump" in raw else {}
        return Testbed(skipped=skipped, sources=named, devices={
            name: Device.model_validate({"name": name, **shared, **body})
            for name, body in found.items()})
    except sources.SourceError as exc:
        raise InventoryError(f"{path}: {exc}") from None
    except (ValueError, TypeError, yaml.YAMLError) as exc:
        raise InventoryError(f"{path}: {without_values(exc)}") from exc

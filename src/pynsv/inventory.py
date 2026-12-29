"""The testbed: which devices to talk to. Passwords are never in the file."""
from __future__ import annotations

import csv
import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import sources
from .collectors import PLATFORMS
from .sources import Source


class InventoryError(ValueError):
    pass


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

    @field_validator("platform")
    @classmethod
    def _known_platform(cls, value: str) -> str:
        if value not in PLATFORMS:
            raise ValueError(f"unknown platform '{value}'. Supported: {', '.join(PLATFORMS)}")
        return value

    def credentials(self) -> tuple[str, str]:
        missing = [v for v in (self.username_env, self.password_env) if not os.environ.get(v)]
        if missing:
            raise InventoryError(f"{self.name}: set {' and '.join(missing)} to log in")
        return os.environ[self.username_env], os.environ[self.password_env]

    def enable_password(self) -> str:
        return os.environ.get(self.enable_env) or self.credentials()[1]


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
    raw = yaml.safe_load(path.read_text()) or {}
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
        raise InventoryError(f"{path}: {exc}") from exc


def load_testbed(path: str | Path) -> Testbed:
    """Load a testbed: YAML (``devices: {name: {host, platform}}``) or CSV (name,host,platform).
    In YAML, the devices can also come from ``netbox:``, ``nautobot:``, ``solarwinds:`` or
    ``servicenow:``."""
    path = Path(path)
    if not path.is_file():
        raise InventoryError(f"testbed file not found: {path}")
    try:
        if path.suffix.lower() == ".csv":
            with path.open(newline="") as handle:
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
        return Testbed(skipped=skipped, sources=named, devices={
            name: Device.model_validate({"name": name, **body}) for name, body in found.items()})
    except sources.SourceError as exc:
        raise InventoryError(f"{path}: {exc}") from None
    except (ValueError, TypeError, yaml.YAMLError) as exc:
        raise InventoryError(f"{path}: {exc}") from exc

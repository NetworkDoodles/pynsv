"""The testbed: which devices to talk to. Passwords are never in the file."""
from __future__ import annotations

import csv
import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, field_validator

from .collectors import PLATFORMS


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


class Testbed(BaseModel):
    model_config = ConfigDict(extra="forbid")

    devices: dict[str, Device] = {}


def load_testbed(path: str | Path) -> Testbed:
    """Load a testbed: YAML (``devices: {name: {host, platform}}``) or CSV (name,host,platform)."""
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
        raw = yaml.safe_load(path.read_text()) or {}
        devices = raw.get("devices", {}) if isinstance(raw, dict) else {}
        return Testbed(devices={name: Device.model_validate({"name": name, **(body or {})})
                                for name, body in devices.items()})
    except (ValueError, TypeError, yaml.YAMLError) as exc:
        raise InventoryError(f"{path}: {exc}") from exc

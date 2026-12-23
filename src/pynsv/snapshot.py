"""Learn the state of a testbed, save it, and compare two saves."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from . import __version__, collectors
from .collectors import ParseError
from .inventory import Device, InventoryError, Testbed
from .models import FEATURES, MODELS, FeatureModel
from .transport import CommandNotSupported, Transport, TransportError, TransportFactory


class DeviceSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: str
    features: dict[str, dict[str, Any]] = {}
    errors: dict[str, str] = {}     # feature (or "connect") -> why it couldn't be read
    unsupported: dict[str, str] = {}    # feature -> what the device said; its image lacks it


class Snapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pynsv_version: str = __version__
    created: str = ""
    devices: dict[str, DeviceSnapshot] = {}

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.model_dump_json(indent=2) + "\n")

    @classmethod
    def load(cls, path: str | Path) -> Snapshot:
        return cls.model_validate_json(Path(path).read_text())

    @property
    def error_count(self) -> int:
        return sum(len(d.errors) for d in self.devices.values())


def collect(device: Device, feature: str, transport: Transport) -> FeatureModel:
    """Read one feature from one device over an open transport."""
    found = collectors.get(device.platform, feature)
    return found.parse(transport.send(found.command))


def learn(testbed: Testbed, factory: TransportFactory,
          features: Iterable[str] = FEATURES) -> Snapshot:
    """Read every feature from every device. A failure is recorded, never dropped."""
    features = list(features)
    unknown = [f for f in features if f not in MODELS]
    if unknown:
        raise ValueError(f"unknown feature(s): {', '.join(unknown)}. Known: {', '.join(MODELS)}")
    snapshot = Snapshot(created=datetime.now(UTC).isoformat(timespec="seconds"))
    for name, device in testbed.devices.items():
        entry = DeviceSnapshot(platform=device.platform)
        snapshot.devices[name] = entry
        transport = factory(device)
        try:
            transport.open()
        except (TransportError, InventoryError) as exc:
            entry.errors["connect"] = str(exc)
            continue
        try:
            for feature in features:
                try:
                    entry.features[feature] = collect(device, feature, transport).model_dump(
                        mode="json")
                except CommandNotSupported as exc:
                    entry.unsupported[feature] = str(exc).strip()
                except (TransportError, ParseError, LookupError) as exc:
                    entry.errors[feature] = str(exc)
        finally:
            transport.close()
    return snapshot


@dataclass(frozen=True)
class Change:
    device: str
    feature: str
    path: tuple[str, ...]
    kind: Literal["added", "removed", "changed"]
    before: Any = None
    after: Any = None

    def __str__(self) -> str:
        where = " / ".join(self.path)
        head = f"{self.device}  {self.feature}".rstrip()
        if self.kind == "added":
            return f"{head}  + {where}".rstrip()
        if self.kind == "removed":
            return f"{head}  - {where}".rstrip()
        return f"{head}  ~ {where}: {self.before!r} -> {self.after!r}"


def _walk(before: Any, after: Any, path: tuple[str, ...], volatile: frozenset[str],
          found: list[tuple[tuple[str, ...], str, Any, Any]]) -> None:
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(before.keys() | after.keys()):
            if key in volatile:
                continue
            here = (*path, key)
            if key not in before:
                found.append((here, "added", None, after[key]))
            elif key not in after:
                found.append((here, "removed", before[key], None))
            else:
                _walk(before[key], after[key], here, volatile, found)
    elif before != after:
        found.append((path, "changed", before, after))


def diff(before: Snapshot, after: Snapshot, include_volatile: bool = False) -> list[Change]:
    """What differs between two snapshots. Counters are left out unless asked for."""
    changes: list[Change] = []
    for name in sorted(before.devices.keys() | after.devices.keys()):
        old, new = before.devices.get(name), after.devices.get(name)
        if old is None or new is None:
            changes.append(Change(name, "", (), "added" if old is None else "removed"))
            continue
        for feature in sorted(old.features.keys() | new.features.keys()):
            if feature not in old.features or feature not in new.features:
                # Not read on one side. Say so; an unread feature is not an empty one.
                kind = "added" if feature not in old.features else "removed"
                changes.append(Change(name, feature, ("(not collected on one side)",), kind))
                continue
            model = MODELS.get(feature)
            volatile = frozenset() if include_volatile or model is None else model.volatile
            found: list[tuple[tuple[str, ...], str, Any, Any]] = []
            _walk(old.features[feature], new.features[feature], (), volatile, found)
            changes.extend(Change(name, feature, p, k, b, a)  # type: ignore[arg-type]
                           for p, k, b, a in found)
    return changes


def render(changes: list[Change]) -> str:
    if not changes:
        return "No changes."
    lines = [str(c) for c in changes]
    lines.append(f"\n{len(changes)} change{'s' if len(changes) != 1 else ''}.")
    return "\n".join(lines)

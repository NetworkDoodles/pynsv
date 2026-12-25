"""Learn the state of a testbed, save it, and compare two saves."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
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
    # Extra show commands, parsed by Genie: command -> its dict, and the keys in it
    # that Genie marks as changing on a healthy device.
    commands: dict[str, dict[str, Any]] = {}
    volatile: dict[str, list[str]] = {}


class Snapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pynsv_version: str = __version__
    created: str = ""
    # feature -> the version of its model when the snapshot was taken. A snapshot that
    # doesn't say was saved before models were numbered, when every one was version 1.
    models: dict[str, int] = {}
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
    return found.run(transport.send)


def _learn_command(device: Device, command: str, transport: Transport,
                   entry: DeviceSnapshot) -> None:
    from . import genie
    try:
        parsed = genie.run(device, command, transport)
        # Through JSON so the keys are what a saved snapshot will hold (all strings).
        entry.commands[command] = json.loads(json.dumps(parsed, default=str))
        entry.volatile[command] = genie.volatile(device.platform, command)
    except genie.GenieEmpty:
        # Nothing to report (no neighbours, feature idle) reads as an empty table.
        entry.commands[command] = {}
        entry.volatile[command] = genie.volatile(device.platform, command)
    except (genie.NoGenieParser, CommandNotSupported) as exc:
        entry.unsupported[command] = str(exc).strip()
    except (genie.GenieError, genie.GenieNeedsCore, genie.GenieNeedsDevice,
            TransportError) as exc:
        entry.errors[command] = str(exc)


def learn(testbed: Testbed, factory: TransportFactory, features: Iterable[str] = FEATURES,
          commands: Iterable[str] = ()) -> Snapshot:
    """Read every feature from every device. A failure is recorded, never dropped.

    ``commands`` are extra show commands to parse with Genie (needs the ``genie`` extra).
    """
    features = list(features)
    commands = [" ".join(c.split()) for c in commands]
    if commands:
        from . import genie
        if not genie.available():
            raise ValueError('extra commands need the Genie parsers: pip install "pynsv[genie]"')
    unknown = [f for f in features if f not in MODELS]
    if unknown:
        raise ValueError(f"unknown feature(s): {', '.join(unknown)}. Known: {', '.join(MODELS)}")
    snapshot = Snapshot(created=datetime.now(UTC).isoformat(timespec="seconds"),
                        models={f: MODELS[f].schema_version for f in features})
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
            for command in commands:
                _learn_command(device, command, transport, entry)
        finally:
            transport.close()
    return snapshot


# Stands in for a feature's rows when two snapshots hold different versions of its model.
MODEL_CHANGED = "(model changed between the two snapshots: take a new baseline)"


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


def _skipped(key: str, volatile: frozenset[str]) -> bool:
    if key in volatile:
        return True
    # Genie writes some of its volatile keys as patterns: '(Tunnel.*)'.
    return any(v.startswith("(") and re.fullmatch(v, key) for v in volatile)


def _walk(before: Any, after: Any, path: tuple[str, ...], volatile: frozenset[str],
          found: list[tuple[tuple[str, ...], str, Any, Any]],
          alike: Mapping[str, frozenset[str]] | None = None) -> None:
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(before.keys() | after.keys()):
            if _skipped(key, volatile):
                continue
            here = (*path, key)
            if key not in before:
                found.append((here, "added", None, after[key]))
            elif key not in after:
                found.append((here, "removed", before[key], None))
            else:
                _walk(before[key], after[key], here, volatile, found, alike)
    elif before != after:
        same = alike.get(path[-1]) if alike and path else None
        if same and isinstance(before, str) and before in same and after in same:
            return      # two names for one condition, such as a BGP session that is down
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
            volatile: frozenset[str] = frozenset()
            alike: Mapping[str, frozenset[str]] | None = None
            if model is not None and not include_volatile:
                volatile, alike = model.volatile, model.alike
            found: list[tuple[tuple[str, ...], str, Any, Any]] = []
            _walk(old.features[feature], new.features[feature], (), volatile, found, alike)
            versions = (before.models.get(feature, 1), after.models.get(feature, 1))
            if found and versions[0] != versions[1]:
                # The model changed shape between the two, so the rows differ whether
                # or not anything changed on the network. Say that, once.
                changes.append(Change(name, feature, (MODEL_CHANGED,), "changed", *versions))
                continue
            changes.extend(Change(name, feature, p, k, b, a)  # type: ignore[arg-type]
                           for p, k, b, a in found)
        for command in sorted(old.commands.keys() | new.commands.keys()):
            if command not in old.commands or command not in new.commands:
                kind = "added" if command not in old.commands else "removed"
                changes.append(Change(name, command, ("(not collected on one side)",), kind))
                continue
            skip = frozenset() if include_volatile else frozenset(
                old.volatile.get(command, [])) | frozenset(new.volatile.get(command, []))
            found = []
            _walk(old.commands[command], new.commands[command], (), skip, found)
            changes.extend(Change(name, command, p, k, b, a)  # type: ignore[arg-type]
                           for p, k, b, a in found)
    return changes


def render(changes: list[Change]) -> str:
    if not changes:
        return "No changes."
    lines = [str(c) for c in changes]
    lines.append(f"\n{len(changes)} change{'s' if len(changes) != 1 else ''}.")
    return "\n".join(lines)

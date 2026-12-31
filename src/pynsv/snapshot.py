"""Learn the state of a testbed, save it, and compare two saves."""
from __future__ import annotations

import contextlib
import json
import logging
import re
from collections.abc import Callable, Collection, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from . import __version__, collectors
from .collectors import ParseError
from .inventory import Device, InventoryError, Testbed
from .logins import LoginError
from .models import FEATURES, MODELS, FeatureModel
from .models.base import is_count
from .redact import Redactor
from .transport import CommandNotSupported, Transport, TransportError, TransportFactory

log = logging.getLogger(__name__)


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
        Path(path).write_text(self.model_dump_json(indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> Snapshot:
        return cls.model_validate_json(Path(path).read_text(encoding="utf-8"))

    @property
    def error_count(self) -> int:
        return sum(len(d.errors) for d in self.devices.values())


def collect(device: Device, feature: str, transport: Transport) -> FeatureModel:
    """Read one feature from one device over an open transport."""
    found = collectors.get(device.platform, feature)
    return found.run(transport.send)


def _unexpected(exc: Exception) -> str:
    """What to record for a failure nobody planned for. The debug log has the rest."""
    log.debug("unexpected error while reading a device", exc_info=exc)
    return f"unexpected {type(exc).__name__}: {exc}"


def _learn_command(device: Device, command: str, transport: Transport,
                   entry: DeviceSnapshot, said: Callable[[str], str]) -> None:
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
        entry.unsupported[command] = said(str(exc).strip())
    except (genie.GenieError, genie.GenieNeedsCore, genie.GenieNeedsDevice,
            TransportError) as exc:
        entry.errors[command] = said(str(exc))
    except Exception as exc:        # a parser tripping over output it wasn't written for
        entry.errors[command] = said(_unexpected(exc))


def _learn_device(device: Device, factory: TransportFactory, features: list[str],
                  commands: list[str], said: Callable[[str], str]) -> DeviceSnapshot:
    """Everything asked for from one device. Whatever goes wrong is recorded, not raised."""
    entry = DeviceSnapshot(platform=device.platform)
    try:
        transport = factory(device)
        transport.open()
    except (TransportError, InventoryError, LoginError) as exc:
        entry.errors["connect"] = said(str(exc))
        return entry
    except Exception as exc:        # one device must not take the others down with it
        entry.errors["connect"] = said(_unexpected(exc))
        return entry
    try:
        for feature in features:
            try:
                entry.features[feature] = collect(device, feature, transport).model_dump(
                    mode="json")
            except CommandNotSupported as exc:
                entry.unsupported[feature] = said(str(exc).strip())
            except (TransportError, ParseError) as exc:
                entry.errors[feature] = said(str(exc))
            except LookupError as exc:
                if type(exc) is LookupError:        # nobody has written that collector yet
                    entry.unsupported[feature] = said(str(exc))
                else:
                    entry.errors[feature] = said(_unexpected(exc))
            except Exception as exc:
                entry.errors[feature] = said(_unexpected(exc))
        for command in commands:
            _learn_command(device, command, transport, entry, said)
    finally:
        with contextlib.suppress(Exception):
            transport.close()
    return entry


def learn(testbed: Testbed, factory: TransportFactory,
          features: Iterable[str] | Mapping[str, Collection[str]] = FEATURES,
          commands: Iterable[str] = (), workers: int = 1,
          done: Callable[[str, DeviceSnapshot], None] | None = None) -> Snapshot:
    """Read every feature from every device. A failure is recorded, never dropped.

    ``features`` can also say which ones to read from each device, by its name.
    ``commands`` are extra show commands to parse with Genie (needs the ``genie`` extra).
    ``workers`` is how many devices to read at once; ``factory`` is then called from
    several threads. The snapshot is the same however many there are. ``done`` is called for
    each device that has been read, from one of those threads.
    """
    if isinstance(features, Mapping):
        wanted = {name: list(features.get(name, ())) for name in testbed.devices}
        features = list(dict.fromkeys(f for mine in wanted.values() for f in mine))
    else:
        features = list(features)
        wanted = dict.fromkeys(testbed.devices, features)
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
    # An SSH library's error can quote the login, and a snapshot is a file people pass on.
    redact = Redactor()
    redact.watch(testbed)

    def read(name: str) -> DeviceSnapshot:
        entry = _learn_device(testbed.devices[name], factory, wanted[name], commands, redact)
        if done:
            done(name, entry)
        return entry

    workers = max(1, min(workers, len(wanted)))
    if workers == 1:
        entries = [read(name) for name in wanted]
    else:
        with ThreadPoolExecutor(workers, thread_name_prefix="pynsv-learn") as pool:
            entries = list(pool.map(read, wanted))
    snapshot.devices = dict(zip(testbed.devices, entries, strict=True))
    return snapshot


# Stands in for a feature's rows when two snapshots hold different versions of its model.
MODEL_CHANGED = "(model changed between the two snapshots: take a new baseline)"


@dataclass(frozen=True)
class Change:
    device: str
    feature: str
    path: tuple[str, ...]
    kind: Literal["added", "removed", "changed", "rose"]
    before: Any = None
    after: Any = None

    def __str__(self) -> str:
        where = " / ".join(self.path)
        head = f"{self.device}  {self.feature}".rstrip()
        if self.kind == "added":
            return f"{head}  + {where}".rstrip()
        if self.kind == "removed":
            return f"{head}  - {where}".rstrip()
        mark = "^" if self.kind == "rose" else "~"
        return f"{head}  {mark} {where}: {self.before!r} -> {self.after!r}"


def _skipped(key: str, volatile: frozenset[str]) -> bool:
    if key in volatile:
        return True
    # Genie writes some of its volatile keys as patterns: '(Tunnel.*)'.
    return any(v.startswith("(") and re.fullmatch(v, key) for v in volatile)


@dataclass
class _Rules:
    """What a diff leaves out of one table, and what it found it had left out."""

    volatile: frozenset[str] = frozenset()
    rising: frozenset[str] = frozenset()
    alike: Mapping[str, frozenset[str]] = field(default_factory=dict)
    later: frozenset[str] = frozenset()
    everything: bool = False                            # asked for the volatile fields too
    left_out: set[str] = field(default_factory=set)     # fields that differed and were left out


def _walk(before: Any, after: Any, path: tuple[str, ...], rules: _Rules,
          found: list[tuple[tuple[str, ...], str, Any, Any]]) -> None:
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(before.keys() | after.keys()):
            here = (*path, key)
            old, new = before.get(key), after.get(key)
            if key in rules.rising and is_count(old) and is_count(new) and new > old:
                found.append((here, "rose", old, new))      # an error counter: never left out
            elif not rules.everything and (key in rules.rising or _skipped(key, rules.volatile)):
                if old != new:
                    rules.left_out.add(key)
            elif key in rules.later and (old is None or new is None):
                continue        # not read on one side
            elif key not in before:
                found.append((here, "added", None, new))
            elif key not in after:
                found.append((here, "removed", old, None))
            else:
                _walk(old, new, here, rules, found)
    elif before != after:
        same = rules.alike.get(path[-1]) if path and not rules.everything else None
        if same and isinstance(before, str) and before in same and after in same:
            rules.left_out.add(path[-1])
            return      # two names for one condition, such as a BGP session that is down
        found.append((path, "changed", before, after))


def diff(before: Snapshot, after: Snapshot, include_volatile: bool = False,
         left_out: dict[str, set[str]] | None = None) -> list[Change]:
    """What differs between two snapshots.

    An error counter that went up is always listed. What else moves on a healthy network
    is left out unless asked for. ``left_out``, when given, is filled with the fields that
    differed and were left out, by feature.
    """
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
            rules = _Rules(everything=include_volatile)
            if model is not None:
                rules = _Rules(model.volatile, model.rising, model.alike, model.later,
                               include_volatile)
            found: list[tuple[tuple[str, ...], str, Any, Any]] = []
            _walk(old.features[feature], new.features[feature], (), rules, found)
            versions = (before.models.get(feature, 1), after.models.get(feature, 1))
            if found and versions[0] != versions[1]:
                # The model changed shape between the two, so the rows differ whether
                # or not anything changed on the network. Say that, once.
                changes.append(Change(name, feature, (MODEL_CHANGED,), "changed", *versions))
                continue
            if left_out is not None and rules.left_out:
                left_out.setdefault(feature, set()).update(rules.left_out)
            changes.extend(Change(name, feature, p, k, b, a)  # type: ignore[arg-type]
                           for p, k, b, a in found)
        for command in sorted(old.commands.keys() | new.commands.keys()):
            if command not in old.commands or command not in new.commands:
                kind = "added" if command not in old.commands else "removed"
                changes.append(Change(name, command, ("(not collected on one side)",), kind))
                continue
            skip = frozenset(old.volatile.get(command, [])) | frozenset(
                new.volatile.get(command, []))
            found = []
            _walk(old.commands[command], new.commands[command], (),
                  _Rules(volatile=skip, everything=include_volatile), found)
            changes.extend(Change(name, command, p, k, b, a)  # type: ignore[arg-type]
                           for p, k, b, a in found)
    return changes


def render(changes: list[Change]) -> str:
    if not changes:
        return "No changes."
    lines = [str(c) for c in changes]
    lines.append(f"\n{len(changes)} change{'s' if len(changes) != 1 else ''}.")
    return "\n".join(lines)

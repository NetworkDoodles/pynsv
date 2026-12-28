"""Compare two snapshots, and keep account of what couldn't be compared.

``diff`` answers what differs. A check has to answer more than that: a device that
didn't reply, or a table only one snapshot holds, must never pass for "nothing
changed". The command line, its reports and the MCP server all take their verdict
from here.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from .models import MODELS
from .snapshot import MODEL_CHANGED, Change, DeviceSnapshot, Snapshot, diff

Verdict = Literal["changed", "unchanged", "incomplete"]


@dataclass(frozen=True)
class Side:
    """Where one half of a comparison came from."""

    name: str
    created: str = ""       # when it was read, ISO 8601
    live: bool = False      # read from the devices for this comparison, not from a file

    @property
    def where(self) -> str:
        return "now" if self.live else f"in {self.name}"


@dataclass
class Table:
    """One feature, or one extra command, of one device: how its two sides compare.

    ``before`` and ``after`` are ``read``, or say what happened instead: ``absent`` (no
    such device on that side), ``unreachable``, ``read_error``, ``not_supported`` or
    ``not_collected``. An empty ``name`` stands for the whole device.
    """

    device: str
    name: str = ""
    before: str = "read"
    after: str = "read"
    detail: str = ""                    # what the device or a library said about it
    model_changed: bool = False         # read on both sides, by two versions of its model
    changes: list[Change] = field(default_factory=list)

    @property
    def compared(self) -> bool:
        return self.before == self.after == "read" and not self.model_changed

    @property
    def gap(self) -> bool:
        """Whether the check missed something. A feature the device has never had is no gap."""
        return not self.compared and not self.before == self.after == "not_supported"


@dataclass
class Comparison:
    before: Side
    after: Side
    tables: list[Table] = field(default_factory=list)
    left_out: dict[str, set[str]] = field(default_factory=dict)     # differed, but not listed

    @property
    def changes(self) -> list[Change]:
        return [change for table in self.tables for change in table.changes]

    @property
    def gaps(self) -> list[Table]:
        return [table for table in self.tables if table.gap]

    @property
    def compared(self) -> int:
        """How many tables were read on both sides, so really compared."""
        return sum(table.compared for table in self.tables)

    @property
    def complete(self) -> bool:
        return not self.gaps and self.compared > 0

    @property
    def verdict(self) -> Verdict:
        """changed, unchanged, or incomplete: nothing differs but not everything was compared."""
        if self.changes:
            return "changed"
        return "unchanged" if self.complete else "incomplete"


def status(entry: DeviceSnapshot, name: str,
           kinds: Mapping[str, str] | None = None) -> tuple[str, str]:
    """How one table of a device stands in a snapshot, and what was said if it isn't there.

    A snapshot keeps a failure as text only. ``kinds`` gives the kind of each one, for a
    caller that has just read the device and knows.
    """
    kinds = kinds or {}
    if name in entry.features or name in entry.commands:
        return "read", ""
    if "connect" in entry.errors:
        return kinds.get("connect", "unreachable"), entry.errors["connect"]
    if name in entry.unsupported:
        return "not_supported", entry.unsupported[name]
    if name in entry.errors:
        return kinds.get(name, "read_error"), entry.errors[name]
    return "not_collected", ""


def tried(entry: DeviceSnapshot) -> tuple[set[str], set[str]]:
    """The features and the extra commands a snapshot tried to read, whether or not it could."""
    names = {*entry.features, *entry.commands, *entry.unsupported, *entry.errors} - {"connect"}
    features = {name for name in names if name in MODELS}
    return features, names - features


def held(baseline: Snapshot) -> tuple[set[str], set[str]]:
    """The features and the extra commands a baseline has for any of its devices."""
    features, commands = set(baseline.models), set()
    for entry in baseline.devices.values():
        held, extra = tried(entry)
        features |= held
        commands |= extra
    return features, commands


def compare(before: Snapshot, after: Snapshot, *, devices: Iterable[str] | None = None,
            features: Iterable[str] | None = None, commands: bool = True,
            baseline: bool = False, include_volatile: bool = False,
            kinds: Mapping[str, Mapping[str, str]] | None = None,
            names: tuple[str, str] = ("the first snapshot", "the second snapshot"),
            live: bool = False) -> Comparison:
    """Every table of every device, as compared.

    ``diff`` only ever gets tables that were read on both sides, so a device that didn't
    answer can't show up as a list of removed neighbours. ``devices`` and ``features``
    narrow the comparison. With ``baseline``, what gets compared is what the first
    snapshot holds; otherwise what either of them holds. ``names`` and ``live`` say where
    the two came from, for a report.
    """
    wanted = sorted(before.devices.keys() | after.devices.keys() if devices is None else devices)
    asked = None if features is None else set(features)
    left, right = Snapshot(models=before.models), Snapshot(models=after.models)
    found = Comparison(Side(names[0], before.created), Side(names[1], after.created, live))
    tables = found.tables
    for device in wanted:
        old, new = before.devices.get(device), after.devices.get(device)
        if old is None or new is None:
            tables.append(Table(device, before="read" if old else "absent",
                                after="read" if new else "absent"))
            continue
        known = (kinds or {}).get(device)
        if "connect" in old.errors or "connect" in new.errors:
            # The whole device is missing on one side: say it once, not once per table.
            was = status(old, "") if "connect" in old.errors else ("read", "")
            now = status(new, "", known) if "connect" in new.errors else ("read", "")
            tables.append(Table(device, before=was[0], after=now[0], detail=now[1] or was[1]))
            continue
        held, extra = tried(old)
        if not baseline:
            also, more = tried(new)
            held, extra = held | also, extra | more
        left.devices[device] = DeviceSnapshot(platform=old.platform)
        right.devices[device] = DeviceSnapshot(platform=new.platform)
        for name in (*sorted(held if asked is None else asked),
                     *(sorted(extra) if commands else ())):
            was, now = status(old, name), status(new, name, known)
            tables.append(Table(device, name, was[0], now[0], now[1] or was[1]))
            if was[0] == now[0] == "read":
                for source, target in ((old, left.devices[device]), (new, right.devices[device])):
                    if name in MODELS:
                        target.features[name] = source.features[name]
                    else:
                        target.commands[name] = source.commands[name]
                        target.volatile[name] = source.volatile.get(name, [])
    at = {(table.device, table.name): table for table in tables}
    for change in diff(left, right, include_volatile, found.left_out):
        table = at[change.device, change.feature]
        if change.path == (MODEL_CHANGED,):
            # The model changed shape between the two, so its rows say nothing about the
            # network. That is a table that wasn't compared, not a change.
            table.model_changed = True
            table.detail = (f"the {change.feature} model was version {change.before} before "
                            f"and is version {change.after} after: take a new baseline")
        else:
            table.changes.append(change)
    return found


def as_row(change: Change) -> dict[str, Any]:
    """One change as plain data. A path is (table, record key, field...), split up here."""
    found: dict[str, Any] = {"device": change.device, "feature": change.feature,
                             "kind": change.kind}
    if len(change.path) > 1:
        found["key"] = change.path[1]
    if len(change.path) > 2:
        found["field"] = ".".join(change.path[2:])
    if change.kind != "added":
        found["before"] = change.before
    if change.kind != "removed":
        found["after"] = change.after
    return found

"""Make checks on a snapshot, and keep account of the ones that couldn't be made.

A check passes only on what was read. A device that didn't answer, or a table that is
missing, leaves it open, and an empty table fails it unless it says that none will do.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from .._words import either
from ..compare import Side, status
from ..firewall import Firewall
from ..models import MODELS
from ..paths import Known, Network
from ..snapshot import DeviceSnapshot, Snapshot
from . import flows, paths
from .reader import Check, CheckError, Named, Rows
from .tables import TABLES, called, in_a_vrf, listed, rows_of
from .values import Want

Outcome = Literal["passed", "failed", "not_checked", "skipped"]
Verdict = Literal["passed", "failed", "incomplete"]
_LIVE = "ANTA's tests ask the device itself, and this is a snapshot: use --testbed"


@dataclass(frozen=True)
class Result:
    """One check on one device.

    ``not_checked`` means that what it needs wasn't read. ``skipped`` means that the device
    doesn't have the feature, and that the check would have been fine with an empty table.
    """

    check: Check
    device: str
    outcome: Outcome
    why: tuple[str, ...] = ()


@dataclass
class Checked:
    """A list of checks, and how each went on every device it is for."""

    side: Side
    checks: list[Check] = field(default_factory=list)
    results: list[Result] = field(default_factory=list)

    @property
    def files(self) -> list[str]:
        return list(dict.fromkeys(check.file for check in self.checks))

    def having(self, outcome: Outcome) -> list[Result]:
        return [result for result in self.results if result.outcome == outcome]

    @property
    def verdict(self) -> Verdict:
        if self.having("failed"):
            return "failed"
        return "incomplete" if self.having("not_checked") or not self.results else "passed"


def plan(checks: Iterable[Check], devices: Mapping[str, str], where: str) -> dict[str, list[Check]]:
    """The checks for each device, by its name. ``devices`` says which platform each one is.

    A check that is for no device at all would never be made, and look fine for ever.
    """
    found: dict[str, list[Check]] = {}
    mistakes = []
    for check in checks:
        if check.flows:         # it is about a file
            continue
        mine = [name for name, platform in devices.items() if check.is_for(name, platform)]
        unknown = [str(want) for want in check.asked_for if not any(map(want.holds, devices))]
        if unknown:
            mistakes.append(f"{check.at}: no device in {where} is called {either(unknown)}")
        elif not mine:
            mistakes.append(f"{check.at}: '{check.name}' is for no "
                            f"{'Arista EOS ' if check.anta else ''}device in {where}")
        for name in mine:
            found.setdefault(name, []).append(check)
    if mistakes:
        raise CheckError(mistakes)
    return {name: found[name] for name in devices if name in found}


def needs(planned: Mapping[str, Iterable[Check]], devices: Iterable[str]) -> dict[str, set[str]]:
    """The features to read for the planned checks, by device. A path can go over any device, so
    that needs all of them."""
    follow = any(check.paths for mine in planned.values() for check in mine)
    found = {device: {rows.feature for check in planned.get(device, ()) for rows in check.tables}
             | (paths.FEATURES if follow else set()) for device in devices}
    return {device: features for device, features in found.items() if features}


def make(planned: Mapping[str, Iterable[Check]], snapshot: Snapshot,
         before: Snapshot | None = None) -> list[Result]:
    """Make the checks that are planned for each device.

    ``before`` is an older snapshot, if there is one. If a device doesn't answer, that still says
    which addresses it had, so a path can be followed up to it.
    """
    @cache
    def network() -> Network | _Unread:
        other = None
        if before:
            with suppress(ValueError):      # it may well have no routes
                other = Known(before)
        try:
            return Network(Known(snapshot), other)
        except ValueError as exc:
            return _Unread("read_error", " ".join(str(exc).split()))

    results = []
    for device, mine in planned.items():
        tables = _Tables(device, snapshot.devices[device], snapshot.models)
        results += [_check(check, tables, network) for check in mine]
    return results


def run(checks: Iterable[Check], snapshot: Snapshot, where: str = "the snapshot") -> list[Result]:
    """Make every check on every device of a snapshot it is for, and those on saved configs."""
    checks = list(checks)
    devices = {name: entry.platform for name, entry in snapshot.devices.items()}
    return [*make(plan(checks, devices, where), snapshot), *on_configs(checks)]


def configs(checks: Iterable[Check]) -> list[Path]:
    """The saved configs that some of the checks are about."""
    return list(dict.fromkeys(check.flows.path(check.file) for check in checks if check.flows))


def on_configs(checks: Iterable[Check]) -> list[Result]:
    """Make the checks that are about a saved config. The firewall's name stands for a device.

    Raises ``CheckError`` for a config that can't be read, and for a connection that names what
    isn't in it: a check that can't ever be made is a mistake.
    """
    read: dict[Path, Firewall | ValueError] = {}
    results: list[Result] = []
    mistakes: list[str] = []
    for check in checks:
        if not check.flows:
            continue
        file, path = Path(check.file).name, check.flows.path(check.file)
        if path not in read:
            try:
                read[path] = flows.read_firewall(path)
            except ValueError as exc:
                read[path] = exc
        firewall = read[path]
        if isinstance(firewall, ValueError):
            mistakes.append(f"{file}, line {check.flows.line}: {firewall}")
            continue
        wrong: list[str] = []
        doubts: list[str] = []
        for asked in check.flows.asked:
            try:
                bad, doubt = flows.judge(asked, firewall)
            except ValueError as exc:
                mistakes.append(f"{file}, line {asked.line}: {exc}")
                continue
            wrong += [bad] if bad else []
            doubts += [doubt] if doubt else []
        results.append(Result(check, firewall.name or path.name,
                              "failed" if wrong else "not_checked" if doubts else "passed",
                              (*wrong, *doubts)))
    if mistakes:
        raise CheckError(mistakes)
    return results


class _Unread(Exception):
    def __init__(self, state: str, said: str):
        super().__init__(said)
        self.state = state


class _Tables:
    """One device's tables, each turned into its model the first time a check needs it."""

    def __init__(self, device: str, entry: DeviceSnapshot, versions: Mapping[str, int]):
        self.device, self.entry, self.versions = device, entry, versions
        self.read: dict[str, list[Any]] = {}

    def __getitem__(self, feature: str) -> list[Any]:
        if feature not in self.read:
            self.read[feature] = self._rows(feature)
        return self.read[feature]

    def need(self, feature: str) -> None:
        """Raise if a table wasn't read."""
        state, detail = status(self.entry, feature)
        detail = " ".join(detail.split()).removeprefix(f"{self.device}: ")
        if state != "read":
            said = {"not_supported": f"{feature} is not supported",
                    "not_collected": f"{feature} is not in the snapshot"}.get(state, "not read")
            raise _Unread(state, f"{said}: {detail}" if detail else said)

    def _rows(self, feature: str) -> list[Any]:
        self.need(feature)
        model, version = MODELS[feature], self.versions.get(feature, 1)
        stale = (f"the snapshot holds version {version} of the {feature} model, and checks need "
                 f"version {model.schema_version}: take a new one")
        if version != model.schema_version:
            raise _Unread("read_error", stale)
        try:
            table = model.model_validate(self.entry.features[feature])
        except ValidationError as exc:
            raise _Unread("read_error", f"the {feature} in the snapshot can't be read: "
                                        f"{exc.errors()[0]['msg']}") from None
        return list(getattr(table, rows_of(feature)[0]).values())


def _check(check: Check, tables: _Tables, network: Callable[[], Network | _Unread]) -> Result:
    if check.anta:
        return Result(check, tables.device, "not_checked", (_LIVE,))
    outcomes: list[Outcome] = []
    why: list[str] = []
    for part in (*check.tables, *((check.paths,) if check.paths else ())):
        try:
            if isinstance(part, Rows):
                table = tables[part.feature]
                _look(part, table)
                outcome, said = judge(part, table)
            else:
                outcome, said = _follow(part, tables, network)
        except _Unread as exc:
            # A device without the feature has none of it, which some checks are fine with.
            fine = exc.state == "not_supported" and (
                judge(part, [])[0] == "passed" if isinstance(part, Rows) else part.all_lost)
            outcome, said = "skipped" if fine else "not_checked", [str(exc)]
        outcomes.append(outcome)
        why += said
    order: tuple[Outcome, ...] = ("failed", "not_checked", "passed", "skipped")
    return Result(check, tables.device, min(outcomes, key=order.index),
                  tuple(dict.fromkeys(why)))


def _follow(wanted: paths.Paths, tables: _Tables,
            network: Callable[[], Network | _Unread]) -> tuple[Outcome, list[str]]:
    tables.need("routes")
    there = network()
    if isinstance(there, _Unread):
        raise there
    wrong, doubts = paths.judge(wanted, tables.device, there)
    return "failed" if wrong else "not_checked" if doubts else "passed", [*wrong, *doubts]


def _look(rows: Rows, table: list[Any]) -> None:
    """Raise if a check goes by a field that nobody read."""
    used = {name for name, _ in (*rows.where, *rows.every)}
    used |= {name for named in rows.named for name, _ in named.expect or ()}
    for name in sorted(used & MODELS[rows.feature].later):
        if any(getattr(row, name) is None for row in table):
            raise _Unread("not_collected", f"{name} is not in the snapshot")


def judge(rows: Rows, table: list[Any]) -> tuple[Outcome, list[str]]:
    """Whether a table is what it must be, and what is wrong with it."""
    noun, narrowed = TABLES[rows.feature], _narrowed(rows.where)
    chosen = [row for row in table
              if all(want.holds(getattr(row, name)) for name, want in rows.where)]
    wrong: list[str] = []
    if rows.count is not None and not rows.count.holds(len(chosen)):
        wrong.append(f"{noun.count(len(chosen))}{narrowed}, {rows.count.but(len(chosen))}")
    # A slip in ``where`` must not make it easy to have none of something.
    absent = rows.where and all(named.expect is None for named in rows.named)
    if rows.count is None and (rows.every or absent) and not chosen:
        wrong.append(f"{noun.count(0)}{narrowed}")

    # A loopback has no error counters, so it can't have errors. But if nothing has any,
    # nobody has looked.
    optional = MODELS[rows.feature].rising | MODELS[rows.feature].partial
    unseen = {name for name, _ in rows.every} if chosen else set()
    for row in chosen:
        for name, want in rows.every:
            value = getattr(row, name)
            if value is None and name in optional and not want.holds(None):
                continue
            unseen.discard(name)
            wrong += [f"{called(rows.feature, row)}: {said}" for said in want.wrong(name, value)]

    index: dict[str, dict[Any, list[Any]]] = {}
    for named in rows.named:
        wrong += _judge_named(rows, named, _find(named, chosen, index), narrowed)
    if wrong:
        return "failed", wrong
    if unseen:
        return "not_checked", [f"no {noun.noun}{narrowed} has {either(sorted(unseen))}"]
    return "passed", []


def _judge_named(rows: Rows, named: Named, found: list[Any], narrowed: str) -> list[str]:
    elsewhere: list[str] = []
    if found and in_a_vrf(found[0]) and "vrf" not in dict(rows.where):
        # An address or a prefix alone means the one in the default VRF, as on a command line.
        elsewhere = sorted({row.vrf for row in found} - {"default"})
        found = [row for row in found if row.vrf == "default"]
    if named.expect is None:
        return [f"{called(rows.feature, row)} is there, and must not be" for row in found]
    if not found:
        there = (f" in the default VRF, but there is one in VRF {either(elsewhere, 'and')}"
                 if elsewhere else "")
        return [f"no {TABLES[rows.feature].noun} {named.written}{narrowed}{there}"]
    return [f"{called(rows.feature, row)}: {said}" for row in found
            for name, want in named.expect for said in want.wrong(name, getattr(row, name))]


def _find(named: Named, chosen: list[Any], index: dict[str, dict[Any, list[Any]]]) -> list[Any]:
    """The rows a name is for. A full routing table is gone through once, not once a name."""
    want = named.name
    if isinstance(want.value, re.Pattern):
        return [row for row in chosen if want.holds(getattr(row, named.field))]
    if named.field not in index:
        at = index[named.field] = {}
        for row in chosen:
            value = getattr(row, named.field)
            if value is not None:
                at.setdefault(want.kind.seen(value), []).append(row)
    return index[named.field].get(want.value, [])


def _narrowed(where: tuple[tuple[str, Want], ...]) -> str:
    return f" with {listed(where)}" if where else ""

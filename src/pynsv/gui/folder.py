"""The folder the GUI is about: the testbed, the checks, the baseline and the snapshots in it.

They are the same files the commands use, so the two can be mixed.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from .. import checks
from ..checks import Check, Checked, CheckError, Result
from ..compare import Comparison, Side, compare
from ..firewall import Firewall, read_config
from ..inventory import Testbed, load_testbed, named_sources
from ..paths import Known, changes
from ..snapshot import Snapshot
from ..sources import Source

TESTBEDS = ("testbed.yaml", "testbed.yml", "testbed.csv")
CHECKS = ("checks.yaml", "checks.yml", "checks")
BASELINE = "baseline.json"
SNAPSHOTS = "snapshots"             # the folder in it that new ones go to
FIREWALLS = "firewalls"             # the folder in it for the saved configs of firewalls
ANTA = ".anta"                      # next to a snapshot: how ANTA's tests went at that time
MAX_CONFIG = 20_000_000             # bytes
_CREATED = re.compile(r'"created":\s*"([^"]*)"')

# A file as it is now: its path, when it was written and its size. A changed one is read again.
_Key = tuple[str, int, int]


class Problem(Exception):
    """Something to tell the person at the screen, in a sentence."""


@dataclass(frozen=True)
class Saved:
    """A snapshot in a file, by what the first lines of it say."""

    name: str           # its path in the folder, always with /
    path: Path
    created: str
    key: _Key

    @property
    def at(self) -> datetime:
        """When it was taken, to put them in order."""
        try:
            at = datetime.fromisoformat(self.created)
        except ValueError:
            at = datetime.fromtimestamp(self.key[1] / 1e9, UTC)
        return at if at.tzinfo else at.replace(tzinfo=UTC)

    @property
    def size(self) -> int:
        return self.key[2]


def _key(path: Path) -> _Key:
    about = path.stat()
    return str(path), about.st_mtime_ns, about.st_size


# What takes a while on a large network is worked out once for a file as it is.


@lru_cache(maxsize=6)
def _load(key: _Key) -> Snapshot:
    return Snapshot.load(key[0])


@lru_cache(maxsize=6)
def _known(key: _Key) -> Known:
    return Known(_load(key), Path(key[0]).name)


@lru_cache(maxsize=4)
def _compared(before: _Key, after: _Key, names: tuple[str, str], baseline: bool) -> Comparison:
    return compare(_load(before), _load(after), baseline=baseline, names=names)


@lru_cache(maxsize=4)
def _paths(before: _Key, after: _Key) -> changes.Compared:
    return changes.compare(_known(before), _known(after))


@lru_cache(maxsize=16)
def _firewall(key: _Key) -> Firewall | None:
    """None if it isn't the config of a firewall."""
    try:
        return read_config(Path(key[0]).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


@lru_cache(maxsize=8)
def _checked(files: tuple[_Key, ...], configs: tuple[_Key, ...], now: _Key,
             before: _Key | None, name: str, anta: _Key | None) -> Checked:
    snapshot, listed = _load(now), checks.load(*(key[0] for key in files))
    planned = checks.plan(listed, {device: entry.platform
                                   for device, entry in snapshot.devices.items()}, name)
    results = [*checks.make(planned, snapshot, _load(before) if before else None),
               *checks.on_configs(listed)]
    if anta:
        listed, results = _with_anta(listed, results, Path(anta[0]))
    return Checked(Side(name, snapshot.created), listed, results)


def _with_anta(listed: list[Check], results: list[Result],
               path: Path) -> tuple[list[Check], list[Result]]:
    """Put in how ANTA's tests went when the snapshot was taken. Each test is a check."""
    of = {check.name: check for check in listed if check.anta}
    made: dict[str, list[Result]] = {}
    try:
        for row in json.loads(path.read_text(encoding="utf-8"))["results"]:
            if row["of"] in of:
                made.setdefault(row["of"], []).append(Result(
                    replace(of[row["of"]], name=row["check"]), row["device"], row["outcome"],
                    tuple(row["why"])))
    except (OSError, ValueError, KeyError, TypeError):
        return listed, results
    every: dict[str, Check] = {}
    for check in listed:
        parts = made.get(check.name)
        every |= {one.check.name: one.check for one in parts} if parts else {check.name: check}
    return list(every.values()), [
        *(result for result in results if result.check.name not in made),
        *(result for some in made.values() for result in some)]


class Folder:
    def __init__(self, root: str | Path, testbed: str | Path | None = None,
                 checks: Sequence[str | Path] = (), baseline: str | Path | None = None):
        self.root = Path(root).resolve()
        self._testbed = Path(testbed) if testbed else None
        self._checks = [Path(one) for one in checks]
        self.baseline = Path(baseline).resolve() if baseline else self.root / BASELINE

    # What is in it

    @property
    def testbed(self) -> Path | None:
        there = (self.root / name for name in TESTBEDS)
        return self._testbed or next((path for path in there if path.is_file()), None)

    @property
    def checks(self) -> list[Path]:
        there = (self.root / name for name in CHECKS)
        return self._checks or [path for path in there if path.exists()][:1]

    def devices(self) -> Testbed:
        """The devices of the testbed. None of them if there is no testbed."""
        return load_testbed(self.testbed) if self.testbed else Testbed()

    def sources(self) -> dict[str, Source]:
        """The NetBox, ServiceNow and so on that the testbed names, without asking them."""
        return named_sources(self.testbed) if self.testbed else {}

    def called(self, path: Path) -> str:
        """A file the way one would type it here."""
        path = path.resolve()
        return path.relative_to(self.root).as_posix() if path.is_relative_to(self.root) else (
            str(path))

    def snapshots(self) -> list[Saved]:
        """The newest first."""
        files = {path.resolve() for folder in (self.root, self.root / SNAPSHOTS)
                 for path in folder.glob("*.json")} | {self.baseline}
        found = [saved for path in files if (saved := self._saved(path))]
        return sorted(found, key=lambda one: (one.at, one.key[1], one.name),
                      reverse=True)

    def _saved(self, path: Path) -> Saved | None:
        """None if it isn't a snapshot. That takes a look at the top, however large it is."""
        try:
            with path.open("rb") as file:
                head = file.read(2048).decode(errors="replace")
            key = _key(path)
        except OSError:
            return None
        if '"pynsv_version"' not in head and '"devices"' not in head:
            return None
        created = _CREATED.search(head)
        return Saved(self.called(path), path, created[1] if created else "", key)

    def find(self, name: str) -> Saved:
        """The snapshot with a name. Only names that are listed are looked at."""
        for saved in self.snapshots():
            if saved.name == name:
                return saved
        raise Problem(f"There is no snapshot '{name}' in this folder")

    def is_baseline(self, saved: Saved) -> bool:
        return saved.path == self.baseline

    def pair(self) -> tuple[Saved | None, Saved | None]:
        """What there is to compare: the baseline and the newest snapshot since. Without a
        baseline, the last two."""
        every = self.snapshots()
        base = next((one for one in every if self.is_baseline(one)), None)
        rest = [one for one in every if one is not base and (base is None or one.at >= base.at)]
        return base or (rest[1] if len(rest) > 1 else None), rest[0] if rest else None

    # Reading them

    def load(self, saved: Saved) -> Snapshot:
        try:
            return _load(saved.key)
        except (OSError, ValueError) as exc:
            raise Problem(f"{saved.name} can't be read: {_first(exc)}") from exc

    def compare(self, before: Saved, after: Saved) -> Comparison:
        """What changed. Against the baseline, only what the baseline holds is compared."""
        self.load(before)
        self.load(after)
        return _compared(before.key, after.key, (before.name, after.name),
                         self.is_baseline(before))

    def known(self, saved: Saved) -> Known:
        """The routing tables of a snapshot, for following packets."""
        self.load(saved)
        try:
            return _known(saved.key)
        except ValueError as exc:
            raise Problem(f"{saved.name}: {_first(exc)}") from exc

    def paths(self, before: Saved, after: Saved) -> changes.Compared:
        """What became of every path."""
        self.load(before)
        self.load(after)
        try:
            return _paths(before.key, after.key)
        except ValueError as exc:
            raise Problem(_first(exc)) from exc

    def listed(self) -> list[Check]:
        """The checks that are written down. Raises CheckError with what is wrong in them."""
        return checks.load(*self.checks) if self.checks else []

    def firewalls(self) -> dict[str, Path]:
        """The saved configs of firewalls, by name: the ones in the folder, and those that the
        checks are about."""
        found = [path for pattern in ("*.cfg", "*.conf", "*.txt", f"{FIREWALLS}/*")
                 for path in sorted(self.root.glob(pattern))]
        with suppress(CheckError, OSError):     # the page about the checks says what is wrong
            found += checks.configs(self.listed())
        named = {self.called(path): path for path in found if path.is_file()
                 and not path.name.startswith(".") and path.stat().st_size < MAX_CONFIG}
        return {name: path for name, path in named.items() if _firewall(_key(path))}

    def firewall(self, name: str) -> Firewall:
        """The firewall of a saved config. Only names that are listed are looked at."""
        path = self.firewalls().get(name)
        found = _firewall(_key(path)) if path else None
        if found is None:
            raise Problem(f"There is no firewall config '{name}' in this folder")
        return found

    def check(self, now: Saved, before: Saved | None = None) -> Checked | None:
        """Hold a snapshot against the checks. None if there are none."""
        listed = self.listed()
        files = tuple(_key(Path(file)) for file in dict.fromkeys(check.file for check in listed))
        configs = tuple(_key(path) for path in checks.configs(listed) if path.is_file())
        if not files:
            return None
        self.load(now)
        anta = now.path.with_suffix(ANTA)
        return _checked(files, configs, now.key, before.key if before else None, now.name,
                        _key(anta) if anta.is_file() else None)

    # Writing to it

    def keep(self, snapshot: Snapshot, anta: Sequence[Result] = ()) -> Saved:
        """Save a new snapshot under the time it was taken, and next to it how ANTA's tests
        went: those ask the device itself, so they can't be made again later."""
        folder = self.root / SNAPSHOTS
        folder.mkdir(exist_ok=True)
        at = datetime.fromisoformat(snapshot.created).astimezone()
        path = _free(folder, f"{at:%Y-%m-%d-%H%M%S}")
        part = path.with_suffix(".part")
        if anta:
            of = {(check.file, check.line): check.name for check in self.listed()}
            path.with_suffix(ANTA).write_text(json.dumps({"results": [
                {"of": of.get((one.check.file, one.check.line), one.check.name),
                 "check": one.check.name, "device": one.device, "outcome": one.outcome,
                 "why": list(one.why)} for one in anta]}, indent=2) + "\n", encoding="utf-8")
        snapshot.save(part)
        part.replace(path)          # so a list never has half a file
        return self.find(self.called(path))

    def make_baseline(self, saved: Saved) -> None:
        """Compare with this one from now on. The old baseline stays, as a snapshot."""
        if self.is_baseline(saved):
            return
        old = self._saved(self.baseline)
        if old and not any(one.created == old.created and one.size == old.size
                           for one in self.snapshots() if not self.is_baseline(one)):
            folder = self.root / SNAPSHOTS
            folder.mkdir(exist_ok=True)
            new = _free(folder, f"{old.at.astimezone():%Y-%m-%d-%H%M%S}")
            os.replace(self.baseline, new)
            if self.baseline.with_suffix(ANTA).is_file():
                os.replace(self.baseline.with_suffix(ANTA), new.with_suffix(ANTA))
        self.baseline.with_suffix(ANTA).unlink(missing_ok=True)     # it was the old one's
        if saved.path.with_suffix(ANTA).is_file():
            shutil.copyfile(saved.path.with_suffix(ANTA), self.baseline.with_suffix(ANTA))
        part = self.baseline.with_suffix(".part")
        shutil.copyfile(saved.path, part)
        part.replace(self.baseline)


def _free(folder: Path, name: str) -> Path:
    path, number = folder / f"{name}.json", 1
    while path.exists():
        number += 1
        path = folder / f"{name}-{number}.json"
    return path


def _first(exc: Exception) -> str:
    """The first line of an error. Pydantic writes one for every field."""
    return str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__

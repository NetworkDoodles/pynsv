"""Read files of checks.

A file is read to its end, and every mistake in it is reported with its line before any
device is asked anything.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .._words import either, suggest
from ..collectors import PLATFORMS
from ._yaml import Items, Keys, Mistake, Node, Text, parse
from .flows import Flows, read_flows
from .paths import Goal, Paths, read_goal, read_start
from .tables import FIELDS, TABLES, Expect, read_fields, read_row
from .values import NUMBER, TEXT, Is, OneOf, Want, choice, first_kind, one_value

_ABOUT = {"devices": TEXT, "platform": choice(PLATFORMS)}
_WORDS = ("where", "every", "count")
_FIREWALL = ("firewall", "flows")
EOS = "eos"


class CheckError(ValueError):
    """Files of checks that can't be used as they are."""

    def __init__(self, mistakes: list[str]):
        super().__init__(mistakes[0] if len(mistakes) == 1 else "\n  ".join(
            [f"{len(mistakes)} mistakes in the checks:", *mistakes]))
        self.mistakes = mistakes


@dataclass(frozen=True)
class Named:
    """A row by its name, or every row a pattern fits."""

    written: str
    field: str          # the field that is the name
    name: Is
    expect: Expect


@dataclass(frozen=True)
class Rows:
    """What one table must be like."""

    feature: str
    where: tuple[tuple[str, Want], ...] = ()    # everything else is about the rows that fit this
    every: tuple[tuple[str, Want], ...] = ()
    count: Want | None = None
    named: tuple[Named, ...] = ()


@dataclass(frozen=True)
class Catalog:
    """A file with tests of ANTA, Arista's own, and the tags the devices have for it."""

    file: str                           # as it is written: relative to the file of checks
    line: int
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Check:
    name: str
    file: str                           # where it is written, and on which line
    line: int
    tables: tuple[Rows, ...]
    devices: Want | None = None         # the ones it is for. None: all of them
    platform: Want | None = None
    paths: Paths | None = None
    flows: Flows | None = None          # it is about a saved config, and about no device
    anta: Catalog | None = None

    @property
    def at(self) -> str:
        return f"{Path(self.file).name}, line {self.line}"

    def is_for(self, device: str, platform: str) -> bool:
        if self.anta and platform != EOS:
            return False
        return ((self.devices is None or self.devices.holds(device))
                and (self.platform is None or self.platform.holds(platform)))

    @property
    def asked_for(self) -> tuple[Want, ...]:
        """Every name or pattern of a device in it. Each of them has to be some device's."""
        return (*(self.devices.wants if isinstance(self.devices, OneOf) else ()),
                *(self.paths.devices if self.paths else ()))


def load(*paths: str | Path) -> list[Check]:
    """The checks in these files, or in every YAML file of a folder.

    Raises ``CheckError`` with all that is wrong in them.
    """
    files = [_File(file) for path in paths for file in _files(Path(path))]
    mistakes = [mistake for file in files for mistake in file.mistakes]
    checks: dict[str, Check] = {}
    for check in (check for file in files for check in file.checks):
        if checks.setdefault(check.name, check) is not check:
            mistakes.append(f"{check.at}: '{check.name}' is the name of another check too "
                            f"({checks[check.name].at}), and a report goes by the names")
    if mistakes:
        raise CheckError(mistakes)
    return list(checks.values())


def _files(path: Path) -> list[Path]:
    if not path.is_dir():
        return [path]
    found = sorted(file for file in path.iterdir() if file.suffix.lower() in (".yaml", ".yml"))
    if not found:
        raise CheckError([f"there is no .yaml file in {path}"])
    return found


class _File:
    def __init__(self, path: Path):
        self.path = path
        self.checks: list[Check] = []
        self.found: list[Mistake] = []
        with self.noting():
            self.read(parse(self.text()))

    @property
    def mistakes(self) -> list[str]:
        """In the order of the lines. A block that several checks share is told off once."""
        return list(dict.fromkeys(f"{self.path.name}, line {one.line}: {one}"
                                  for one in sorted(self.found, key=lambda one: one.line)))

    def text(self) -> str:
        try:
            return self.path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise Mistake(1, "this isn't a text file") from None

    @contextmanager
    def noting(self) -> Iterator[None]:
        """Note a mistake, and go on after the part it is in."""
        try:
            yield
        except Mistake as exc:
            self.found += exc

    def read(self, root: Node | None) -> None:
        if not isinstance(root, Keys) or [key.value for key, _ in root.pairs] != ["checks"]:
            raise Mistake(root.line if root else 1,
                          "a file of checks has 'checks:' and a list under it, and nothing else")
        listed = root.pairs[0][1]
        if not isinstance(listed, Items) or not listed.items:
            raise Mistake(listed.line, "there is no list of checks under 'checks:'")
        for node in listed.items:
            with self.noting():
                self.check(node)

    def check(self, node: Node) -> None:
        if not isinstance(node, Keys):
            raise Mistake(node.line, "a check has a name and says what to look at")
        given = {key.value: value for key, value in node.pairs}
        about: dict[str, Want] = {}
        tables: list[Rows] = []
        paths = None
        flows, anta = self.flows(node, given), self.anta(node, given)
        before = len(self.found)
        for key, value in node.pairs:
            with self.noting():
                if key.value in TABLES:
                    tables.append(self.rows(key.value, value))
                elif key.value == "paths":
                    paths = self.paths(value)
                elif key.value in _ABOUT:
                    about[key.value] = one_value(_ABOUT[key.value], key.value, value)
                elif key.value not in ("name", "anta", *_FIREWALL):
                    known = ("name", *_ABOUT, *TABLES, "paths", *_FIREWALL, "anta")
                    raise Mistake(key.line, f"a check has no '{key.value}'"
                                  + (suggest(key.value, known) or f". It has {either(known)}"))
        name = given.get("name")
        if name is None:
            raise Mistake(node.line, "this check has no name, and a report goes by the names")
        if not isinstance(name, Text) or not name.value:
            raise Mistake(name.line, "the name of a check is a line of text")
        if not tables and not paths and not given.keys() & {*_FIREWALL, "anta"} \
                and len(self.found) == before:
            raise Mistake(node.line, f"'{name.value}' looks at nothing. Add "
                                     f"{either((*TABLES, 'paths', 'flows', 'anta'))}")
        self.checks.append(Check(" ".join(name.value.split()), str(self.path), node.line,
                                 tuple(tables), about.get("devices"), about.get("platform"),
                                 paths, flows, anta))

    def flows(self, node: Keys, given: dict[str, Node]) -> Flows | None:
        if not given.keys() & set(_FIREWALL):
            return None
        with self.noting():
            for name, missing in (("flows", "firewall, the file with the config they are for"),
                                  ("firewall", "flows, the connections to look at")):
                if name in given and not given.keys() >= set(_FIREWALL):
                    raise Mistake(given[name].line, f"{name} goes with {missing}")
            for key, _ in node.pairs:
                if key.value in (*_ABOUT, *TABLES, "paths", "anta"):
                    raise Mistake(key.line, f"a check on a firewall's config has no '{key.value}'. "
                                            "Make it a check of its own")
            config = given["firewall"]
            if not isinstance(config, Text) or not config.value:
                raise Mistake(config.line, "firewall is the name of one file, such as edge.cfg")
            return Flows(config.value, config.line, read_flows(given["flows"]))
        return None

    def anta(self, node: Keys, given: dict[str, Node]) -> Catalog | None:
        if "anta" not in given:
            return None
        with self.noting():
            for key, _ in node.pairs:
                if key.value in (*TABLES, "paths"):
                    raise Mistake(key.line, f"a check with ANTA's tests has no '{key.value}'. Make "
                                            "it a check of its own")
            value, tags = given["anta"], ()
            if isinstance(value, Keys):
                parts = {key.value: part for key, part in value.pairs}
                if unknown := parts.keys() - {"catalog", "tags"}:
                    raise Mistake(value.line, f"anta has no '{sorted(unknown)[0]}'. It has catalog "
                                              "or tags")
                if "tags" in parts:
                    listed = parts["tags"]
                    tags = tuple(one.value for one in (
                        listed.items if isinstance(listed, Items) else (listed,))
                        if isinstance(one, Text) and one.value)
                    if not tags:
                        raise Mistake(listed.line, "tags is a list of names, such as [leaf, dc1]")
                value = parts.get("catalog", value)
            if not isinstance(value, Text) or not value.value:
                raise Mistake(value.line, "anta is the name of an ANTA catalog, such as anta.yaml")
            return Catalog(value.value, value.line, tags)
        return None

    def paths(self, node: Node) -> Paths:
        if not isinstance(node, Keys) or {key.value for key, _ in node.pairs} <= {"where"}:
            raise Mistake(node.line, "paths says nothing that must be true. Add an address, such "
                                     "as 10.0.0.1: arrives")
        goals: list[Goal] = []
        vrf = None
        for key, value in node.pairs:
            with self.noting():
                if key.value == "where":
                    vrf = read_start(value)
                else:
                    goals.append(read_goal(key, value))
        return Paths(tuple(goals), vrf)

    def rows(self, feature: str, node: Node) -> Rows:
        table = TABLES[feature]
        if not isinstance(node, Keys) or {key.value for key, _ in node.pairs} <= {"where"}:
            raise Mistake(node.line, f"{feature} says nothing that must be true. Add every, count "
                                     f"or the name of {table.one}")
        parts: dict[str, tuple[tuple[str, Want], ...]] = {}
        count = None
        named: list[Named] = []
        for key, value in node.pairs:
            with self.noting():
                if key.value == "count":
                    count = one_value(NUMBER, "count", value)
                elif key.value not in _WORDS:
                    named.append(_named(feature, key, value))
                elif isinstance(value, Keys) and value.pairs:
                    parts[key.value] = read_fields(value, FIELDS[feature], table.one)
                else:
                    raise Mistake(value.line, f"{key.value} needs fields after it, such as "
                                              f"{table.example}")
        return Rows(feature, count=count, named=tuple(named), **parts)


def _named(feature: str, key: Text, value: Node) -> Named:
    table, fields = TABLES[feature], FIELDS[feature]
    if key.value in fields:
        raise Mistake(key.line, f"'{key.value}' is a field, and this doesn't say whose. For all "
                                f"of them, write every: {{{key.value}: ...}}")
    if key.value.isalpha() and (meant := suggest(key.value, _WORDS)):
        raise Mistake(key.line, f"there is no '{key.value}' under {feature}{meant}")
    field, name = first_kind(table.names, f"the name of {table.one}", key)
    if not isinstance(name, Is):
        raise Mistake(key.line, f"{table.one} can't have the name '{key.value}'")
    return Named(key.value, field, name,
                 read_row(value, fields, f"{table.noun} {key.value}", table.example))

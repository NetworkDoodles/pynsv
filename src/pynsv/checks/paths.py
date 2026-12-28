"""Checks on where packets go from a device.

    paths:
      10.0.20.5: {arrives: leaf2, ways: 2}      it gets there, at leaf2, on two equal-cost ways
      198.51.100.7: {leaves: edge*}             it leaves the network at one of the edges
      10.66.0.1: lost                           it gets nowhere

The way depends on the routing tables of all the devices, so every one of them is read.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from functools import partial
from typing import Literal

from .._words import count, either, suggest
from ..paths import Known, Network, trace, words
from ..paths.changes import HERE, itself
from ..paths.network import BITS, Address, address_of, names
from ..paths.trace import OPEN, Ending, Trace
from ._yaml import Keys, Mistake, Node, Text
from .tables import Field, read_fields
from .values import (
    NUMBER,
    TEXT,
    All,
    Each,
    Exactly,
    Includes,
    Is,
    Many,
    Not,
    NoValue,
    OneOf,
    Want,
    Without,
    one_value,
    plain_value,
    several_values,
)

FEATURES = frozenset({"interfaces", "ospf", "ospfv3", "routes", "lldp"})    # what paths go by

End = Literal["arrives", "leaves", "lost"]
_ENDS: tuple[End, ...] = ("arrives", "leaves", "lost")


@dataclass(frozen=True)
class Goal:
    """What must become of a packet to one address."""

    written: str
    address: Address
    end: End | None = None          # None: it can arrive or leave
    at: Want | None = None          # the device where it does
    ways: Want | None = None
    over: Want | None = None        # the devices between the first and the last


@dataclass(frozen=True)
class Paths:
    goals: tuple[Goal, ...]
    vrf: Want | None = None         # to start in. None: the default one

    @property
    def all_lost(self) -> bool:
        return all(goal.end == "lost" for goal in self.goals)

    @property
    def devices(self) -> Iterator[Want]:
        """Every name or pattern in it. Each of them has to be some device's."""
        for goal in self.goals:
            yield from _each(goal.at)
            if not isinstance(goal.over, NoValue):
                yield from _each(goal.over)


def _each(want: Want | None) -> Iterator[Want]:
    if isinstance(want, Is | NoValue):
        yield want
    elif isinstance(want, Not):
        yield from _each(want.want)
    elif isinstance(want, OneOf | All | Exactly | Includes | Without | Each):
        for one in want.wants:
            yield from _each(one)


# From what was typed


def read_start(node: Node) -> Want:
    """where: {vrf: RED}"""
    if not isinstance(node, Keys) or not node.pairs:
        raise Mistake(node.line, "where takes the VRF to start in here, such as {vrf: RED}")
    ((_, vrf),) = read_fields(node, {"vrf": partial(one_value, TEXT)}, "the start of a path")
    return vrf


def _at(name: str, node: Node) -> Want:
    """The device, or true if any will do."""
    word = node.value.lower() if isinstance(node, Text) else ""
    if word in ("false", "no", "none"):
        raise Mistake(node.line, f"{name} is the device where the path ends. For one that must "
                                 "get nowhere, write 10.0.0.1: lost")
    return one_value(TEXT, name, Text("*", node.line) if word in ("true", "yes") else node)


def _over(name: str, node: Node) -> Want:
    want = several_values(partial(plain_value, TEXT), name, node)
    if any(isinstance(one, Many) for one in (want.wants if isinstance(want, Each) else (want,))):
        raise Mistake(node.line, "over takes the names of devices. For the number of equal-cost "
                                 "ways, write ways")
    return want


_FIELDS: Mapping[str, Field] = {
    "arrives": _at, "leaves": _at, "ways": partial(one_value, NUMBER), "over": _over}


def read_goal(key: Text, node: Node) -> Goal:
    if key.value in _FIELDS:
        raise Mistake(key.line, f"'{key.value}' is a field, and this doesn't say of which path. "
                                f"Write it as 10.0.0.1: {{{key.value}: ...}}")
    try:
        address = address_of(key.value)
    except ValueError as exc:
        said = (f"a path goes to one address, and {key.value} is more"
                if set("/*") & set(key.value) else f"{exc}{suggest(key.value, ('where',))}")
        raise Mistake(key.line, said) from None
    if isinstance(node, Text) and node.value in _ENDS:
        return Goal(key.value, address, node.value)
    if not isinstance(node, Keys) or not node.pairs:
        said = f", not '{node.value}'" if isinstance(node, Text) and node.value else ""
        raise Mistake(node.line, f"the path to {key.value} takes {', '.join(_ENDS)} or fields "
                                 f"such as {{ways: 2}} here{said}")
    fields = dict(read_fields(node, _FIELDS, "a path"))
    if "arrives" in fields and "leaves" in fields:
        raise Mistake(node.line, "a packet that leaves the network doesn't arrive in it. Take one "
                                 "of the two")
    at = fields.get("arrives") or fields.get("leaves")
    end: End | None = "arrives" if "arrives" in fields else "leaves" if at else None
    return Goal(key.value, address, end, at, fields.get("ways"), fields.get("over"))


# Whether it is so


def judge(paths: Paths, device: str, network: Network) -> tuple[list[str], list[str]]:
    """What is wrong with the paths from a device, and what can't be told of them."""
    starts = [vrf for name, vrf in network.known.tables if name == device and (
        paths.vrf.holds(vrf) if paths.vrf else vrf == "default")]
    if not starts:
        return [f"no routes in VRF {paths.vrf}"], []
    wrong: list[str] = []
    doubts: list[str] = []
    for goal in paths.goals:
        for vrf in starts:
            name = f"path to {goal.written}{f' in VRF {vrf}' if vrf != 'default' else ''}"
            found = trace(network, (device, vrf), goal.address)
            for some, all_of_them in zip(_judge(goal, found, network.known), (wrong, doubts),
                                         strict=True):
                all_of_them += [f"{name}: {said}" for said in dict.fromkeys(some)]
    return wrong, doubts


def _judge(goal: Goal, found: Trace, known: Known) -> tuple[list[str], list[str]]:
    host = (*found.address, BITS[found.address[0]])
    ends = sorted({itself(end, host) for end in found.fate.ends}, key=words.told)
    wrong: list[str] = []
    doubts: list[str] = []
    for end in ends:
        if end.kind in OPEN or end.kind == "vpn" and goal.end == "arrives":
            doubts.append(words.told(end) + words.why(end, end.node[0], known))
        elif said := _against(goal, end):
            partly = end.lost and not all(other.lost for other in ends)
            wrong.append(f"{said}, on some of its ways" if partly else said)
    whole = not doubts and not any(end.lost for end in ends)
    if goal.ways and whole:
        number = found.fate.ways
        wrong += [] if goal.ways.holds(number) else [
            f"has {count(number, 'way')}, {goal.ways.but(number)}"]
    return wrong + list(_astray(goal.over, found, whole)), doubts


def _against(goal: Goal, end: Ending) -> str:
    """What is wrong with one end of a path, if anything is."""
    if goal.end == "lost" and end.lost:
        return ""
    if end.lost:
        return ("goes " if end.kind == "loop" else "" if end.node == HERE else "lost "
                ) + words.told(end)
    does: End = "leaves" if end.kind in ("out", "vpn") else "arrives"
    if goal.end and goal.end != does:
        must = {"arrives": "arrive", "leaves": "leave the snapshot", "lost": "be lost"}[goal.end]
        return f"{does} {words.told(end)}, and must {must}"
    device = end.node[0]
    return "" if goal.at is None or goal.at.holds(device) else (
        f"{does} {words.told(end)}, {goal.at.but(device)}")


def _astray(over: Want | None, found: Trace, whole: bool) -> Iterator[str]:
    """What is wrong with the devices on the way. As long as a path can't be followed to all of
    its ends, that is only a device that must not be there."""
    between = list(names(hop.node[0] for hop in found.hops[1:] if any(leg.to for leg in hop.legs)))
    goes = f"goes over {either(between, 'and')}" if between else "goes over no other device"
    for want in over.wants if isinstance(over, Each) else (over,) if over else ():
        if isinstance(want, Without):
            there = [device for device in between if any(one.holds(device) for one in want.wants)]
            if there:
                yield f"goes over {either(there, 'and')}, and must not"
        elif not whole or want.holds(between) and not isinstance(want, Includes):
            continue
        elif isinstance(want, Includes):
            for one in want.wants:
                if not any(map(one.holds, between)):
                    yield f"{goes}, and must go over {one}"
                elif _goes_round(found, one):
                    yield f"doesn't go over {one} on all of its ways"
        elif isinstance(want, NoValue):
            yield f"{goes}, and must go over none"
        else:
            yield f"{goes}, not {want}"


def _goes_round(found: Trace, device: Want) -> bool:
    """Whether one of the ways doesn't go over a device."""
    legs = {hop.node: hop.legs for hop in found.hops}
    todo = [found.start]
    been = set(todo)
    while todo:
        for leg in legs[todo.pop()]:
            if leg.to is None:
                return True
            if leg.to not in been and not device.holds(leg.to[0]):
                been.add(leg.to)
                todo.append(leg.to)
    return False

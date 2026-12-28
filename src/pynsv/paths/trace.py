"""What becomes of a packet: every equal-cost way it can take, and where each one ends."""
from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Hashable, Mapping
from dataclasses import dataclass
from typing import NamedTuple

from .network import Action, Address, End, Leg, Network, Node, Prefix, Route, in_order

ARRIVES: frozenset[End] = frozenset({"own", "lan", "out", "vpn"})   # as far as it can be followed
OPEN: frozenset[End] = frozenset({"unsure", "unread"})              # nobody knows
# Everything else is a packet that is lost.


class Ending(NamedTuple):
    """Where a path ends: at a device, and over which interface and to which next hop, if any."""

    kind: End
    node: Node
    interface: str = ""
    address: Address | None = None
    among: tuple[str, ...] = ()     # see Leg. For a loop, the devices in it

    @property
    def lost(self) -> bool:
        return self.kind not in ARRIVES and self.kind not in OPEN


class Fate(NamedTuple):
    ends: frozenset[Ending]
    ways: int       # how many there are. 0 with a loop on one of them
    path: int       # the same number for the same paths


class Fates:
    """What becomes of one packet from every device at once.

    The paths from a device are the paths from the devices it sends to with one step in front,
    so each device is looked at once, however many ways there are. Two answers from one ``Fates``
    have the same ``path`` if the packet goes the same way.
    """

    def __init__(self) -> None:
        self._numbers: dict[Hashable, int] = {}

    def of(self, actions: Mapping[Node, Action]) -> dict[Node, Fate]:
        behind: defaultdict[Node, list[Node]] = defaultdict(list)
        waits: dict[Node, int] = {}         # for so many of the devices it sends to
        for node, action in actions.items():
            waits[node] = 0
            for leg in action:
                if leg.to is not None:
                    behind[leg.to].append(node)
                    waits[node] += 1
        ready = [node for node, number in waits.items() if not number]
        fates: dict[Node, Fate] = {}
        while ready:
            node = ready.pop()
            fates[node] = self._fate(node, actions[node], fates)
            for back in behind[node]:
                waits[back] -= 1
                if not waits[back]:
                    ready.append(back)
        if len(fates) < len(actions):
            self._go_round(actions, fates)
        return fates

    def _fate(self, node: Node, action: Action, fates: Mapping[Node, Fate]) -> Fate:
        ends: set[Ending] = set()
        ways, steps = 0, set[Hashable]()
        for leg in action:
            if leg.to is None:
                ends.add(_ending(node, leg))
                ways += 1
                steps.add(_last(leg))
            else:
                then = fates[leg.to]
                ends |= then.ends
                ways += then.ways
                steps.add((leg.interface, then.path))
        return Fate(frozenset(ends), ways, self._number((node, frozenset(steps))))

    def _number(self, path: Hashable) -> int:
        return self._numbers.setdefault(path, len(self._numbers))

    def _go_round(self, actions: Mapping[Node, Action], fates: dict[Node, Fate]) -> None:
        """The devices that are in a loop, or that send into one."""
        left = [node for node in actions if node not in fates]
        after = {node: _reach(node, actions, fates) for node in left}
        found: dict[Node, Fate] = {}
        for node in left:
            ends: set[Ending] = set()
            steps = set[Hashable]()
            for on in (node, *after[node]):
                if on in after[on]:
                    loop = sorted((other for other in after[on] if on in after[other]),
                                  key=in_order)
                    ends.add(Ending("loop", loop[0], among=tuple(name for name, _ in loop)))
                for leg in actions[on]:
                    if leg.to is None:
                        ends.add(_ending(on, leg))
                        steps.add((on, *_last(leg)))
                    elif leg.to in fates:
                        ends |= fates[leg.to].ends
                        steps.add((on, leg.interface, fates[leg.to].path))
                    else:
                        steps.add((on, leg.interface, leg.to))
            found[node] = Fate(frozenset(ends), 0, self._number((node, frozenset(steps))))
        fates.update(found)


def _ending(node: Node, leg: Leg) -> Ending:
    return Ending(leg.end or "unread", node, leg.interface, leg.address, leg.among)


def _last(leg: Leg) -> tuple[Hashable, ...]:
    """What tells the last step of a path from another one. If it can't be told who has the next
    hop, and others could have it now, it may well be another path."""
    return leg.interface, leg.end, leg.address, leg.among if leg.end in OPEN else ()


def _reach(start: Node, actions: Mapping[Node, Action], done: Mapping[Node, Fate]) -> set[Node]:
    """Everything a packet can come to from a device, leaving out what has an end."""
    found: set[Node] = set()
    todo = [start]
    while todo:
        for leg in actions[todo.pop()]:
            if leg.to is not None and leg.to not in done and leg.to not in found:
                found.add(leg.to)
                todo.append(leg.to)
    return found


@dataclass(frozen=True)
class Hop:
    """One device on the way: the route that decided, and where it sent the packet."""

    node: Node
    prefix: Prefix | None
    route: Route | None
    legs: Action


@dataclass(frozen=True)
class Trace:
    start: Node
    address: Address
    hops: tuple[Hop, ...]       # the devices nearest to the start first
    fate: Fate


def trace(network: Network, start: Node, address: Address) -> Trace:
    """Follow one destination from one device."""
    hops: dict[Node, Hop] = {}
    todo = deque([start])
    while todo:
        node = todo.popleft()
        if node not in hops:
            hops[node] = Hop(node, *network.look_up(node, address))
            todo.extend(leg.to for leg in hops[node].legs if leg.to)
    fates = Fates().of({node: hop.legs for node, hop in hops.items()})
    return Trace(start, address, tuple(hops.values()), fates[start])

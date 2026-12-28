"""Every path in the network at once: what is wrong with them, and what a change did to them.

There are more addresses than anyone can try, but few that are treated differently. All the
addresses that have the same longest prefix, counting the prefixes of every device, go the same
way from everywhere. So one packet for each prefix is enough, and nothing is left out.
"""
from __future__ import annotations

import random
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from typing import Literal, NamedTuple

from .network import (
    BITS,
    NO_ROUTE,
    OWN,
    Action,
    Address,
    Known,
    Network,
    Node,
    Prefix,
    holds,
    in_order,
    is_link_local,
    show,
)
from .trace import ARRIVES, OPEN, Ending, Fate, Fates

Kind = Literal[
    "lost",         # it arrived, and doesn't now, or not on every way
    "elsewhere",    # it ends in another place
    "fewer",        # of the ways it had, some are gone
    "other",        # it goes another way to the same place
    "more",         # it has more ways than it had
    "found",        # it arrives, and didn't
    "still",        # it didn't arrive and still doesn't, but ends in another place
    "unknown",      # one of the two isn't known
]


HERE: Node = ("", "")       # in what is said of a path: the device it is looked at from


class _Marks(dict[tuple[Node, Action], int]):
    """A random number for each thing a device can do."""

    def __init__(self) -> None:
        super().__init__()
        self._random = random.Random(0)

    def __missing__(self, key: tuple[Node, Action]) -> int:
        self[key] = self._random.getrandbits(128)
        return self[key]


class State:
    """What every device does with a packet to one destination.

    ``mark`` tells two states apart without going through the devices: it is the numbers of
    everything they do, put together. That two states have one mark by chance is as likely as
    guessing a 128-bit key.
    """

    def __init__(self, network: Network, nodes: list[Node], marks: _Marks):
        self.network, self._marks = network, marks
        self.actions = {node: network.without_route(node) for node in nodes}
        self.mark = 0
        for step in self.actions.items():
            self.mark ^= marks[step]

    def set(self, node: Node, action: Action) -> Action:
        old = self.actions[node]
        if action != old:
            self.mark ^= self._marks[node, old] ^ self._marks[node, action]
            self.actions[node] = action
        return old


class Destinations:
    """Every destination there is in one or more networks, with what each device does there."""

    def __init__(self, *networks: Network):
        self.networks = networks
        self._routes: defaultdict[Prefix, list[tuple[int, Node, Action]]] = defaultdict(list)
        nodes: set[Node] = set()
        hosts: set[Prefix] = set()
        unused: set[Prefix] = set()     # the first and last address of an IPv4 network
        for side, network in enumerate(networks):
            for node, table in network.known.tables.items():
                nodes.add(node)
                for prefix, route in table.routes.items():
                    action = network.action(node, route)
                    self._routes[prefix].append((side, node, action))
            for places in network.known.owners.values():
                nodes.update(place.node for place in places)
            hosts |= {(*address, BITS[address[0]]) for has in
                      (network.known.owners, network.known.down) for address in has
                      if not is_link_local(address)}
            for version, number, length in network.known.ports:
                if version == 4 and length < 31:
                    unused |= {(4, number, 32), (4, number + (1 << 32 - length) - 1, 32)}
        self.nodes, self.hosts = sorted(nodes, key=in_order), hosts
        self.order = sorted({*self._routes, *hosts, *unused})
        self._covered = _covered(self.order) | (unused - hosts)

    def __len__(self) -> int:
        return len(self.order) - len(self._covered)

    def __iter__(self) -> Iterator[tuple[Prefix, tuple[State, ...]]]:
        """The states are the same objects each time, brought up to date."""
        marks = _Marks()
        states = tuple(State(network, self.nodes, marks) for network in self.networks)
        inside: list[tuple[Prefix, list[tuple[State, Node, Action]]]] = []
        for prefix in self.order:
            while inside and not holds(inside[-1][0], prefix):
                for state, node, action in reversed(inside.pop()[1]):
                    state.set(node, action)
            was: list[tuple[State, Node, Action]] = []
            for side, node, action in self._routes.get(prefix, ()):
                was.append((states[side], node, states[side].set(node, action)))
            if prefix in self.hosts:
                for state in states:
                    was += _at_host(state, prefix[:2])
            inside.append((prefix, was))
            if prefix not in self._covered:
                yield prefix, states

    def inside(self, prefix: Prefix) -> Iterator[Prefix]:
        """The longer prefixes in one. Their addresses don't go by it."""
        for index in range(bisect_right(self.order, prefix), len(self.order)):
            if not holds(prefix, self.order[index]):
                return
            yield self.order[index]

    def networks_in(self, prefix: Prefix) -> Iterator[Prefix]:
        """The ones in it that are destinations, leaving out single addresses."""
        return (longer for longer in self.inside(prefix)
                if longer[2] < BITS[longer[0]] and longer not in self._covered)

    def address_in(self, prefix: Prefix) -> Address:
        """One of the addresses that go by this prefix and not by a longer one."""
        version, first, length = prefix
        # Better one that a host can have, if it is there.
        likely = first + 1 if length else {4: 1 << 24, 6: 0x2000 << 112}[version]
        for number in likely, first:
            for longer in self.inside(prefix):
                if longer[1] > number:
                    break
                number = max(number, longer[1] + (1 << BITS[version] - longer[2]))
            if holds(prefix, (version, number)):
                return version, number
        raise ValueError(f"longer prefixes take all of {show(prefix)}")


def _at_host(state: State, address: Address) -> list[tuple[State, Node, Action]]:
    """An address that a device has, or had: it is there, and its neighbours send to it."""
    was: list[tuple[State, Node, Action]] = []
    for place in state.network.known.owners.get(address, ()):
        was.append((state, place.node, state.set(place.node, OWN)))
    for node, action in list(state.actions.items()):
        there = state.network.to_host(node, action, address)
        if there is not action:
            was.append((state, node, state.set(node, there)))
    return was


def _covered(order: list[Prefix]) -> set[Prefix]:
    """The prefixes that never decide, because longer ones take every address in them."""
    taken: defaultdict[Prefix, int] = defaultdict(int)
    inside: list[Prefix] = []
    for prefix in order:
        while inside and not holds(inside[-1], prefix):
            inside.pop()
        if inside:
            taken[inside[-1]] += 1 << BITS[prefix[0]] - prefix[2]
        inside.append(prefix)
    return {prefix for prefix, size in taken.items() if size == 1 << BITS[prefix[0]] - prefix[2]}


class Said(NamedTuple):
    """What happened to a path."""

    kind: Kind
    ends: frozenset[Ending] = frozenset()   # that say so: the ones that are lost, or new
    ways: tuple[int, int] | None = None     # before and after, where that is what changed
    partly: bool = False                    # it still arrives, but not on every way


@dataclass
class Group:
    """Paths with the same to say of them. ``paths`` has the devices each destination is
    looked at from."""

    said: Said
    paths: dict[Prefix, list[Node]] = field(default_factory=dict)


@dataclass
class Compared:
    before: Network
    after: Network
    destinations: Destinations
    starts: list[Node]
    groups: list[Group]
    missing: dict[str, str]             # the devices that couldn't be compared, and why


def compare(before: Known, after: Known) -> Compared:
    """What becomes of every packet from every device, before and after."""
    one, two = Network(before, after), Network(after, before)
    every = Destinations(one, two)
    missing = {device: f"{why} (in {side.name})" for side in (before, after)
               for device, why in side.unread.items()}
    for side, other in ((before, after), (after, before)):
        for device in sorted({device for device, _ in side.tables} - other.devices.keys()):
            missing.setdefault(device, f"it is only in {side.name}")
    starts = [node for node in every.nodes if node[0] not in missing
              and (node in before.tables or node in after.tables)]
    fates = Fates()
    seen: dict[tuple[int, int], list[tuple[Node, Said]]] = {}
    groups: dict[Said, Group] = {}
    for prefix, (was, now) in every:
        if was.mark == now.mark:
            continue
        pair = was.mark, now.mark
        if pair not in seen:
            old, new = fates.of(was.actions), fates.of(now.actions)
            # That a device no longer reaches an address of its own is no news.
            told = [(node, said) for node in starts
                    if OWN not in (was.actions[node], now.actions[node])
                    and (said := _change(old[node], new[node]))]
            often = Counter(said for _, said in told)
            seen[pair] = [(node, said if often[said] > 1 else _own(node, said))
                          for node, said in told]
        for node, said in seen[pair]:
            said = said._replace(ends=frozenset(itself(end, prefix) for end in said.ends))
            groups.setdefault(said, Group(said)).paths.setdefault(prefix, []).append(node)
    return Compared(one, two, every, starts, list(groups.values()), missing)


def itself(end: Ending, prefix: Prefix) -> Ending:
    """If it is the address of the packet that is down or gone, and not that of a next hop, it
    is no matter who finds that out."""
    if end.address and (*end.address, BITS[end.address[0]]) == prefix and (
            end.kind in ("down", "gone")):
        return Ending(end.kind, HERE, among=end.among)
    return end


def _own(node: Node, said: Said) -> Said:
    """What happens at the device itself, and to no path from another one. Then it doesn't
    matter which device it is: a hundred that all lose a route have the same to say."""
    own = ("none", "dropped", "lan", "out", "vpn")
    return said._replace(ends=frozenset(
        end._replace(node=HERE) if end.node == node and end.kind in own else end
        for end in said.ends))


def _change(was: Fate, now: Fate) -> Said | None:
    """What happened to one path."""
    if was.path == now.path:
        return None
    lost_was, lost_now = (frozenset(end for end in fate.ends if end.lost) for fate in (was, now))
    there_was, there_now = (_places(fate) for fate in (was, now))
    if lost_now and (not lost_was or there_was and not there_now):
        return Said("lost", lost_now, partly=bool(there_now))
    if unknown := frozenset(end for end in was.ends ^ now.ends if end.kind in OPEN):
        return Said("unknown", unknown)
    if lost_was and there_now and (not lost_now or not there_was):
        return Said("found", there_now, partly=bool(lost_now))
    if lost_now != lost_was:
        return Said("still", lost_now, partly=bool(there_now))
    if not there_now:       # the way to nowhere is another one
        return None
    ways = was.ways, now.ways
    if there_now <= there_was and ways[1] < ways[0]:
        return Said("fewer", ways=ways)
    if there_now >= there_was and ways[1] > ways[0]:
        return Said("more", ways=ways)
    return Said("other") if there_now == there_was else Said("elsewhere", there_now)


def _places(fate: Fate) -> frozenset[Ending]:
    """Where it arrives. Two routers on one network are one place: the hosts there are the
    same."""
    return frozenset(Ending("lan", HERE) if end.kind == "lan" else end
                     for end in fate.ends if end.kind in ARRIVES)


def faults(known: Known) -> tuple[Network, Destinations, dict[Ending, dict[Prefix, list[Node]]]]:
    """What is wrong in one snapshot: packets that go round, that a device hands to one with no
    route for them, or that it can't send because it has no way to the next hop. That nobody
    gets to an address on a port that is down is no fault of a path."""
    network = Network(known)
    every = Destinations(network)
    fates = Fates()
    seen: dict[int, list[tuple[Node, Ending]]] = {}
    found: dict[Ending, dict[Prefix, list[Node]]] = {}
    for prefix, (state,) in every:
        if state.mark not in seen:
            now = fates.of(state.actions)
            seen[state.mark] = [
                (node, end) for node in every.nodes
                if state.actions[node] is not NO_ROUTE
                for end in now[node].ends if end.lost and end.kind != "dropped"]
        for node, end in seen[state.mark]:
            if itself(end, prefix) is end:
                found.setdefault(end, {}).setdefault(prefix, []).append(node)
    return network, every, found


def unsure(networks: Sequence[Network]) -> list[Ending]:
    """The next hops that couldn't be put on one device."""
    return sorted({Ending("unsure", node, leg.interface, leg.address, leg.among)
                   for network in networks for node, table in network.known.tables.items()
                   for route in set(table.routes.values())
                   for leg in network.action(node, route) if leg.end == "unsure"},
                  key=lambda end: (in_order(end.node), end.interface, end.address or (0, 0)))

"""What there is to tell about a path, and about the ones that changed. For the commands and
for the pages of the GUI, which say the same thing."""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import NamedTuple

from .._words import count, either, suggest
from . import words
from .changes import HERE, Compared, Destinations, Group, Kind, itself
from .network import BITS, Known, Node, Prefix, address_of, holds, names, show
from .trace import ARRIVES, Ending, Trace, trace

TITLES: dict[Kind, str] = {
    "lost": "No longer arrives",
    "elsewhere": "Ends somewhere else",
    "fewer": "Has fewer ways",
    "other": "Goes another way to the same place",
    "more": "Has more ways",
    "found": "Arrives now, and didn't",
    "still": "Still doesn't arrive, but ends somewhere else",
    "unknown": "Can't be told",
}


# What someone asks for


def start(known: Known, device: str, vrf: str = "default") -> Node:
    if not (name := {name.casefold(): name for name in known.devices}.get(device.casefold())):
        raise ValueError(f"there is no device '{device}' in {known.name}"
                         f"{suggest(device, known.devices)}")
    if name in known.unread:
        raise ValueError(f"the routes of {name} aren't known: {known.unread[name]}")
    vrfs = sorted(its for of, its in known.tables if of == name)
    if vrf not in vrfs:
        raise ValueError(f"{name} has no routes in a VRF {vrf}. It has {either(vrfs, 'and')}"
                         if vrfs else f"{name} has no routing table")
    return name, vrf


def destination(text: str) -> tuple[int, int]:
    try:
        return address_of(text)
    except ValueError:
        if "/" in text:
            raise ValueError(f"a packet goes to one address, and {text} is more") from None
        raise


# One path


def arrives(ends: Iterable[Ending]) -> bool | None:
    """On every way, or as far as the snapshot goes. None: it can't be told."""
    if any(end.lost for end in ends):
        return False
    return True if all(end.kind in ARRIVES for end in ends) else None


def verdict(ends: Iterable[Ending]) -> str:
    kinds = {end.kind for end in ends}
    if any(end.lost for end in ends):
        some = "" if all(end.lost for end in ends) else " on some of its ways"
        return ("goes round in a loop" if "loop" in kinds else "doesn't arrive") + some
    return ("can't be followed to its end" if kinds - ARRIVES else
            "leaves the snapshot" if kinds & {"out", "vpn"} else "arrives")


def ways(number: int) -> str:
    return count(number, "way")


def line(found: Trace, gone: str, known: frozenset[Ending] = frozenset()) -> str:
    """'leaf1 > spine1 or spine2 > leaf3, directly connected on Vlan20': all the devices that
    are one step away, two steps, and so on. An end that is already ``known`` isn't told again."""
    hops = {hop.node: hop for hop in found.hops}
    loops = {name for end in found.fate.ends if end.kind == "loop" for name in end.among}
    steps, been, now, again = list[str](), set[Node](), [found.start], list[str]()
    while now or again:
        steps.append(words.some([*map(words.called, now), *again], last="or"))
        been |= set(now)
        legs = dict.fromkeys(leg.to for node in now for leg in hops[node].legs if leg.to)
        round_ = {node for node in legs if node in been and node[0] in loops}
        now = [node for node in legs if node not in round_]
        again = [f"{words.called(node)} again" for node in legs if node in round_]
    ends = {itself(end, (*found.address, BITS[found.address[0]])) for end in found.fate.ends}
    alone = len({end.node for end in ends}) == 1
    ends -= known | {end._replace(node=found.start) for end in known}
    told = sorted(words.told(end._replace(node=HERE) if alone else end, gone)
                  for end in ends if end.kind not in ("own", "loop"))
    return ", ".join(filter(None, (" > ".join(steps), words.some(told, last="or"))))


def table(found: Trace, known: Known) -> list[tuple[str, str, str]]:
    """A row for each way out of each device: the device, the route it goes by and where that
    leads. The first two are said once for a device."""
    rows: list[tuple[str, str, str]] = []
    for hop in found.hops:
        name = words.called(hop.node)
        route = f"{show(hop.prefix)} {hop.route.protocol}" if hop.prefix and hop.route else ""
        for leg in hop.legs:
            rows.append((name, route, words.where(leg) + words.why(leg, hop.node[0], known)))
            name = route = ""
    return rows


# The ones that changed


def ordered(found: Compared) -> dict[Kind, list[Group]]:
    """What is lost first, and of each kind what concerns the most paths."""
    kinds: dict[Kind, list[Group]] = {kind: [] for kind in TITLES}
    for group in sorted(found.groups, key=size, reverse=True):
        kinds[group.said.kind].append(group)
    return {kind: groups for kind, groups in kinds.items() if groups}


def size(group: Group) -> int:
    return sum(map(len, group.paths.values()))


def happened(group: Group) -> str:
    """'at spine2, no route, on some of its ways'. Empty where the kind says it all."""
    said = group.said
    if said.ways:
        return f"{ways(said.ways[1])} instead of {said.ways[0]:,}"
    if said.ends:
        return (f"{words.some(sorted(map(words.told, said.ends)), 'more ends')}"
                f"{', on some of its ways' if said.partly else ''}")
    return ""


def example(found: Compared, group: Group) -> tuple[Trace, Trace]:
    """The first path in a group, as it was and as it is."""
    prefix, nodes = next(iter(group.paths.items()))
    address = found.destinations.address_in(prefix)
    return trace(found.before, nodes[0], address), trace(found.after, nodes[0], address)


class Concerned(NamedTuple):
    """'10.1.0.0/24 and 10.255.0.4/32 (r1)', 'leaf1 and leaf2'"""

    destinations: str
    devices: str


def concerned(paths: dict[Prefix, list[Node]], every: Destinations,
              *known: Known) -> tuple[list[Concerned], int]:
    """The destinations of some paths, together for each set of devices they are looked at from.
    Also how many destinations are in the sets that were left out."""
    by_nodes: dict[tuple[Node, ...], list[Prefix]] = {}
    for prefix, nodes in paths.items():
        by_nodes.setdefault(tuple(nodes), []).append(prefix)
    sets = list(by_nodes.items())
    return ([Concerned(words.some(_called(prefixes, every, known)),
                       words.some(map(words.called, nodes)))
             for nodes, prefixes in sets[:words.SHOWN]],
            sum(len(prefixes) for _, prefixes in sets[words.SHOWN:]))


def _called(prefixes: list[Prefix], every: Destinations, known: Iterable[Known]) -> Iterator[str]:
    """A prefix stands for all that is in it, unless something in it isn't here."""
    here, whole = set(prefixes), None
    for prefix in prefixes:
        if whole and holds(whole, prefix):
            continue
        note = ""
        if prefix[2] == BITS[prefix[0]]:
            note = words.some(names(place.node[0] for one in known for has in (one.owners, one.down)
                               for place in has.get(prefix[:2], ())))
        elif all(longer in here for longer in every.networks_in(prefix)):
            whole = prefix
        else:
            note = "the rest of it" if prefix[2] else "everything else"
        yield f"{show(prefix)} ({note})" if note else show(prefix)

"""``pynsv trace`` and ``pynsv paths``: the path part on the command line."""
from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from ..checks.values import either, suggest
from ..snapshot import Snapshot
from .changes import HERE, Compared, Destinations, Group, Kind, compare, faults, itself, unsure
from .network import BITS, End, Known, Leg, Network, Node, Prefix, address_of, holds, names, show
from .trace import ARRIVES, Ending, Trace, trace

_SHOWN = 6      # how many of a long list to name
_GROUPS = 12    # and how many different things to tell about one kind of change
_TITLES: dict[Kind, str] = {
    "lost": "No longer arrives",
    "elsewhere": "Ends somewhere else",
    "fewer": "Has fewer ways",
    "other": "Goes another way to the same place",
    "more": "Has more ways",
    "found": "Arrives now, and didn't",
    "still": "Still doesn't arrive, but ends somewhere else",
    "unknown": "Can't be told",
}


def _load(path: str) -> Known:
    return Known(Snapshot.load(path), Path(path).name)


def _name(node: Node) -> str:
    return node[0] if node[1] == "default" else f"{node[0]} ({node[1]})"


def _count(number: int, what: str) -> str:
    return f"{number:,} {what}{'' if number == 1 else 's'}"


def _some(names: Iterable[str], what: str = "more", last: str = "and") -> str:
    listed = list(names)
    if len(listed) > _SHOWN + 1:        # never "and 1 more"
        listed = [*listed[:_SHOWN], f"{len(listed) - _SHOWN:,} {what}"]
    return either(listed, last) if listed else ""


def _where(leg: Leg | Ending, gone: str = "no longer has") -> str:
    """Where a device sends a packet: 'to spine1 (10.0.1.0 on Ethernet49)'"""
    on = f" on {leg.interface}" if leg.interface else ""
    to = f"to {show(leg.address)}{on}" if leg.address else f"out{on}"
    if isinstance(leg, Leg) and leg.to:
        return f"to {_name(leg.to)} ({to.removeprefix('to ').strip()})"
    them, all_of_them = _some(leg.among, last="or"), _some(leg.among)
    kind = leg.end if isinstance(leg, Leg) else leg.kind
    if not leg.address and kind in ("down", "gone"):    # the address that is looked for
        return f"{them} is down" if kind == "down" else f"{them} {gone} the address"
    return {
        "own": "has the address",
        "lan": f"directly connected{on}",
        "out": to,
        "vpn": f"into a VPN or another VRF{f', {to}' if leg.address else on}",
        "none": "no route",
        "dropped": "dropped",
        "unresolved": f"{to}, which it has no route to",
        "down": f"{to}, the address of {them}, which is down",
        "gone": f"{to}, which {them} {gone}",
        "unsure": f"{to}, which may be {them}",
        "unread": "its routes aren't known",
        "loop": f"round and round between {all_of_them}",
    }[kind or "unread"]


def _told(end: Ending, gone: str = "no longer has") -> str:
    where = _where(end, gone)
    if end.node == HERE or end.kind == "loop":
        return where
    return f"at {_name(end.node)}, {'which ' if end.kind == 'own' else ''}{where}"


def _line(found: Trace, gone: str, known: frozenset[Ending] = frozenset()) -> str:
    """'leaf1 > spine1 or spine2 > leaf3, directly connected on Vlan20': all the devices that
    are one step away, two steps, and so on. An end that is already ``known`` isn't told again."""
    hops = {hop.node: hop for hop in found.hops}
    loops = {name for end in found.fate.ends if end.kind == "loop" for name in end.among}
    steps, been, now, again = list[str](), set[Node](), [found.start], list[str]()
    while now or again:
        steps.append(_some([*map(_name, now), *again], last="or"))
        been |= set(now)
        legs = dict.fromkeys(leg.to for node in now for leg in hops[node].legs if leg.to)
        round_ = {node for node in legs if node in been and node[0] in loops}
        now = [node for node in legs if node not in round_]
        again = [f"{_name(node)} again" for node in legs if node in round_]
    ends = {itself(end, (*found.address, BITS[found.address[0]])) for end in found.fate.ends}
    alone = len({end.node for end in ends}) == 1
    ends -= known | {end._replace(node=found.start) for end in known}
    told = sorted(_told(end._replace(node=HERE) if alone else end, gone)
                  for end in ends if end.kind not in ("own", "loop"))
    return ", ".join(filter(None, (" > ".join(steps), _some(told, last="or"))))


def _ways(number: int) -> str:
    return _count(number, "way")


# One destination


def follow(path: str, device: str, destination: str, vrf: str, as_json: bool) -> int:
    """Follow a destination. 0: it arrives, or leaves the snapshot. 1: not on every way. 2: it
    can't be told."""
    known = _load(path)
    node, address = _start(known, device, vrf), _destination(destination)
    found = trace(Network(known), node, address)
    ends = found.fate.ends
    if as_json:
        print(json.dumps(_as_json(found), indent=2))
    else:
        ways = f", {_ways(found.fate.ways)}" if found.fate.ways > 1 else ""
        print(f"{show(address)} from {_name(node)} {_verdict(ends)}{ways}\n")
        print("\n".join(_table(found, known)))
    return {True: 0, False: 1, None: 2}[_arrives(ends)]


def _arrives(ends: Iterable[Ending]) -> bool | None:
    """On every way, or as far as the snapshot goes. None: it can't be told."""
    if any(end.lost for end in ends):
        return False
    return True if all(end.kind in ARRIVES for end in ends) else None


def _verdict(ends: Iterable[Ending]) -> str:
    kinds = {end.kind for end in ends}
    if any(end.lost for end in ends):
        some = "" if all(end.lost for end in ends) else " on some of its ways"
        return ("goes round in a loop" if "loop" in kinds else "doesn't arrive") + some
    return ("can't be followed to its end" if kinds - ARRIVES else
            "leaves the snapshot" if kinds & {"out", "vpn"} else "arrives")


def _start(known: Known, device: str, vrf: str) -> Node:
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


def _destination(text: str) -> tuple[int, int]:
    try:
        return address_of(text)
    except ValueError:
        if "/" in text:
            raise ValueError(f"a packet goes to one address, and {text} is more") from None
        raise


def _table(found: Trace, known: Known) -> Iterator[str]:
    """A line for each device on the way, and for each way out of it."""
    rows: list[tuple[str, str, str]] = []
    for hop in found.hops:
        name = _name(hop.node)
        route = f"{show(hop.prefix)} {hop.route.protocol}" if hop.prefix and hop.route else ""
        for leg in hop.legs:
            where = _where(leg)
            if leg.end == "unread":
                where += f": {known.unread.get(hop.node[0], 'it is not in the snapshot')}"
            rows.append((name, route, where))
            name = route = ""
    wide = [max(len(row[column]) for row in rows) for column in (0, 1)]
    for name, route, where in rows:
        yield f"  {name:<{wide[0]}}  {route:<{wide[1]}}  {where}".rstrip()


# All of them


def list_faults(path: str, as_json: bool) -> int:
    """List what is wrong in a snapshot. 0: nothing. 1: something. 2: nothing that can be seen,
    but not every path can be followed to its end."""
    known = _load(path)
    network, every, found = faults(known)
    doubts = unsure([network])
    answer = 1 if found else 2 if known.unread or doubts else 0
    if as_json:
        print(json.dumps({
            "snapshot": known.name, "destinations": len(every), "not_read": known.unread,
            "faults": [{**_end_json(end), "paths": _paths_json(paths)}
                       for end, paths in found.items()],
            "unsure": [_end_json(end) for end in doubts]}, indent=2))
        return answer
    print(f"{known.name}: {_count(len(every), 'destination')} from "
          f"{_count(len({device for device, _ in known.tables}), 'device')}, "
          + (_count(len(found), "fault") if found else
             "nothing wrong that can be seen" if answer else "nothing wrong"))
    titles = {"loop": "Goes round in a loop", "none": "Sent to a device that has no route for it",
              "unresolved": "Sent to a next hop that the device has no route to",
              "down": "Sent to an address on a port that is down"}
    for kind, title in titles.items():
        some = [(end, paths) for end, paths in found.items() if end.kind == kind]
        if some:
            print(f"\n{title}")
        for end, paths in some:
            print(f"  {_told(end)}")
            print("\n".join(_from(paths, every, known)))
    _doubts(doubts, known.unread, "Not read")
    return answer


def list_changes(old: str, new: str, as_json: bool) -> int:
    """List the paths that changed. 0: none. 1: some. 2: none that is known of, but not all could
    be compared."""
    before, after = _load(old), _load(new)
    found = compare(before, after)
    order = {kind: number for number, kind in enumerate(_TITLES)}
    found.groups.sort(key=lambda group: (order[group.said.kind], -_size(group)))
    changed = [group for group in found.groups if group.said.kind != "unknown"]
    answer = 1 if changed else 2 if found.groups or found.missing else 0
    doubts = unsure([found.before, found.after])
    if as_json:
        print(json.dumps({
            "before": before.name, "after": after.name, "destinations": len(found.destinations),
            "not_compared": found.missing,
            "changes": [_group_json(found, group) for group in found.groups],
            "unsure": [_end_json(end) for end in doubts]}, indent=2))
        return answer
    number = sum(len(nodes) for group in changed for nodes in group.paths.values())
    print(f"{before.name} to {after.name}: "
          f"{_count(len(found.destinations), 'destination')} from "
          f"{_count(len({device for device, _ in found.starts}), 'device')}, "
          + (f"{_count(number, 'path')} changed" if number else
             "no change that can be seen" if answer else "every path is the same"))
    for kind, title in _TITLES.items():
        some = [group for group in found.groups if group.said.kind == kind]
        if some:
            print(f"\n{title} ({_count(sum(map(_size, some)), 'path')})")
        for group in some[:_GROUPS]:
            print("\n".join(_group(found, group)))
        if rest := some[_GROUPS:]:
            print(f"  and {_count(sum(map(_size, rest)), 'more path')} in "
                  f"{_count(len(rest), 'other group')}, which --json lists")
    _doubts(doubts, found.missing, "Not compared")
    return answer


def _size(group: Group) -> int:
    return sum(map(len, group.paths.values()))


def _group(found: Compared, group: Group) -> Iterator[str]:
    said, (before, now) = group.said, _example(found, group)
    if said.ways:
        yield f"  {_ways(said.ways[1])} instead of {said.ways[0]:,}"
    elif said.ends:
        yield (f"  {_some(sorted(map(_told, said.ends)), 'more ends')}"
               f"{', on some of its ways' if said.partly else ''}")
    yield from _from(group.paths, found.destinations, found.before.known, found.after.known)
    address = show(now.address)
    yield f"      {address} before: {_line(before, 'did not have')}"
    yield f"      {address} now:    {_line(now, 'no longer has', said.ends)}"


def _example(found: Compared, group: Group) -> tuple[Trace, Trace]:
    """The first path in a group, as it was and as it is."""
    prefix, nodes = next(iter(group.paths.items()))
    address = found.destinations.address_in(prefix)
    return trace(found.before, nodes[0], address), trace(found.after, nodes[0], address)


def _from(paths: dict[Prefix, list[Node]], every: Destinations, *known: Known) -> Iterator[str]:
    """'10.1.0.0/24 and 10.255.0.4/32 (r1) from leaf1 and leaf2', a line for each set of
    devices."""
    by_nodes: dict[tuple[Node, ...], list[Prefix]] = {}
    for prefix, nodes in paths.items():
        by_nodes.setdefault(tuple(nodes), []).append(prefix)
    lines = list(by_nodes.items())
    for nodes, prefixes in lines[:_SHOWN]:
        yield f"    {_some(_called(prefixes, every, known))} from {_some(map(_name, nodes))}"
    if rest := sum(len(prefixes) for _, prefixes in lines[_SHOWN:]):
        yield f"    and {_count(rest, 'more destination')}"


def _called(prefixes: list[Prefix], every: Destinations, known: Iterable[Known]) -> Iterator[str]:
    """A prefix stands for all that is in it, unless something in it isn't here."""
    here, whole = set(prefixes), None
    for prefix in prefixes:
        if whole and holds(whole, prefix):
            continue
        note = ""
        if prefix[2] == BITS[prefix[0]]:
            note = _some(names(place.node[0] for one in known for has in (one.owners, one.down)
                               for place in has.get(prefix[:2], ())))
        elif all(longer in here for longer in every.networks_in(prefix)):
            whole = prefix
        else:
            note = "the rest of it" if prefix[2] else "everything else"
        yield f"{show(prefix)} ({note})" if note else show(prefix)


def _doubts(ends: list[Ending], missing: dict[str, str], title: str) -> None:
    if ends:
        print("\nNot followed, because it can't be told which device has the next hop")
        print("\n".join(f"  {_told(end)}" for end in ends[:_SHOWN]))
        if rest := ends[_SHOWN:]:
            print(f"  and {len(rest):,} more")
    if missing:
        print(f"\n{title}")
        print("\n".join(f"  {device}: {why}" for device, why in sorted(missing.items())))


# As JSON


# What the devices are that an end names besides its own.
_AMONG: dict[End, str] = {"loop": "devices", "unsure": "could_be", "down": "belongs_to",
                          "gone": "belonged_to"}


def _node_json(node: Node) -> dict[str, str]:
    return {"device": node[0], "vrf": node[1]}


def _end_json(end: Ending) -> dict[str, Any]:
    found: dict[str, Any] = {"end": end.kind}
    if end.node != HERE:
        found |= _node_json(end.node)
    if end.interface:
        found["interface"] = end.interface
    if end.address:
        found["address"] = show(end.address)
    if end.among:
        found[_AMONG[end.kind]] = list(end.among)
    return found


def _as_json(found: Trace) -> dict[str, Any]:
    ends = found.fate.ends
    return {
        "from": _node_json(found.start),
        "destination": show(found.address),
        "arrives": _arrives(ends),
        "ways": found.fate.ways,
        "ends": [_end_json(end) for end in sorted(ends, key=lambda end: (end.node, str(end)))],
        "hops": [{
            **_node_json(hop.node),
            "prefix": show(hop.prefix) if hop.prefix else None,
            "protocol": hop.route.protocol if hop.route else None,
            "next": [{**(_node_json(leg.to) if leg.to else {"end": leg.end}),
                      "interface": leg.interface or None,
                      "address": show(leg.address) if leg.address else None}
                     for leg in hop.legs]} for hop in found.hops]}


def _paths_json(paths: dict[Prefix, list[Node]]) -> list[dict[str, Any]]:
    return [{"destination": show(prefix), "from": [_node_json(node) for node in nodes]}
            for prefix, nodes in paths.items()]


def _group_json(found: Compared, group: Group) -> dict[str, Any]:
    said, (before, now) = group.said, _example(found, group)
    return {"kind": said.kind, "partly": said.partly,
            "ways": {"before": said.ways[0], "now": said.ways[1]} if said.ways else None,
            "ends": [_end_json(end) for end in sorted(said.ends, key=str)],
            "paths": _paths_json(group.paths),
            "example": {"before": _as_json(before), "now": _as_json(now)}}

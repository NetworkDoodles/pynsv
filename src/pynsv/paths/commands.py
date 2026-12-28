"""``pynsv trace`` and ``pynsv paths``: the path part on the command line."""
from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .._words import count
from ..snapshot import Snapshot
from . import told, words
from .changes import HERE, Compared, Destinations, Group, compare, faults, unsure
from .network import End, Known, Network, Node, Prefix, show
from .trace import Ending, Trace, trace

_GROUPS = 12    # how many different things to tell about one kind of change


def _load(path: str) -> Known:
    return Known(Snapshot.load(path), Path(path).name)


# One destination


def follow(path: str, device: str, destination: str, vrf: str, as_json: bool) -> int:
    """Follow a destination. 0: it arrives, or leaves the snapshot. 1: not on every way. 2: it
    can't be told."""
    known = _load(path)
    node, address = told.start(known, device, vrf), told.destination(destination)
    found = trace(Network(known), node, address)
    ends = found.fate.ends
    if as_json:
        print(json.dumps(_as_json(found), indent=2))
    else:
        ways = f", {told.ways(found.fate.ways)}" if found.fate.ways > 1 else ""
        print(f"{show(address)} from {words.called(node)} {told.verdict(ends)}{ways}\n")
        rows = told.table(found, known)
        wide = [max(len(row[column]) for row in rows) for column in (0, 1)]
        for name, route, where in rows:
            print(f"  {name:<{wide[0]}}  {route:<{wide[1]}}  {where}".rstrip())
    return {True: 0, False: 1, None: 2}[told.arrives(ends)]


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
    print(f"{known.name}: {count(len(every), 'destination')} from "
          f"{count(len({device for device, _ in known.tables}), 'device')}, "
          + (count(len(found), "fault") if found else
             "nothing wrong that can be seen" if answer else "nothing wrong"))
    titles = {"loop": "Goes round in a loop", "none": "Sent to a device that has no route for it",
              "unresolved": "Sent to a next hop that the device has no route to",
              "down": "Sent to an address on a port that is down"}
    for kind, title in titles.items():
        some = [(end, paths) for end, paths in found.items() if end.kind == kind]
        if some:
            print(f"\n{title}")
        for end, paths in some:
            print(f"  {words.told(end)}")
            print("\n".join(_from(paths, every, known)))
    _doubts(doubts, known.unread, "Not read")
    return answer


def list_changes(old: str, new: str, as_json: bool) -> int:
    """List the paths that changed. 0: none. 1: some. 2: none that is known of, but not all could
    be compared."""
    before, after = _load(old), _load(new)
    found = compare(before, after)
    kinds = told.ordered(found)
    changed = [group for kind in kinds if kind != "unknown" for group in kinds[kind]]
    answer = 1 if changed else 2 if found.groups or found.missing else 0
    doubts = unsure([found.before, found.after])
    if as_json:
        print(json.dumps({
            "before": before.name, "after": after.name, "destinations": len(found.destinations),
            "not_compared": found.missing,
            "changes": [_group_json(found, group) for some in kinds.values() for group in some],
            "unsure": [_end_json(end) for end in doubts]}, indent=2))
        return answer
    number = sum(map(told.size, changed))
    print(f"{before.name} to {after.name}: "
          f"{count(len(found.destinations), 'destination')} from "
          f"{count(len({device for device, _ in found.starts}), 'device')}, "
          + (f"{count(number, 'path')} changed" if number else
             "no change that can be seen" if answer else "every path is the same"))
    for kind, some in kinds.items():
        print(f"\n{told.TITLES[kind]} ({count(sum(map(told.size, some)), 'path')})")
        for group in some[:_GROUPS]:
            print("\n".join(_group(found, group)))
        if rest := some[_GROUPS:]:
            print(f"  and {count(sum(map(told.size, rest)), 'more path')} in "
                  f"{count(len(rest), 'other group')}, which --json lists")
    _doubts(doubts, found.missing, "Not compared")
    return answer


def _group(found: Compared, group: Group) -> Iterator[str]:
    before, now = told.example(found, group)
    if happened := told.happened(group):
        yield f"  {happened}"
    yield from _from(group.paths, found.destinations, found.before.known, found.after.known)
    address = show(now.address)
    yield f"      {address} before: {told.line(before, 'did not have')}"
    yield f"      {address} now:    {told.line(now, 'no longer has', group.said.ends)}"


def _from(paths: dict[Prefix, list[Node]], every: Destinations, *known: Known) -> Iterator[str]:
    """'10.1.0.0/24 and 10.255.0.4/32 (r1) from leaf1 and leaf2', a line for each set of
    devices."""
    sets, rest = told.concerned(paths, every, *known)
    for one in sets:
        yield f"    {one.destinations} from {one.devices}"
    if rest:
        yield f"    and {count(rest, 'more destination')}"


def _doubts(ends: list[Ending], missing: dict[str, str], title: str) -> None:
    if ends:
        print("\nNot followed, because it can't be told which device has the next hop")
        print("\n".join(f"  {words.told(end)}" for end in ends[:words.SHOWN]))
        if rest := ends[words.SHOWN:]:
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
        "arrives": told.arrives(ends),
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
    said, (before, now) = group.said, told.example(found, group)
    return {"kind": said.kind, "partly": said.partly,
            "ways": {"before": said.ways[0], "now": said.ways[1]} if said.ways else None,
            "ends": [_end_json(end) for end in sorted(said.ends, key=str)],
            "paths": _paths_json(group.paths),
            "example": {"before": _as_json(before), "now": _as_json(now)}}

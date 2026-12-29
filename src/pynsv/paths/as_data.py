"""Paths as plain data, for ``--json`` and for the MCP server."""
from __future__ import annotations

from typing import Any

from . import told
from .changes import HERE, Compared, Group
from .network import End, Node, Prefix, show
from .trace import Ending, Trace

# What the devices are that an end names besides its own.
_AMONG: dict[End, str] = {"loop": "devices", "unsure": "could_be", "down": "belongs_to",
                          "gone": "belonged_to"}


def node_data(node: Node) -> dict[str, str]:
    return {"device": node[0], "vrf": node[1]}


def end_data(end: Ending) -> dict[str, Any]:
    found: dict[str, Any] = {"end": end.kind}
    if end.node != HERE:
        found |= node_data(end.node)
    if end.interface:
        found["interface"] = end.interface
    if end.address:
        found["address"] = show(end.address)
    if end.among:
        found[_AMONG[end.kind]] = list(end.among)
    return found


def trace_data(found: Trace) -> dict[str, Any]:
    ends = found.fate.ends
    return {
        "from": node_data(found.start),
        "destination": show(found.address),
        "arrives": told.arrives(ends),
        "ways": found.fate.ways,
        "ends": [end_data(end) for end in sorted(ends, key=lambda end: (end.node, str(end)))],
        "hops": [{
            **node_data(hop.node),
            "prefix": show(hop.prefix) if hop.prefix else None,
            "protocol": hop.route.protocol if hop.route else None,
            "next": [{**(node_data(leg.to) if leg.to else {"end": leg.end}),
                      "interface": leg.interface or None,
                      "address": show(leg.address) if leg.address else None}
                     for leg in hop.legs]} for hop in found.hops]}


def paths_data(paths: dict[Prefix, list[Node]]) -> list[dict[str, Any]]:
    return [{"destination": show(prefix), "from": [node_data(node) for node in nodes]}
            for prefix, nodes in paths.items()]


def group_data(found: Compared, group: Group) -> dict[str, Any]:
    said, (before, now) = group.said, told.example(found, group)
    return {"kind": said.kind, "partly": said.partly,
            "ways": {"before": said.ways[0], "now": said.ways[1]} if said.ways else None,
            "ends": [end_data(end) for end in sorted(said.ends, key=str)],
            "paths": paths_data(group.paths),
            "example": {"before": trace_data(before), "now": trace_data(now)}}

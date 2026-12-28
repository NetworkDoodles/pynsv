"""What is said of the end of a path, for the commands and for checks."""
from __future__ import annotations

from collections.abc import Iterable

from .._words import either
from .changes import HERE
from .network import Known, Leg, Node, show
from .trace import Ending

SHOWN = 6       # how many of a long list to name


def called(node: Node) -> str:
    """'r1', or 'r1 (RED)' in a VRF"""
    return node[0] if node[1] == "default" else f"{node[0]} ({node[1]})"


def some(names: Iterable[str], what: str = "more", last: str = "and") -> str:
    listed = list(names)
    if len(listed) > SHOWN + 1:        # never "and 1 more"
        listed = [*listed[:SHOWN], f"{len(listed) - SHOWN:,} {what}"]
    return either(listed, last) if listed else ""


def where(leg: Leg | Ending, gone: str = "no longer has") -> str:
    """Where a device sends a packet: 'to spine1 (10.0.1.0 on Ethernet49)'"""
    on = f" on {leg.interface}" if leg.interface else ""
    to = f"to {show(leg.address)}{on}" if leg.address else f"out{on}"
    if isinstance(leg, Leg) and leg.to:
        return f"to {called(leg.to)} ({to.removeprefix('to ').strip()})"
    them, all_of_them = some(leg.among, last="or"), some(leg.among)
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


def why(leg: Leg | Ending, device: str, known: Known) -> str:
    """What to add if a path can't be followed because of a device that wasn't read: ': it timed
    out'"""
    kind = leg.end if isinstance(leg, Leg) else leg.kind
    if kind == "unread":
        return f": {known.unread.get(device, 'it is not in the snapshot')}"
    if kind == "unsure" and all(name in known.unread for name in leg.among):
        return f": {some(dict.fromkeys(known.unread[name] for name in leg.among))}"
    return ""


def told(end: Ending, gone: str = "no longer has") -> str:
    """The same with the device: 'at leaf2, directly connected on Vlan20'"""
    said = where(end, gone)
    if end.node == HERE or end.kind == "loop":
        return said
    return f"at {called(end.node)}, {'which ' if end.kind == 'own' else ''}{said}"

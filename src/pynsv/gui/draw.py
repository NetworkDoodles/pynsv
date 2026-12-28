"""A path as a picture: the devices a packet can pass, step by step from left to right, and
where each way ends. The colours are in the style sheet, and every colour has words with it."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from html import escape

from markupsafe import Markup

from ..paths import words
from ..paths.network import End, Known, Leg, Node, show
from ..paths.trace import Trace

MOST = 40           # devices. A picture of more says less than the table
WIDE, HIGH, END = 158, 48, 218      # of a device, and how wide an end is
ACROSS, DOWN = 118, 20              # between two of them
EDGE = 6                            # around the whole picture

_ENDS: dict[End, tuple[str, str]] = {
    "own": ("green", "Arrives"), "lan": ("green", "Arrives"),
    "out": ("cyan", "Leaves the snapshot"), "vpn": ("cyan", "Leaves this table"),
    "none": ("red", "No route"), "dropped": ("red", "Dropped"),
    "unresolved": ("red", "Next hop without a route"), "down": ("red", "Port is down"),
    "gone": ("red", "Address is gone"), "unsure": ("amber", "Can't be told"),
    "unread": ("amber", "Not read"), "loop": ("red", "Goes round")}
_SHORT = {"gigabitethernet": "Gi", "tengigabitethernet": "Te", "twentyfivegige": "Twe",
          "fortygigabitethernet": "Fo", "hundredgige": "Hu", "ethernet": "Eth",
          "port-channel": "Po", "loopback": "Lo", "management": "Ma", "tunnel": "Tu"}


def short(interface: str) -> str:
    """'Gi0/0/1' for GigabitEthernet0/0/1. The table under the picture has the whole name."""
    kind, rest = re.fullmatch(r"([A-Za-z-]*)(.*)", interface, re.DOTALL).groups()  # type: ignore
    name = _SHORT.get(kind.lower(), kind) + rest
    return name if len(name) <= 15 else name[:14] + "…"


@dataclass
class _Box:
    """A device, or an end."""

    column: int
    title: str
    note: str
    look: str = "box"
    wide: int = WIDE
    top: float = 0
    into: list[_Box] = field(default_factory=list)      # what comes before it

    @property
    def left(self) -> int:
        return EDGE + self.column * (WIDE + ACROSS)

    @property
    def middle(self) -> float:
        return self.top + HIGH / 2


@dataclass
class _Line:
    start: _Box
    end: _Box
    label: str
    look: str


def picture(found: Trace, known: Known, other: Trace | None = None, change: str = "") -> Markup:
    """The drawing as SVG, or nothing if there are too many devices for one.

    With ``other``, what isn't in that one gets ``change`` as its look: 'lost' or 'new'.
    """
    if len(found.hops) > MOST:
        return Markup("")
    order, legs = _order(found), {hop.node: hop.legs for hop in found.hops}
    columns = dict.fromkeys(order, 0)
    for node in order:
        for leg in legs[node]:
            if leg.to and order[leg.to] > order[node]:
                columns[leg.to] = max(columns[leg.to], columns[node] + 1)
    there = _parts(other) if other else set()
    boxes = {hop.node: _Box(
        columns[hop.node], words.called(hop.node),
        f"{show(hop.prefix)} {hop.route.protocol}" if hop.prefix and hop.route else "",
        look="start box" if hop.node == found.start else "box") for hop in found.hops}
    ends: dict[tuple[str, str], _Box] = {}
    lines: list[_Line] = []
    for hop in found.hops:
        box = boxes[hop.node]
        for leg in hop.legs:
            fresh = f" {change}" if other and _part(hop.node, leg) not in there else ""
            if leg.to:
                back = order[leg.to] <= order[hop.node]
                target, look = boxes[leg.to], "back" if back else ""
                if not back:
                    target.into.append(box)
            else:
                look, title = _ENDS[leg.end or "unread"]
                said = words.where(leg) + words.why(leg, hop.node[0], known)
                key = (words.called(hop.node), title + said)
                if key not in ends:
                    ends[key] = _Box(box.column + 1, title, said if said != title.lower() else "",
                                     f"end {look}", END, into=[box])
                target = ends[key]
            label = short(leg.interface) if leg.interface else ""
            lines.append(_Line(box, target, label, f"{look}{fresh}".strip()))
    every = [*boxes.values(), *ends.values()]
    high = _arrange(every)
    wide = max(box.left + box.wide for box in every) + EDGE
    said = f"The way from {words.called(found.start)} to {show(found.address)}"
    return Markup(
        f'<svg class="path" viewBox="0 0 {wide} {high:g}" width="{wide}" height="{high:g}" '
        f'role="img" aria-label="{escape(said)}">'
        + "".join(map(_draw_line, lines)) + "".join(map(_draw_box, every)) + "</svg>")


def _order(found: Trace) -> dict[Node, int]:
    """Every device after all that lead to it, except where a packet comes back to one."""
    legs = {hop.node: [leg.to for leg in hop.legs if leg.to] for hop in found.hops}
    done: list[Node] = []
    been = {found.start}
    ahead = [(found.start, iter(legs[found.start]))]
    while ahead:
        node, rest = ahead[-1]
        if (there := next((to for to in rest if to not in been), None)) is None:
            done.append(node)
            ahead.pop()
        else:
            been.add(there)
            ahead.append((there, iter(legs[there])))
    return {node: number for number, node in enumerate(reversed(done))}


def _part(node: Node, leg: Leg) -> tuple[Node, Node | None, str, str]:
    return node, leg.to, leg.interface or "", leg.end or ""


def _parts(found: Trace) -> set[tuple[Node, Node | None, str, str]]:
    return {_part(hop.node, leg) for hop in found.hops for leg in hop.legs}


def _arrange(boxes: Iterable[_Box]) -> float:
    """Put the boxes of each column under each other, near what leads to them. Returns how
    high it all is."""
    columns: dict[int, list[_Box]] = {}
    for box in boxes:
        columns.setdefault(box.column, []).append(box)
    most = max(map(len, columns.values()))
    high = most * HIGH + (most - 1) * DOWN
    for _, some in sorted(columns.items()):
        some.sort(key=lambda box: sum(one.middle for one in box.into) / len(box.into)
                  if box.into else 0)
        top = EDGE + (high - len(some) * HIGH - (len(some) - 1) * DOWN) / 2
        for number, box in enumerate(some):
            box.top = top + number * (HIGH + DOWN)
    return high + 2 * EDGE


def _draw_box(box: _Box) -> str:
    title = f'<text class="title" x="12" y="{20 if box.note else 29}">{_cut(box.title, box)}</text>'
    note = f'<text class="note" x="12" y="37">{_cut(box.note, box)}</text>' if box.note else ""
    full = f"<title>{escape(box.title)}: {escape(box.note)}</title>" if box.note else ""
    return (f'<g class="{box.look}" transform="translate({box.left} {box.top:g})">{full}'
            f'<rect width="{box.wide}" height="{HIGH}" rx="9"/>{title}{note}</g>')


def _cut(text: str, box: _Box) -> str:
    """As much of a text as fits. The rest is in the tooltip and in the table."""
    room = (box.wide - 20) // 7
    return escape(text if len(text) <= room else text[:room - 1] + "…")


def _draw_line(line: _Line) -> str:
    x1, y1 = line.start.left + line.start.wide, line.start.middle
    x2, y2 = line.end.left - 7, line.end.middle
    if "back" in line.look:     # round the outside, to where the packet has been before
        x2 = line.end.left + WIDE / 2
        low = max(y1, y2) + HIGH / 2 + DOWN - 4
        way = (f"M{x1:g} {y1:g}C{x1 + 40:g} {y1:g} {x1 + 40:g} {low:g} {(x1 + x2) / 2:g} {low:g}"
               f"S{x2:g} {low:g} {x2:g} {line.end.top + HIGH + 7:g}")
        tip = f"M{x2 - 4:g} {line.end.top + HIGH + 8:g}h8l-4-7z"
        at = ((x1 + x2) / 2, low - 5)
    else:
        bend = (x2 - x1) / 2
        way = f"M{x1:g} {y1:g}C{x1 + bend:g} {y1:g} {x2 - bend:g} {y2:g} {x2:g} {y2:g}"
        tip = f"M{x2:g} {y2 - 4:g}v8l7-4z"
        at = (x1 + (x2 - x1) * .36, y1 + (y2 - y1) * .29 - 5)
    label = (f'<text x="{at[0]:g}" y="{at[1]:g}" text-anchor="middle">{escape(line.label)}</text>'
             if line.label else "")
    return (f'<g class="line {line.look}"><path class="way" d="{way}"/><path class="tip" '
            f'd="{tip}"/>{label}</g>')

"""Lists of firewall rules: which rules can never match, and what a change of rules does.

Nothing here knows a vendor. A rule list is read from the top and the first rule that matches
decides, as every firewall does it.

Some rules can't be judged from the config alone: one that only counts during a time range,
say, or for a DNS name. Such a rule has two boxes: ``most``, what it could match, and ``sure``,
what it certainly does. An answer that hangs on the difference says so.

And some rules only say who decides: ``inspect``. Whatever that is may allow the connection, block
it, or go on to the next rule, because it goes by something this list doesn't have.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from difflib import SequenceMatcher
from typing import Literal

from .ranges import (
    ANY,
    ANY4,
    ANY6,
    ANY_PORT,
    ANY_SERVICE,
    ICMP,
    TCP,
    UDP,
    Ranges,
    address,
    holds,
    merge,
    overlap,
    show_addresses,
    show_ports,
    show_services,
)

Verdict = Literal["allowed", "blocked", "unsure"]
Services = tuple[tuple[Ranges, Ranges], ...]        # (service, source port), one or the other


@dataclass(frozen=True)
class Match:
    """The traffic a rule is about. An interface set of None is every interface."""
    source: Ranges = ANY
    destination: Ranges = ANY
    services: Services = ((ANY_SERVICE, ANY_PORT),)
    arrives: frozenset[str] | None = None
    leaves: frozenset[str] | None = None


@dataclass(frozen=True)
class Rule:
    action: Literal["allow", "block", "inspect"]    # inspect: something else decides, or goes on
    text: str
    most: Match
    sure: Match | None                              # None: nothing is certain
    unsure: tuple[str, ...] = ()                    # what about it the config doesn't tell
    acl: str = ""
    line: int = 0
    name: str = ""
    rule_id: int | None = None
    hits: int | None = field(default=None, compare=False)
    built_in: bool = False                          # what the firewall does without a rule

    @property
    def key(self) -> tuple[object, ...]:
        """The rule as someone wrote it, which can be several entries in a list."""
        return ("id", self.rule_id) if self.rule_id is not None else (self.acl, self.line)

    @property
    def doubt(self) -> str:
        return f"{self.label}: {'; '.join(self.unsure)}"

    @property
    def label(self) -> str:
        if self.built_in:
            return self.text
        where = f"{self.acl} line {self.line}" if self.rule_id is None else f"rule {self.rule_id}"
        return f"{self.name} ({where})" if self.name else where


@dataclass(frozen=True)
class Packet:
    """The first packet of a connection. None is something we don't know about it."""
    source: int
    destination: int
    service: int
    source_port: int | None = None
    arrives: str | None = None
    leaves: str | None = None


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    rule: Rule                                      # the first one that certainly matches
    depends_on: tuple[Rule, ...]                    # what can make it come out otherwise
    last: Rule                                      # what decides if none of those does


def _matches(match: Match | None, packet: Packet, certain: bool) -> bool:
    """Whether a packet fits. What we don't know of it fits if we only ask whether it could."""
    def interface(names: frozenset[str] | None, name: str | None) -> bool:
        return names is None or (not certain if name is None else name in names)

    def port(ports: Ranges) -> bool:
        number = packet.source_port
        return ports == ANY_PORT or (not certain if number is None else holds(ports, number))

    return (match is not None
            and interface(match.arrives, packet.arrives) and interface(match.leaves, packet.leaves)
            and holds(match.source, packet.source)
            and holds(match.destination, packet.destination)
            and any(holds(service, packet.service) and port(ports)
                    for service, ports in match.services))


def decide(rules: Sequence[Rule], packet: Packet) -> Decision:
    """What the list does with a packet. The last rule has to match everything."""
    first, last, matter = _deciding(rules, packet)
    verdict: Verdict = "unsure" if matter else \
        "allowed" if rules[last].action == "allow" else "blocked"
    return Decision(verdict, rules[first], tuple(rules[at] for at in matter), rules[last])


def _deciding(rules: Sequence[Rule], packet: Packet) -> tuple[int, int, list[int]]:
    """The first rule that certainly matches, the one where it certainly ends, and the ones on the
    way there that can make a difference."""
    can: list[int] = []
    first = -1
    for at, rule in enumerate(rules):
        if not _matches(rule.most, packet, certain=False):
            continue
        if _matches(rule.sure, packet, certain=True):
            first = at if first < 0 else first
            if rule.action != "inspect":
                matter, says = [], {rule.action}
                for other in reversed(can):
                    if rules[other].action == "inspect" or says != {rules[other].action}:
                        matter.insert(0, other)
                    says.add(rules[other].action)
                return first, at, matter
        can.append(at)
    raise ValueError("the last rule of a list has to match everything")


# ---- boxes -------------------------------------------------------------------------------

# One range set per axis: arrives, leaves, source, destination, service, source port. All of a
# box is IPv4 or all of it IPv6, because no packet goes from one to the other.
Box = tuple[Ranges, ...]
Place = tuple[tuple[int, int], ...]     # on each axis, a stretch where nothing changes
Point = list[int]


class _Interfaces:
    """Interface names as numbers. 0 stands for every interface no rule names."""

    def __init__(self, *lists: Sequence[Rule]) -> None:
        names = {name for rules in lists for rule in rules for match in (rule.most, rule.sure)
                 if match for side in (match.arrives, match.leaves) for name in side or ()}
        self.names = ["another interface", *sorted(names)]
        self._numbers = {name: number for number, name in enumerate(self.names) if number}

    def ranges(self, names: frozenset[str] | None) -> Ranges:
        if names is None:
            return ((0, len(self.names) - 1),)
        return tuple((n, n) for n in sorted(self._numbers[name] for name in names))

    def show(self, ranges: Ranges) -> str:
        if ranges == self.ranges(None):
            return ""
        return ", ".join(self.names[n] for low, high in ranges for n in range(low, high + 1))

    def packet(self, point: Point) -> Packet:
        arrives, leaves, source, destination, service, port = point
        return Packet(source, destination, service, port, self.names[arrives], self.names[leaves])


# What an example is made of, where any address or any port will do.
_HOSTS = [address(a) for a in ("198.51.100.10", "2001:db8::10", "2001:db8::20", "203.0.113.20")]
_LIKED = ((), (), _HOSTS, _HOSTS[::-1],
          (TCP << 16 | 443, TCP << 16 | 80, UDP << 16 | 53, ICMP << 16 | 8 << 8), (40000,))


def _boxes(match: Match | None, interfaces: _Interfaces) -> Iterator[Box]:
    if match is None:
        return
    arrives, leaves = interfaces.ranges(match.arrives), interfaces.ranges(match.leaves)
    for family in (ANY4, ANY6):
        source, destination = overlap(match.source, family), overlap(match.destination, family)
        if arrives and leaves and source and destination:
            for service, port in match.services:
                if service and port:
                    yield arrives, leaves, source, destination, service, port


class _TooHard(Exception):
    """More work than an answer is worth."""


class _Cover:
    """A pile of boxes that can say whether another box is hidden under some of them.

    Each axis is cut wherever a box begins or ends. Between two cuts nothing changes, so it is
    enough to look at one place there, and to know which boxes lie over it: one bit for each.
    """

    def __init__(self, boxes: Sequence[Box]) -> None:
        self._boxes = boxes
        self._axes: list[tuple[list[int], list[int]]] = []
        for axis in range(6):
            flips: dict[int, int] = {}
            for number, box in enumerate(boxes):
                for low, high in box[axis]:
                    flips[low] = flips.get(low, 0) ^ (1 << number)
                    flips[high + 1] = flips.get(high + 1, 0) ^ (1 << number)
            cuts, over, now = sorted(flips), [], 0
            for cut in cuts:
                now ^= flips[cut]
                over.append(now)
            self._axes.append((cuts, over))

    def _places(self, axis: int, ranges: Ranges, among: int) -> dict[int, tuple[int, int]]:
        """Every different set of boxes that lies over these ranges, and a stretch it does."""
        cuts, over = self._axes[axis]
        found: dict[int, tuple[int, int]] = {}
        for low, high in ranges:
            at = bisect_right(cuts, low) - 1
            while low <= high:
                end = min(high, cuts[at + 1] - 1) if at + 1 < len(cuts) else high
                found.setdefault(over[at] & among if at >= 0 else 0, (low, end))
                low, at = end + 1, at + 1
        return found

    def _over(self, axis: int, number: int) -> int:
        cuts, over = self._axes[axis]
        at = bisect_right(cuts, number) - 1
        return over[at] if at >= 0 else 0

    def example(self, box: Box, among: int, place: Place) -> Point:
        """A point of that place, or of one just like it that says more to a reader."""
        point = []
        for axis, (low, high) in enumerate(place):
            here = self._over(axis, low) & among
            usual = high if axis < 2 else low + 1 if high - low > 1 and low % 256 == 0 else low
            point.append(next((n for n in _LIKED[axis] if holds(box[axis], n)
                               and self._over(axis, n) & among == here), usual))
        return point

    def touching(self, box: Box, among: int) -> int:
        """The boxes that have something in common with this one."""
        for axis, ranges in enumerate(box):
            here = 0
            for boxes in self._places(axis, ranges, among):
                here |= boxes
            among &= here
        return among

    def gap(self, box: Box, among: int, pairs: Sequence[tuple[int, int]] = (),
            effort: int = 200_000) -> tuple[Place | None, set[int]]:
        """A place in the box that none of those boxes covers, if there is one.

        If there is none, the second answer names boxes that cover it between them. A pair is two
        sets of boxes that only cover a place together if the other one of the two doesn't.
        """
        paired = 0
        for one, other in pairs:
            paired |= one | other
        places = [self._places(axis, ranges, among) for axis, ranges in enumerate(box)]
        anywhere = [next(iter(found.values())) for found in places]
        for axis, found in enumerate(places):
            if 0 in found:
                return tuple(found[0] if a == axis else p for a, p in enumerate(anywhere)), set()
        # Axes with the fewest places first, and on each the places fewest boxes cover.
        order = sorted(range(len(places)), key=lambda axis: len(places[axis]))
        tries = [sorted(places[axis].items(), key=lambda x: x[0].bit_count()) for axis in order]
        # What covers everything there is on the axes from here on.
        rest = [among & ~paired] * (len(order) + 1)
        for at in range(len(order) - 1, -1, -1):
            rest[at] = rest[at + 1]
            for boxes, _ in tries[at]:
                rest[at] &= boxes
        cover: set[int] = set()
        seen: set[tuple[int, int]] = set()
        steps = 0

        def look(at: int, left: int, chosen: list[tuple[int, int]]
                 ) -> list[tuple[int, int]] | None:
            nonlocal steps
            if not left:
                return chosen
            if whole := left & rest[at]:
                cover.add((whole & -whole).bit_length() - 1)
                return None
            if at == len(order):
                even = all(bool(left & one) == bool(left & other) for one, other in pairs)
                return chosen if even else None
            for boxes, place in tries[at]:
                steps += 1
                if steps > effort:
                    raise _TooHard
                step = (at + 1, left & boxes)
                if step not in seen:
                    seen.add(step)
                    if (found := look(*step, [*chosen, place])) is not None:
                        return found
            return None

        found = look(0, among, [])
        if found is None:
            return None, cover
        where = dict(zip(order, found, strict=False))
        return tuple(where.get(axis, place) for axis, place in enumerate(anywhere)), set()

    def enough(self, box: Box, cover: set[int], rather_not: int) -> set[int]:
        """As few of those boxes as it takes to cover this one, and rather not some of them."""
        for number in sorted(cover, key=lambda n: (not rather_not >> n & 1, -n)):
            rest = [self._boxes[n] for n in cover if n != number]
            if rest and _Cover(rest).gap(box, (1 << len(rest)) - 1)[0] is None:
                cover = cover - {number}
        return cover


class _Pile:
    """The boxes of one or two rule lists, in the order of their rules."""

    def __init__(self, interfaces: _Interfaces, which: Callable[[int, Rule], Match | None],
                 *lists: Sequence[Rule]) -> None:
        self.owner: list[int] = []                  # box -> its rule's place in its list
        self.built_in = 0                           # the boxes of the firewall's own rules
        self.boxes: list[list[list[Box]]] = []      # list -> rule -> its boxes
        self._first: list[list[int]] = []           # list -> rule -> the number of its first box
        for side, rules in enumerate(lists):
            self.boxes.append([list(_boxes(which(side, rule), interfaces)) for rule in rules])
            self._first.append([])
            for at, boxes in enumerate(self.boxes[-1]):
                self._first[-1].append(len(self.owner))
                self.owner += [at] * len(boxes)
                if rules[at].built_in:
                    self.built_in |= (1 << len(self.owner)) - (1 << self._first[-1][-1])
            self._first[-1].append(len(self.owner))
        self.cover = _Cover([box for rules in self.boxes for boxes in rules for box in boxes])

    def above(self, side: int, at: int) -> int:
        """Every box of the rules above this one, as bits."""
        return (1 << self._first[side][at]) - (1 << self._first[side][0])

    def of(self, side: int, at: int) -> int:
        return (1 << self._first[side][at + 1]) - (1 << self._first[side][at])

    def touching(self, side: int, boxes: Sequence[Box]) -> list[int]:
        """The rules of a list that have something in common with these boxes."""
        found: set[int] = set()
        for box in boxes:
            left = self.cover.touching(box, self.above(side, len(self.boxes[side])))
            while left:
                low = left & -left
                found.add(self.owner[low.bit_length() - 1])
                left ^= low
        return sorted(found)


# ---- rules that can never match -----------------------------------------------------------

@dataclass(frozen=True)
class Hidden:
    """A rule no connection gets to."""
    rule: Rule
    by: tuple[Rule, ...]            # what takes its traffic first; empty: it matches nothing

    @property
    def matters(self) -> bool | None:
        """Whether something else happens to its traffic than the rule says.

        None: nothing gets to it unless one of the rules above goes on to the next. They leave the
        decision to something else, so this list can't tell.
        """
        actions = {rule.action for rule in self.by}
        return None if "inspect" in actions else bool(actions - {self.rule.action})


def never_match(rules: Sequence[Rule]) -> tuple[list[Hidden], list[Rule]]:
    """The rules nothing gets to, and those that were too hard to tell."""
    interfaces = _Interfaces(rules)
    sure = _Pile(interfaces, lambda side, rule: rule.sure, rules)
    most = _Pile(interfaces, lambda side, rule: rule.most, rules)
    goes_on = 0                             # the boxes of rules that may go on to the next
    written: dict[tuple[object, ...], list[int]] = {}
    for at, rule in enumerate(rules):
        if rule.action == "inspect":
            goes_on |= sure.of(0, at)
        if not rule.built_in:
            written.setdefault(rule.key, []).append(at)
    hidden, hard = [], []
    for places in written.values():
        own = 0
        for at in places:
            own |= sure.of(0, at)

        def covered_by(but: int, places: list[int] = places) -> set[int] | None:
            by: set[int] = set()
            for at in places:
                for box in most.boxes[0][at]:
                    gap, cover = sure.cover.gap(box, sure.above(0, at) & ~but)
                    if gap:
                        return None
                    by |= {sure.owner[n] for n in sure.cover.enough(box, cover, sure.built_in)}
            return by

        try:
            by = covered_by(own | goes_on)
            if by is None and goes_on:
                by = covered_by(own)
        except _TooHard:
            hard.append(rules[places[0]])
            continue
        if by is not None:
            takers = {rules[at].key if not rules[at].built_in else (at,): rules[at]
                      for at in sorted(by)}
            hidden.append(Hidden(rules[places[0]], tuple(takers.values())))
    return hidden, hard


# ---- what a change does -------------------------------------------------------------------

@dataclass(frozen=True)
class Change:
    """Traffic that one list allowed and the other blocks, or the other way round."""
    now: Verdict                    # unsure: something else decides, such as Snort on FTD
    certain: bool                   # False: it hangs on what the config can't tell
    was_rule: Rule
    now_rule: Rule
    arrives: str                    # interfaces, "" for all of them
    leaves: str
    source: str
    destination: str
    service: str
    partly: bool                    # rules above these take some of this traffic first
    example: Packet
    depends_on: tuple[Rule, ...] = ()       # the rules it hangs on


def changes(old: Sequence[Rule], new: Sequence[Rule]) -> tuple[list[Change], list[Rule]]:
    """What the new list does with traffic that the old one treated differently.

    Where neither deciding rule changed, the decision can't have changed either. So this goes
    through the rules that were added, removed or moved, and what decides their traffic in the
    other list. The second answer holds the rules that were too hard to tell about.

    An ``inspect`` rule is the same rule as long as it has the same ID. What it does with its
    traffic can still have changed, and that doesn't show in the list.
    """
    numbers: dict[Rule, int] = {}
    keys = [[numbers.setdefault(_unplaced(rule), len(numbers)) for rule in rules]
            for rules in (old, new)]
    stayed: dict[int, int] = {}
    for a, b, size in SequenceMatcher(None, *keys, autojunk=False).get_matching_blocks():
        stayed.update((a + i, b + i) for i in range(size))
    came = {b: a for a, b in stayed.items()}
    if len(stayed) == len(old) == len(new):
        return [], []
    first: list[dict[int, int]] = [{}, {}]          # where each rule comes first in either list
    for places, side in zip(first, keys, strict=True):
        for at, key in enumerate(side):
            places.setdefault(key, at)

    both = _Comparison(old, new, stayed)
    pairs = {(a, b) for a in range(len(old)) if a not in stayed
             for b in both.most.touching(1, both.most.boxes[0][a])}
    pairs |= {(a, b) for b in range(len(new)) if b not in came
              for a in both.most.touching(0, both.most.boxes[1][b])}
    found: list[Change] = []
    hard: dict[int, Rule] = {}
    for a, b in sorted(pairs, key=lambda pair: (pair[1], pair[0])):
        was, now = old[a], new[b]
        if was.action == now.action and (was.action != "inspect" or _who(was) == _who(now)):
            continue
        # If one of these is above the other one in the list it isn't from, it decides there too.
        if first[1].get(keys[0][a], b) < b or first[0].get(keys[1][b], a) < a:
            continue
        try:
            found += [*both.certain(a, b), *both.uncertain(a, b)]
        except _TooHard:
            hard[id(now)] = now
    return found, list(hard.values())


class _Comparison:
    """Two rule lists, and what goes from a rule of the old one to a rule of the new one."""

    def __init__(self, old: Sequence[Rule], new: Sequence[Rule], stayed: dict[int, int]) -> None:
        self.lists = old, new
        self.interfaces = _Interfaces(old, new)
        # The rules that may leave some of what they match to a later one.
        self.soft = [{at for at, rule in enumerate(rules)
                      if rule.most != rule.sure or rule.action == "inspect"}
                     for rules in self.lists]
        self.sure = _Pile(self.interfaces, lambda side, rule: rule.sure, old, new)
        self.most = self.sure if not any(self.soft) else \
            _Pile(self.interfaces, lambda side, rule: rule.most, old, new)
        self._against: dict[tuple[str, str], _Pile] = {}
        # The inspect rules that both lists have: where the ones that didn't change are, their
        # boxes, and the boxes of each one that did.
        places: list[dict[object, set[int]]] = [{}, {}]
        for side, rules in enumerate(self.lists):
            for at in self.soft[side]:
                if rules[at].action == "inspect":
                    places[side].setdefault(_who(rules[at]), set()).add(at)
        self._kept: list[tuple[int, int]] = []
        self._kept_boxes = 0
        self._edited: dict[object, int] = {}
        for who in places[0].keys() & places[1].keys():
            was, now = places[0][who], places[1][who]
            boxes = 0
            for side, ats in enumerate((was, now)):
                for at in ats:
                    boxes |= self.sure.of(side, at)
            if {stayed.get(at) for at in was} == now:
                self._kept += [(at, stayed[at]) for at in was]
                self._kept_boxes |= boxes
            else:
                self._edited[who] = boxes
        self._kept.sort()

    def _above(self, a: int, b: int) -> tuple[int, list[tuple[int, int]]]:
        """What keeps traffic from getting as far as these two rules: boxes, and pairs of them.

        An inspect rule can go on to the next one. If it is above these two in both lists, it does
        so in both. So it isn't in the way, except where only one version of it matches.
        """
        old, new = self.sure.above(0, a), self.sure.above(1, b)
        count = min(bisect_left(self._kept, a, key=lambda kept: kept[0]),
                    bisect_left(self._kept, b, key=lambda kept: kept[1]))
        x, y = self._kept[count] if count < len(self._kept) else (a, b)
        kept = self._kept_boxes & (self.sure.above(0, min(a, x)) | self.sure.above(1, min(b, y)))
        these = _who(self.lists[0][a]), _who(self.lists[1][b])
        pairs = [(boxes & old, boxes & new) for who, boxes in self._edited.items()
                 if who not in these and boxes & old and boxes & new]
        return (old | new) & ~kept, pairs

    def certain(self, a: int, b: int) -> list[Change]:
        """Traffic that one rule decided for certain, and the other does now.

        A rule above that only may match makes it uncertain if it says something else. If it
        says the same, the outcome is the same whether it matches or not.
        """
        says = self.lists[0][a].action, self.lists[1][b].action
        if "inspect" in says:
            return []
        if says not in self._against:
            self._against[says] = self.sure if not any(self.soft) else _Pile(
                self.interfaces,
                lambda side, rule: rule.sure if rule.action == says[side] else rule.most,
                *self.lists)
        blockers = self._against[says]
        above = blockers.above(0, a) | blockers.above(1, b)
        return self._changes(a, b, blockers, above,
                             _meeting(blockers, self.sure, a, b, above), certain=True)

    def uncertain(self, a: int, b: int) -> list[Change]:
        """Traffic that may have gone from one rule to the other: the config leaves it open."""
        inspected = "inspect" in (self.lists[0][a].action, self.lists[1][b].action)
        if not inspected and min(self.soft[0], default=a + 1) > a \
                and min(self.soft[1], default=b + 1) > b:
            return []
        above, pairs = self._above(a, b)
        found = ((box, point if inspected else self._left_open(a, b, box, above, pairs))
                 for box, point in _meeting(self.sure, self.most, a, b, above, pairs))
        return self._changes(a, b, self.sure, above,
                             ((box, point) for box, point in found if point), certain=False)

    def _left_open(self, a: int, b: int, box: Box, above: int, pairs: Sequence[tuple[int, int]]
                   ) -> Point | None:
        """Traffic in this box that either rule may decide, and a rule that says otherwise too."""
        for side, at in ((0, a), (1, b)):
            rules, soft = self.lists[side], self.soft[side]
            for also in reversed(self.most.touching(side, [box])):
                if rules[also].action == rules[at].action or \
                        at not in soft and (also > at or also not in soft):
                    continue
                between = self.sure.above(side, also) & ~self.sure.above(side, at)
                for other in self.most.boxes[side][also]:
                    here = _common(box, other)
                    place = self.sure.cover.gap(here, above | between, pairs)[0] \
                        if all(here) else None
                    if place:
                        return self.sure.cover.example(here, above | between, place)
        return None

    def _changes(self, a: int, b: int, blockers: _Pile, above: int,
                 found: Iterable[tuple[Box, Point]], certain: bool) -> list[Change]:
        # The same thing for IPv4 and for IPv6 is one thing to a reader.
        together: dict[tuple[Ranges, ...], tuple[Box, Point]] = {}
        for box, point in found:
            same = (*box[:2], *box[4:])
            if same in together:
                seen, point = together[same]
                box = (*box[:2], merge(seen[2] + box[2]), merge(seen[3] + box[3]), *box[4:])
            together[same] = box, point

        out = []
        for box, point in together.values():
            arrives, leaves, source, destination, service, port = box
            packet = self.interfaces.packet(point)
            hangs_on: dict[object, Rule] = {}
            for rules, at in zip(self.lists, (a, b), strict=True) if not certain else ():
                for rule in (rules[n] for n in _deciding(rules, packet)[2] if n <= at):
                    hangs_on.setdefault((rule.rule_id, rule.unsure), rule)
            now = self.lists[1][b]
            out.append(Change(
                {"allow": "allowed", "block": "blocked"}.get(now.action, "unsure"),  # type: ignore[arg-type]
                certain, self.lists[0][a], now, self.interfaces.show(arrives),
                self.interfaces.show(leaves), show_addresses(source), show_addresses(destination),
                show_services(service)
                + ("" if port == ANY_PORT else f" from source port {show_ports(port)}"),
                bool(blockers.cover.touching(box, above & ~blockers.built_in)), packet,
                tuple(hangs_on.values())))
        return out


def _unplaced(rule: Rule) -> Rule:
    """The rule without its place in a list, which shifts when a line above it goes."""
    return replace(rule, line=0, text="", acl="", name="",
                   rule_id=rule.rule_id if rule.action == "inspect" else None)


def _who(rule: Rule) -> object:
    """An inspect rule as whatever decides knows it: by its ID, whichever traffic it is about."""
    return rule.rule_id if rule.rule_id is not None else _unplaced(rule)


def _common(one: Box, other: Box) -> Box:
    return tuple(overlap(x, y) for x, y in zip(one, other, strict=True))


def _meeting(blockers: _Pile, wanted: _Pile, a: int, b: int, above: int,
             pairs: Sequence[tuple[int, int]] = ()) -> Iterator[tuple[Box, Point]]:
    """The traffic that gets as far as this rule in the old list and as that one in the new."""
    for one in wanted.boxes[0][a]:
        for other in wanted.boxes[1][b]:
            box = _common(one, other)
            place = blockers.cover.gap(box, above, pairs)[0] if all(box) else None
            if place:
                yield box, blockers.cover.example(box, above, place)

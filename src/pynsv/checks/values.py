"""What a check says a field must be: how that is written, and whether a value is that.

    established                 this. In text, * stands for anything
    [full, 2way]                one of these
    none                        no value
    {not: down}                 anything else
    {at_least: 2, at_most: 4}   a number in a range

A field that holds several values, such as a route's next hops:

    [10.0.0.1, 10.0.0.2]        these and no others, in any order
    2, or {at_least: 2}         this many
    {includes: 10.0.0.1}        this one, whatever else there is
    {not: 10.0.0.9}             not this one, whatever else there is
"""
from __future__ import annotations

import difflib
import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from ..collectors._util import _ABBREVIATIONS, canonical_ip, dotted_area, normalize_mac
from ..models import NextHop
from ._yaml import Items, Keys, Mistake, Node, Text

MAX_SHOWN = 160     # characters of one value in a message


def suggest(word: str, known: Iterable[str]) -> str:
    """'. Did you mean state?', if something is close to what was written."""
    names = {name.casefold(): name for name in known}
    close = difflib.get_close_matches(word.casefold(), names, 1)
    return f". Did you mean {names[close[0]]}?" if close else ""


def either(words: Iterable[Any], last: str = "or") -> str:
    *most, end = map(str, words)
    return f" {last} ".join(filter(None, (", ".join(most), end)))


def is_nothing(value: Any) -> bool:
    return value is None or value in ("", [], {})


def shown(value: Any) -> str:
    """A device's value, the way a person would write it."""
    if is_nothing(value):
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, NextHop):
        return " on ".join(filter(None, (value.address, value.interface))) or "none"
    said = either(map(shown, value), "and") if isinstance(value, list | dict) else str(value)
    said = " ".join(said.split())
    return said if len(said) <= MAX_SHOWN else said[:MAX_SHOWN - 3] + "..."


# How each kind of value is written


class Explained(ValueError):
    """Why something can't be a value, in words worth passing on."""


@dataclass(frozen=True)
class Kind:
    """``read`` turns what was typed into what is compared, and ``seen`` what a model holds."""

    what: str                                       # "mtu is a number, not 'big'"
    read: Callable[[str], Any]                      # raises ValueError if it can't be one
    seen: Callable[[Any], Any] = lambda value: value
    known: tuple[str, ...] = ()                     # all it can be, if that is a short list
    pattern: Callable[[str], str] | None = None     # reads text with a *, where that is allowed


def _number(text: str) -> int:
    if not re.fullmatch(r"-?[0-9]+", text):
        raise ValueError
    return int(text)


def _as_number(text: str) -> int:
    high, dot, low = text.partition(".")
    if not dot:
        return _number(text)
    if max(_number(high), _number(low)) > 0xffff:
        raise ValueError
    return (int(high) << 16) + int(low)


def _yes_no(text: str) -> bool:
    if (word := text.lower()) not in ("true", "yes", "on", "false", "no", "off"):
        raise ValueError
    return word in ("true", "yes", "on")


# Every platform's names together, in lower case. A short name is the start of only one.
_FULL = {full.lower() for names in _ABBREVIATIONS.values() for full in names.values()}


def _interface(text: str) -> str:
    if text[:1].isdigit() or "::" in text:      # an address with a slip in it, most likely
        raise ValueError
    return _port(text)


def _port(text: str) -> str:
    """Gi1/0/1, gig1/0/1 and GigabitEthernet1/0/1 are one interface."""
    text = text.strip().lower()
    found = re.match(r"([a-z-]+)(\d.*)", text)
    if not found:
        return text
    full = [name for name in _FULL if name.startswith(found[1])]
    return (full[0] if len(full) == 1 else found[1]) + found[2]


def _address(text: str) -> str:
    return str(ipaddress.ip_address(text))


def _prefix(text: str) -> str:
    meant = ipaddress.ip_network(text, strict=False)
    if "/" not in text:
        raise Explained(f"a prefix has a length. Is it {meant}?")
    if meant.network_address != ipaddress.ip_interface(text).ip:
        raise Explained(f"{text} is an address in {meant}, not a prefix")
    return str(meant)


def _on_interface(text: str) -> str | re.Pattern[str]:
    """An address with its length, or without: then any length will do."""
    if "/" in text:
        return str(ipaddress.ip_interface(text))
    return _glob(f"{ipaddress.ip_address(text)}/*")


def _part_of_address(text: str) -> str:
    if not re.fullmatch(r"[0-9.*/]*\.[0-9.*/]*|[0-9a-fA-F:.*/]*:[0-9a-fA-F:.*/]*|\*", text):
        raise ValueError
    return text.lower()


def _mac(text: str) -> str:
    if (mac := normalize_mac(text)) is None:
        raise ValueError
    return mac


def _chassis(text: str) -> str:
    return normalize_mac(text) or canonical_ip(text)


def _area(text: str) -> str:
    return _address(dotted_area(text) or "")


def _glob(text: str) -> re.Pattern[str]:
    return re.compile(".*".join(map(re.escape, text.split("*"))), re.DOTALL)


NUMBER = Kind("a number", _number)
AS_NUMBER = Kind("an AS number", _as_number)
YES_NO = Kind("true or false", _yes_no)
TEXT = Kind("text", str, pattern=str)
INTERFACE = Kind("a name such as Gi1/0/1", _interface, _port, pattern=_port)
PORT = Kind("a port", _port, _port, pattern=_port)      # what a neighbour calls it: any text
ADDRESS = Kind("an address", _address, canonical_ip, pattern=_part_of_address)
PREFIX = Kind("a prefix", _prefix, canonical_ip, pattern=_part_of_address)
ON_INTERFACE = Kind("an address", _on_interface, pattern=_part_of_address)
MAC = Kind("a MAC address", _mac, pattern=str.lower)
CHASSIS = Kind("text", _chassis, _chassis, pattern=str)
AREA = Kind("an area", _area)

_NUMBERS = (NUMBER, AS_NUMBER)
# There always is one of these. If a device doesn't give it, it isn't known.
_ALWAYS = (*_NUMBERS, AREA)


def choice(known: tuple[str, ...]) -> Kind:
    def read(text: str) -> str:
        if text.lower() not in known:
            raise ValueError
        return text.lower()
    return Kind(either(known), read, known=known)


# What a value must be


class Want:
    """``str()`` is the way it is written: 'established', 'at least 2'."""

    def holds(self, value: Any) -> bool:
        raise NotImplementedError

    def of(self, name: str) -> str:
        """The rows it holds for, by one of their fields: 'interfaces with mtu at least 9000'"""
        return f"{name} {self}"

    def but(self, value: Any) -> str:
        """The end of a sentence on a value that it doesn't hold for: 'state is idle, ...'"""
        return f"not {self}"

    def wrong(self, name: str, value: Any) -> list[str]:
        """What is wrong with a value, in sentences. Nothing if nothing is."""
        return [] if self.holds(value) else [f"{name} is {shown(value)}, {self.but(value)}"]


@dataclass(frozen=True)
class NoValue(Want):
    def holds(self, value: Any) -> bool:
        return is_nothing(value)

    def __str__(self) -> str:
        return "none"


@dataclass(frozen=True)
class Is(Want):
    kind: Kind
    written: str
    value: Any      # to compare with, or a pattern to match

    def holds(self, value: Any) -> bool:
        if value is None:
            return False
        seen = self.kind.seen(value)
        if isinstance(self.value, re.Pattern):
            return self.value.fullmatch(seen) is not None
        return seen == self.value

    def __str__(self) -> str:
        return self.written


@dataclass(frozen=True)
class OneOf(Want):
    wants: tuple[Want, ...]

    def holds(self, value: Any) -> bool:
        return any(want.holds(value) for want in self.wants)

    def __str__(self) -> str:
        return either(self.wants)


@dataclass(frozen=True)
class Not(Want):
    """``known`` is set where no value means that nobody knows. The prefixes of a session that
    is down aren't 'anything but 0'."""

    want: Want
    known: str = ""     # "a number"

    def holds(self, value: Any) -> bool:
        return not self.want.holds(value) and not (self.known and value is None)

    def but(self, value: Any) -> str:
        if not self.want.holds(value):
            return f"not {self.known} other than {self.want}"
        return "and must not be"

    def __str__(self) -> str:
        return f"anything but {self.want}"


@dataclass(frozen=True)
class AtLeast(Want):
    number: int

    def holds(self, value: Any) -> bool:
        return value is not None and value >= self.number

    def __str__(self) -> str:
        return f"at least {self.number}"


@dataclass(frozen=True)
class AtMost(Want):
    number: int

    def holds(self, value: Any) -> bool:
        return value is not None and value <= self.number

    def __str__(self) -> str:
        return f"at most {self.number}"


@dataclass(frozen=True)
class All(Want):
    wants: tuple[Want, ...]

    def holds(self, value: Any) -> bool:
        return all(want.holds(value) for want in self.wants)

    def but(self, value: Any) -> str:
        return either((want.but(value) for want in self.wants if not want.holds(value)), "and")

    def __str__(self) -> str:
        return either(self.wants, "and")


# What a list must be


@dataclass(frozen=True)
class Hop(Want):
    """A next hop, by its address, its interface or both."""

    parts: tuple[tuple[str, Want], ...]

    def holds(self, value: Any) -> bool:
        return all(want.holds(getattr(value, name)) for name, want in self.parts)

    def __str__(self) -> str:
        return " on ".join(str(want) for _, want in self.parts)


@dataclass(frozen=True)
class Exactly(Want):
    """These and no others, in any order."""

    wants: tuple[Want, ...]

    def holds(self, value: Any) -> bool:
        return (all(any(want.holds(one) for one in value) for want in self.wants)
                and all(any(want.holds(one) for want in self.wants) for one in value))

    def __str__(self) -> str:
        return either(self.wants, "and")


@dataclass(frozen=True)
class Includes(Want):
    wants: tuple[Want, ...]

    def holds(self, value: Any) -> bool:
        return all(any(want.holds(one) for one in value) for want in self.wants)

    def of(self, name: str) -> str:
        return f"{name} including {either(self.wants, 'and')}"

    def wrong(self, name: str, value: Any) -> list[str]:
        missing = [want for want in self.wants if not any(want.holds(one) for one in value)]
        return [f"{name} is {shown(value)}, without {either(missing, 'and')}"] if missing else []


@dataclass(frozen=True)
class Without(Want):
    wants: tuple[Want, ...]

    def holds(self, value: Any) -> bool:
        return not any(want.holds(one) for one in value for want in self.wants)

    def of(self, name: str) -> str:
        return f"{name} without {either(self.wants)}"

    def wrong(self, name: str, value: Any) -> list[str]:
        there = [one for one in value if any(want.holds(one) for want in self.wants)]
        return [f"{name} includes {shown(there)}, and must not"] if there else []


@dataclass(frozen=True)
class Many(Want):
    """So many of them."""

    number: Want

    def holds(self, value: Any) -> bool:
        return self.number.holds(len(value))

    def of(self, name: str) -> str:
        return f"{self.number} {name}"

    def wrong(self, name: str, value: Any) -> list[str]:
        held = f" ({shown(value)})" if value else ""
        return [] if self.holds(value) else [
            f"{len(value)} {name}{held}, {self.number.but(len(value))}"]


@dataclass(frozen=True)
class Each(Want):
    """Several things said about one list."""

    wants: tuple[Want, ...]

    def holds(self, value: Any) -> bool:
        return all(want.holds(value) for want in self.wants)

    def of(self, name: str) -> str:
        return either((want.of(name) for want in self.wants), "and")

    def wrong(self, name: str, value: Any) -> list[str]:
        return [said for want in self.wants for said in want.wrong(name, value)]


# From what was typed to one of these


def _plain(node: Node, name: str) -> Text:
    if not isinstance(node, Text):
        raise Mistake(node.line, f"{name} needs one plain value here")
    if not node.value and node.plain:
        raise Mistake(node.line, f"{name} has no value here. If it must not have one, write none")
    return node


def _is_none(text: Text) -> bool:
    return not text.value or text.plain and text.value.lower() in ("none", "null", "~")


def plain_value(kind: Kind, name: str, node: Node) -> Is | NoValue:
    text = _plain(node, name)
    if _is_none(text):
        return NoValue()
    try:
        if "*" in text.value and kind.pattern:
            return Is(kind, text.value, _glob(kind.pattern(text.value)))
        return Is(kind, text.value, kind.read(text.value))
    except Explained as exc:
        raise Mistake(text.line, str(exc)) from None
    except ValueError:
        hint = suggest(text.value, kind.known)
        if kind in _NUMBERS and text.value[:1] in ("<", ">"):
            hint = ". For a range, write {at_least: 1, at_most: 9}"
        raise Mistake(text.line, f"{name} is {kind.what}, not '{text.value}'{hint}") from None


def _several(node: Node, name: str) -> tuple[Node, ...]:
    if not isinstance(node, Items):
        return (node,)
    if not node.items:
        raise Mistake(node.line, f"the list for {name} is empty")
    return node.items


def _range(kind: Kind, name: str, word: Text, node: Node) -> Want:
    if kind not in _NUMBERS:
        raise Mistake(word.line, f"{word.value} is for numbers, and {name} isn't one")
    number = plain_value(kind, name, node)
    if not isinstance(number, Is):
        raise Mistake(node.line, f"{word.value} needs a number")
    return AtLeast(number.value) if word.value == "at_least" else AtMost(number.value)


def one_value(kind: Kind, name: str, node: Node) -> Want:
    """What a field with one value must be."""
    if not isinstance(node, Keys):
        return OneOf(tuple(plain_value(kind, name, one) for one in _several(node, name)))
    wants: list[Want] = []
    for word, value in _worded(name, node, ("at_least", "at_most", "not")):
        wants.append(Not(one_value(kind, name, value), kind.what if kind in _ALWAYS else "")
                     if word.value == "not" else _range(kind, name, word, value))
    return All(tuple(wants))


def several_values(item: Callable[[str, Node], Want], name: str, node: Node,
                   parts: tuple[str, ...] = ()) -> Want:
    """What a field with several values must be. ``item`` reads one of them, which may have
    ``parts`` of its own."""
    if isinstance(node, Text) and _is_none(node):
        return NoValue()
    if isinstance(node, Text) and node.value.isdigit():
        return Many(plain_value(NUMBER, name, node))
    if not isinstance(node, Keys) or any(key.value in parts for key, _ in node.pairs):
        return Exactly(tuple(item(name, one) for one in _several(node, name)))
    wants: list[Want] = []
    for word, value in _worded(name, node, ("at_least", "at_most", "includes", "not")):
        if word.value.startswith("at_"):
            wants.append(Many(_range(NUMBER, name, word, value)))
        else:
            held = tuple(item(name, one) for one in _several(value, name))
            wants.append(Without(held) if word.value == "not" else Includes(held))
    return Each(tuple(wants))


def _worded(name: str, node: Keys, words: tuple[str, ...]) -> tuple[tuple[Text, Node], ...]:
    for word, _ in node.pairs:
        if word.value not in words:
            raise Mistake(word.line, f"{name} takes {either(words)} here, and '{word.value}' is "
                                     f"none of them{suggest(word.value, words)}")
    if not node.pairs:
        raise Mistake(node.line, f"{name} has nothing between its braces")
    return node.pairs


HOP = {"address": ADDRESS, "interface": INTERFACE}


def next_hop(name: str, node: Node) -> Want:
    """An address, an interface, or {address: ..., interface: ...}."""
    if isinstance(node, Keys):
        return Hop(tuple((word.value, plain_value(HOP[word.value], word.value, value))
                         for word, value in _worded(name, node, tuple(HOP))))
    return Hop((first_kind(tuple(HOP.items()), name, node),))


def first_kind(kinds: tuple[tuple[str, Kind], ...], name: str,
               node: Node) -> tuple[str, Is | NoValue]:
    """A value that can be of several kinds: the field of the first one it fits, and itself."""
    wrong = None
    for field, kind in kinds:
        try:
            return field, plain_value(kind, name, node)
        except Mistake as exc:
            wrong = wrong or exc
    assert wrong
    raise wrong

"""YAML as text, with line numbers.

YAML has ideas of its own about a plain value: no is false, 1.10 is 1.1, and some MAC
addresses are numbers. A check is compared with what a device printed, so every value is
kept the way it was typed, and the field it is for decides what it means. The line is
kept too, to say where a mistake is.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

import yaml

_MERGE = "tag:yaml.org,2002:merge"
_BLOCK = "text that starts with > or | needs quotes. For a number, write {at_least: 100}"


class Mistake(ValueError):
    """Something in a file of checks that can't be right, and the line it is on.

    ``others`` were found along with it. Going through a mistake gives them all.
    """

    def __init__(self, line: int, said: str):
        super().__init__(said)
        self.line = line
        self.others: list[Mistake] = []

    def __iter__(self) -> Iterator[Mistake]:
        yield self
        for other in self.others:
            yield from other


@dataclass(frozen=True)
class Text:
    value: str
    line: int
    plain: bool = True      # not in quotes


@dataclass(frozen=True)
class Items:
    items: tuple[Node, ...]
    line: int


@dataclass(frozen=True)
class Keys:
    pairs: tuple[tuple[Text, Node], ...]
    line: int


Node = Text | Items | Keys


def parse(text: str) -> Node | None:
    """The document as a tree. None if there is nothing in it."""
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
        return None if root is None else _Reader().node(root)
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark or exc.context_mark
        raise Mistake(mark.line + 1 if mark else 1, _explain(exc)) from None
    except yaml.YAMLError as exc:
        raise Mistake(1, f"this isn't YAML: {' '.join(str(exc).split())}") from None
    except RecursionError:
        raise Mistake(1, "this goes too many levels deep") from None


def _explain(exc: yaml.MarkedYAMLError) -> str:
    said = " ".join(filter(None, (exc.context, exc.problem)))
    if "alias" in said:
        return 'text that starts with * needs quotes: "*uplink*"'
    if "mapping values are not allowed" in said:
        return 'text with a colon and a space in it needs quotes: name: "BGP: all sessions up"'
    if "'\\t'" in said:
        return "there is a tab here, and YAML only takes spaces"
    if "block scalar" in said or "'>'" in said:
        return _BLOCK
    if first := re.search(r"character '(.)' that cannot start", said):
        return f"text that starts with {first[1]} needs quotes"
    return f"this isn't YAML: {said}"


class _Reader:
    """Turns PyYAML's nodes into ours. One that is used twice is read once, so a file can't
    grow as it is read."""

    def __init__(self) -> None:
        self.read: dict[int, Node | None] = {}      # None while it is being read

    def node(self, node: yaml.Node) -> Node:
        if id(node) in self.read:
            found = self.read[id(node)]
            if found is None:
                raise Mistake(node.start_mark.line + 1, "this refers to itself")
            return found
        self.read[id(node)] = None
        found = self.read[id(node)] = self.convert(node, node.start_mark.line + 1)
        return found

    def convert(self, node: yaml.Node, line: int) -> Node:
        if isinstance(node, yaml.ScalarNode):
            text = node.value.strip()
            if not text and node.style in ("|", ">"):
                raise Mistake(line, _BLOCK)     # >2 is an empty text to YAML, and no mistake
            return Text(text, line, node.style is None)
        if isinstance(node, yaml.SequenceNode):
            return Items(tuple(map(self.node, node.value)), line)
        assert isinstance(node, yaml.MappingNode)
        own: dict[str, tuple[Text, Node]] = {}
        merged: dict[str, tuple[Text, Node]] = {}
        for name, value in node.value:
            if name.tag == _MERGE:
                for one in value.value if isinstance(value, yaml.SequenceNode) else [value]:
                    found = self.node(one)
                    if not isinstance(found, Keys):
                        raise Mistake(name.start_mark.line + 1, "<< needs the name of an anchor "
                                                                "with keys in it")
                    for key, kept in found.pairs:
                        merged.setdefault(key.value, (key, kept))
                continue
            key = self.node(name)
            if not isinstance(key, Text):
                raise Mistake(key.line, "this can't be the name of something")
            if key.value in own:
                # YAML keeps the last one and says nothing. A check that is never made must
                # not look like one that passed.
                raise Mistake(key.line, f"'{key.value}' is here twice, first on line "
                                        f"{own[key.value][0].line}")
            own[key.value] = (key, self.node(value))
        rest = (pair for key, pair in merged.items() if key not in own)
        return Keys((*own.values(), *rest), line)

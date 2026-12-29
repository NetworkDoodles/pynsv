"""Checks on what a firewall does with a connection, by a config that was saved.

    firewall: edge.cfg
    flows:
      allowed:
        - 203.0.113.50 to 198.51.100.10 tcp/443
      blocked:
        - {from: 10.0.10.20, to: 10.0.0.20, service: tcp/445, interface: guest}

No device is asked anything. The config is a file, next to the file of checks.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .._words import either, suggest
from ..firewall import Firewall, Flow, read_config
from ..firewall.ranges import address
from ._yaml import Items, Keys, Mistake, Node, Text

Wanted = Literal["allowed", "blocked"]
_WANTED: dict[str, Wanted] = {"allowed": "allowed", "blocked": "blocked"}
_KEYS = ("from", "to", "service", "interface", "source_port")
_EXAMPLE = "203.0.113.50 to 198.51.100.10 tcp/443"


@dataclass(frozen=True)
class Asked:
    """A connection, and what must become of it."""

    flow: Flow
    wanted: Wanted
    line: int


@dataclass(frozen=True)
class Flows:
    config: str                 # as it is written: relative to the file of checks
    line: int
    asked: tuple[Asked, ...]

    def path(self, file: str) -> Path:
        return Path(file).parent / Path(self.config).expanduser()


def read_flows(node: Node) -> tuple[Asked, ...]:
    if not isinstance(node, Keys) or not node.pairs:
        raise Mistake(node.line, f"flows needs allowed or blocked, and connections under it, "
                                 f"such as {_EXAMPLE}")
    found: list[Asked] = []
    mistakes: list[Mistake] = []
    for key, value in node.pairs:
        wanted = _WANTED.get(key.value)
        if wanted is None:
            mistakes.append(Mistake(key.line, f"flows has no '{key.value}'"
                                    + (suggest(key.value, _WANTED)
                                       or f". It has {either(_WANTED)}")))
            continue
        listed = value.items if isinstance(value, Items) else (value,)
        if not listed:
            mistakes.append(Mistake(value.line, f"there is no connection under {wanted}"))
        for one in listed:
            try:
                found.append(Asked(_flow(one), wanted, one.line))
            except Mistake as exc:
                mistakes.append(exc)
    if mistakes:
        mistakes[0].others += mistakes[1:]
        raise mistakes[0]
    return tuple(found)


def _flow(node: Node) -> Flow:
    if isinstance(node, Text):
        words = node.value.split()
        if len(words) != 4 or words[1] != "to":
            raise Mistake(node.line, f"'{node.value}' is not a connection. Write it as {_EXAMPLE}")
        flow = Flow(words[0], words[2], words[3])
    elif isinstance(node, Keys):
        given: dict[str, str] = {}
        for key, value in node.pairs:
            if key.value not in _KEYS:
                raise Mistake(key.line, f"a connection has no '{key.value}'"
                              + (suggest(key.value, _KEYS) or f". It has {either(_KEYS)}"))
            if not isinstance(value, Text) or not value.value:
                raise Mistake(value.line, f"{key.value} is one value")
            given[key.value] = value.value
        if missing := [key for key in _KEYS[:3] if key not in given]:
            raise Mistake(node.line, f"this connection has no {either(missing, 'and')}")
        port = given.get("source_port")
        if port is not None and not (port.isascii() and port.isdigit() and int(port) < 65536):
            raise Mistake(node.line, f"source_port is a number up to 65535, not {port}")
        flow = Flow(given["from"], given["to"], given["service"],
                    int(port) if port else None, given.get("interface"))
    else:
        raise Mistake(node.line, f"a connection is one line, such as {_EXAMPLE}")
    try:
        # The name of an interface stands for its address, and only the config has that.
        own = {} if _is_address(flow.destination) else {flow.destination: address(flow.source)}
        flow.numbers(own)
    except ValueError as exc:
        raise Mistake(node.line, str(exc)) from None
    return flow


def _is_address(text: str) -> bool:
    try:
        address(text)
    except ValueError:
        return False
    return True


def read_firewall(path: Path) -> Firewall:
    """The firewall in a saved config. ValueError if there is none."""
    try:
        return read_config(path.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        raise ValueError(f"{path.name} can't be read: {exc.strerror or exc}") from None
    except ValueError as exc:
        raise ValueError(f"{path.name}: {exc}") from None


def judge(asked: Asked, firewall: Firewall) -> tuple[str | None, str | None]:
    """What is wrong with a connection, or what keeps it from being told. ValueError if the
    config doesn't have what it names."""
    to = asked.flow.destination
    if not _is_address(to) and to not in firewall.interfaces:
        raise ValueError(f"'{to}' is no address, and {firewall.name} has no interface by that name"
                         + (suggest(to, firewall.interfaces)
                            or f". It has {either(sorted(firewall.interfaces), 'and')}"))
    answer = firewall.decide(asked.flow)
    if answer.verdict == asked.wanted:
        return None, None
    if answer.verdict == "unsure":
        on = f" (depends on {either(answer.depends_on, 'and')})" if answer.depends_on else ""
        return None, f"{asked.flow}: not sure, {answer.reason}{on}"
    return f"{asked.flow}: {answer.verdict}, not {asked.wanted}: {answer.reason}", None

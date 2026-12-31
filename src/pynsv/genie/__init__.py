"""Use Genie's open parser library for commands pyNSV has no collector for.

    pip install "pynsv[genie]"

    from pynsv import genie
    genie.parse("iosxe", "show version", text)        # -> dict, in Genie's own shape

The parsers come from ``genie.libs.parser`` (Apache-2.0, pure Python). pyNSV
supplies the small part of the closed pyATS/Genie core they import, so they
run on any platform and Python version. If the real core is installed it is
used instead. Output is whatever the Genie parser returns: these dicts are not
pyNSV models and can't be compared across vendors.
"""
from __future__ import annotations

import importlib
import importlib.util
import inspect
import json
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

from ..inventory import Device
from ..transport import Transport
from . import _standin
from ._schema import SchemaEmptyParserError, SchemaError
from ._standin import GenieNeedsCore, GenieNeedsDevice

__all__ = ["GenieEmpty", "GenieError", "GenieNeedsCore", "GenieNeedsDevice", "GenieNotInstalled",
           "Match", "NoGenieParser", "available", "commands", "find", "parse", "run", "volatile"]


class GenieError(Exception):
    """A Genie parser couldn't be used, or refused the output."""


class GenieNotInstalled(GenieError):
    pass


class GenieEmpty(GenieError):
    """The parser recognised nothing: an empty table, or output it wasn't written for."""


class NoGenieParser(GenieError):
    """Genie has no parser for that command on that platform."""


# pyNSV platform -> the Genie OS folders to look in, in order. Other names are used as given.
_OS = {"iosxe": ("iosxe", "ios"), "nxos": ("nxos",), "iosxr": ("iosxr",),
       "junos": ("junos",), "eos": (), "asa": ("asa",)}


@dataclass(frozen=True)
class Match:
    os: str
    command: str                      # as Genie indexes it, with {placeholders}
    module: str
    class_name: str
    arguments: dict[str, str] = field(default_factory=dict)


def available() -> bool:
    """Whether the Genie parser package is installed."""
    return _package_dir() is not None


@cache
def _package_dir() -> Path | None:
    try:
        spec = importlib.util.find_spec("genie")
    except (ImportError, ValueError):
        return None
    for location in (spec.submodule_search_locations or []) if spec else []:
        candidate = Path(location) / "libs" / "parser"
        if (candidate / "parsers.json").is_file():
            return candidate
    return None


@cache
def _index() -> dict[str, dict[str, Any]]:
    """command -> {os: entry}, from the index the parser package ships."""
    folder = _package_dir()
    if folder is None:
        raise GenieNotInstalled(
            'the Genie parser package is not installed; pip install "pynsv[genie]"')
    raw = json.loads((folder / "parsers.json").read_text(encoding="utf-8"))
    return {command: entry["folders"] for command, entry in raw.items()
            if isinstance(entry, dict) and "folders" in entry}


@cache
def _patterns() -> list[tuple[re.Pattern[str], str, int]]:
    """Commands with {placeholders} as regexes, most literal text first."""
    found = []
    for command in _index():
        if "{" not in command:
            continue
        parts = re.split(r"\{(\w+)\}", command)
        try:
            regex = "".join(re.escape(part) if i % 2 == 0 else rf"(?P<{part}>\S+)"
                            for i, part in enumerate(parts))
            found.append((re.compile(regex), command, sum(len(p) for p in parts[::2])))
        except re.error:        # a placeholder used twice, or not an identifier
            continue
    return sorted(found, key=lambda item: -item[2])


def _entry(node: dict[str, Any], variant: tuple[str, ...]) -> dict[str, Any] | None:
    """The parser for a hardware variant (platform, model, ...), else the OS-wide one."""
    best = node if "class" in node else None
    for name in variant:
        node = node.get("folders", {}).get(name)
        if node is None:
            break
        if "class" in node:
            best = node
    return best


def _os_names(platform: str) -> tuple[str, ...]:
    return _OS.get(platform, (platform,))


def find(platform: str, command: str, variant: tuple[str, ...] = ()) -> Match:
    """The Genie parser for a command. Commands must be spelled out, not abbreviated."""
    command = " ".join(command.split())
    index = _index()
    candidates: list[tuple[str, dict[str, str]]] = []
    if command in index:
        candidates.append((command, {}))
    for regex, template, _ in _patterns():
        m = regex.fullmatch(command)
        if m:
            candidates.append((template, m.groupdict()))
    for template, arguments in candidates:
        for os in _os_names(platform):
            entry = _entry(index[template].get(os, {}), variant)
            if entry:
                return Match(os, template, entry["module_name"], entry["class"], arguments)
    raise NoGenieParser(f"Genie has no parser for '{command}' on {platform}")


def commands(platform: str) -> list[str]:
    """Every command Genie can parse on a platform."""
    names = _os_names(platform)
    return sorted(c for c, by_os in _index().items() if any(os in by_os for os in names))


# Loading a parser puts the stand-in core in place and imports Genie's modules on top of it.
# One thread at a time, so that none of them sees it half done.
_loading = threading.Lock()


def _load(match: Match) -> type:
    try:
        with _loading:
            _standin.install()
            module = importlib.import_module(f"genie.libs.parser.{match.module}")
    except GenieNeedsCore:
        raise
    except Exception as exc:
        raise GenieError(f"couldn't load Genie's {match.class_name}: {exc}") from exc
    return getattr(module, match.class_name)


def parse(platform: str, command: str, output: str, *, send: Callable[[str], str] | None = None,
          variant: tuple[str, ...] = ()) -> dict[str, Any]:
    """Parse saved output of ``command`` with Genie's parser for it.

    The parser fetches ``output`` the way it would from a device. If it asks for
    any other command, ``send`` is called; without ``send`` that is an error.
    ``variant`` picks a hardware-specific parser where Genie has one, e.g.
    ``("cat9k", "c9500")``.
    """
    command = " ".join(command.split())
    match = find(platform, command, variant)
    parser = _load(match)(device=_standin.device(send, match.os, {command: output}))
    arguments = dict(match.arguments)
    if "command" in inspect.signature(parser.cli).parameters:
        arguments["command"] = command          # some parsers are told what to run
    try:
        return parser.parse(**arguments)
    except SchemaEmptyParserError as exc:
        raise GenieEmpty(f"{match.class_name} found nothing it recognised in the output") from exc
    except SchemaError as exc:
        raise GenieError(f"{match.class_name} returned output that breaks its own schema: {exc}"
                         ) from exc
    except Exception as exc:
        if type(exc).__name__ == "SchemaEmptyParserError":      # the real core's own errors
            raise GenieEmpty(f"{match.class_name} found nothing it recognised in the output"
                             ) from exc
        if type(exc).__name__.startswith("Schema"):
            raise GenieError(f"{match.class_name}: {exc}") from exc
        raise


def run(device: Device, command: str, transport: Transport) -> dict[str, Any]:
    """Send ``command`` to a device and parse the reply with Genie's parser."""
    find(device.platform, command)          # fail before touching the device
    return parse(device.platform, command, transport.send(command), send=transport.send)


def volatile(platform: str, command: str) -> list[str]:
    """The keys Genie marks as changing on a healthy device (uptimes, counters) for a command."""
    return sorted({str(key) for key in getattr(_load(find(platform, command)), "exclude", [])})

"""Collectors: one per platform and feature.

A collector is the command to send and a function that turns the device's output
into the feature model. Register one with ``@collector``; nothing else needs to
know it exists.

Three optional extras, for platforms whose CLI can't say it all in one command:

``fallback``  a command to send when the device doesn't know the first one, or
              several to try in order. The output goes to the same function.
``context``   a second command whose output the function gets as a second
              argument: the table that says which VRF an interface or a
              neighbour belongs to, say. A device that doesn't know it gets "".
              Several can be named; their outputs arrive one after another.
``each``      a command to repeat per VRF (or per anything else the device
              lists), for tables with no "all" form. Its output is added to
              the end of the second argument.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib import import_module

from ..models import FeatureModel

PLATFORMS: tuple[str, ...] = ("iosxe", "nxos", "eos", "junos", "iosxr", "asa")


@dataclass(frozen=True)
class Each:
    """A command to repeat for every name found in another command's output."""
    listing: str                            # the command that lists the names
    command: str                            # sent once per name, with {name} filled in
    names: Callable[[str], list[str]]       # reads the names out of the listing


@dataclass(frozen=True)
class Collector:
    platform: str
    feature: str
    command: str
    parse: Callable[..., FeatureModel]
    fallback: tuple[str, ...] = ()
    context: tuple[str, ...] = ()           # sent as well; their output is the second argument
    each: Each | None = None

    @property
    def commands(self) -> tuple[str, ...]:
        """Everything this collector may send, the main command first."""
        return (self.command, *self.fallback, *self.context)

    def read(self, output: str, context: str = "") -> FeatureModel:
        """Turn saved output into the model."""
        return self.parse(output, context) if self.context or self.each else self.parse(output)

    def run(self, send: Callable[[str], str]) -> FeatureModel:
        """Send what's needed through ``send`` and return the model."""
        # Imported here: transport imports the inventory, which imports this package.
        from ..transport import CommandNotSupported, NotRecorded

        # The first command the device knows wins. A replay may hold only the command
        # an earlier pyNSV asked, so one that wasn't recorded is passed over too.
        refused: CommandNotSupported | None = None
        missing: NotRecorded | None = None
        for command in (self.command, *self.fallback):
            try:
                output = send(command)
                break
            except CommandNotSupported as exc:
                refused = exc
            except NotRecorded as exc:
                missing = missing or exc
        else:
            # Refused by the device if it refused any; otherwise nothing was recorded.
            raise refused or missing  # type: ignore[misc]
        if not self.context and not self.each:
            return self.parse(output)

        def ask(command: str) -> str:
            try:
                return send(command)
            except (CommandNotSupported, NotRecorded):
                return ""

        context = "\n".join(ask(command) for command in self.context)
        if self.each:
            for name in self.each.names(ask(self.each.listing)):
                context += "\n" + ask(self.each.command.format(name=name))
        return self.parse(output, context)


_REGISTRY: dict[tuple[str, str], Collector] = {}
_loaded = False


def collector(platform: str, feature: str, command: str, *,
              fallback: str | Sequence[str] | None = None,
              context: str | Sequence[str] | None = None, each: Each | None = None):
    fallbacks = (fallback,) if isinstance(fallback, str) else tuple(fallback or ())
    contexts = (context,) if isinstance(context, str) else tuple(context or ())

    def register(fn: Callable[..., FeatureModel]) -> Callable[..., FeatureModel]:
        key = (platform, feature)
        if key in _REGISTRY:
            raise ValueError(f"two collectors registered for {platform}/{feature}")
        _REGISTRY[key] = Collector(platform, feature, command, fn, fallbacks, contexts, each)
        return fn
    return register


def _load() -> None:
    global _loaded
    if not _loaded:
        for name in PLATFORMS:
            import_module(f"{__name__}.{name}")
        _loaded = True


def get(platform: str, feature: str) -> Collector:
    _load()
    try:
        return _REGISTRY[(platform, feature)]
    except KeyError:
        raise LookupError(
            f"pyNSV doesn't read '{feature}' on platform '{platform}'") from None


def available() -> list[Collector]:
    _load()
    return sorted(_REGISTRY.values(), key=lambda c: (c.platform, c.feature))


class ParseError(ValueError):
    """The device's output wasn't in the shape the collector expects."""

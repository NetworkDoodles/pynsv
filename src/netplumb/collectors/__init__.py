"""Collectors: one per platform and feature.

A collector is the command to send and a function that turns the device's output
into the feature model. Register one with ``@collector``; nothing else needs to
know it exists.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from importlib import import_module

from ..models import FeatureModel

PLATFORMS: tuple[str, ...] = ("iosxe", "nxos", "eos", "junos")


@dataclass(frozen=True)
class Collector:
    platform: str
    feature: str
    command: str
    parse: Callable[[str], FeatureModel]


_REGISTRY: dict[tuple[str, str], Collector] = {}
_loaded = False


def collector(platform: str, feature: str, command: str):
    def register(fn: Callable[[str], FeatureModel]) -> Callable[[str], FeatureModel]:
        key = (platform, feature)
        if key in _REGISTRY:
            raise ValueError(f"two collectors registered for {platform}/{feature}")
        _REGISTRY[key] = Collector(platform, feature, command, fn)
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
            f"no collector for feature '{feature}' on platform '{platform}'") from None


def available() -> list[Collector]:
    _load()
    return sorted(_REGISTRY.values(), key=lambda c: (c.platform, c.feature))


class ParseError(ValueError):
    """The device's output wasn't in the shape the collector expects."""

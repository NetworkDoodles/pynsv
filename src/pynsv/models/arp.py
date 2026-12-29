from __future__ import annotations

from typing import ClassVar

from .base import FeatureModel, Record


class ArpEntry(Record):
    vrf: str = "default"
    address: str
    interface: str
    mac_address: str


class Arp(FeatureModel):
    """The other devices a device has resolved: not its own addresses, and no unanswered ones."""

    feature: ClassVar[str] = "arp"

    entries: dict[str, ArpEntry] = {}       # keyed "vrf|address|interface"

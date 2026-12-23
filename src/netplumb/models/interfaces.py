from __future__ import annotations

from typing import ClassVar

from .base import FeatureModel, Record


class Interface(Record):
    name: str
    admin_up: bool
    oper_up: bool
    description: str | None = None
    mtu: int | None = None
    speed_mbps: int | None = None
    mac_address: str | None = None      # aa:bb:cc:dd:ee:ff
    ipv4: list[str] = []                # address/length, e.g. 10.0.0.1/24
    in_errors: int | None = None
    out_errors: int | None = None


class Interfaces(FeatureModel):
    feature: ClassVar[str] = "interfaces"
    volatile: ClassVar[frozenset[str]] = frozenset({"in_errors", "out_errors"})

    interfaces: dict[str, Interface] = {}     # keyed by interface name

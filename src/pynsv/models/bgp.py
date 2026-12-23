from __future__ import annotations

from typing import ClassVar, Literal

from .base import FeatureModel, Record

BgpState = Literal["idle", "connect", "active", "opensent", "openconfirm", "established"]


class BgpNeighbor(Record):
    vrf: str = "default"
    address: str
    remote_as: int
    state: BgpState
    prefixes_received: int | None = None    # None unless established


class BgpNeighbors(FeatureModel):
    feature: ClassVar[str] = "bgp"

    neighbors: dict[str, BgpNeighbor] = {}    # keyed "vrf|address"

from __future__ import annotations

from typing import ClassVar, Literal

from .base import FeatureModel, Record

IsisLevel = Literal["1", "2", "1-2"]


class IsisNeighbor(Record):
    vrf: str = "default"
    neighbor: str                   # its hostname, or its system ID where that isn't known
    interface: str
    level: IsisLevel                # 1-2 is one session for both, on a point-to-point link
    state: Literal["up", "init", "down"]


class IsisNeighbors(FeatureModel):
    feature: ClassVar[str] = "isis"

    neighbors: dict[str, IsisNeighbor] = {}     # keyed "vrf|neighbor|interface|level"

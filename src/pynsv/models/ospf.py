from __future__ import annotations

from typing import ClassVar, Literal

from .base import FeatureModel, Record

OspfState = Literal["down", "attempt", "init", "2way", "exstart", "exchange", "loading", "full"]
OspfRole = Literal["dr", "bdr", "drother"]


class OspfNeighbor(Record):
    vrf: str = "default"
    neighbor_id: str
    address: str
    interface: str
    state: OspfState
    role: OspfRole | None = None    # the neighbour's role; None on point-to-point or unreported
    area: str | None = None         # dotted form, e.g. 0.0.0.0


class OspfNeighbors(FeatureModel):
    feature: ClassVar[str] = "ospf"

    neighbors: dict[str, OspfNeighbor] = {}    # keyed "vrf|neighbor_id|interface"


class Ospfv3Neighbor(Record):
    vrf: str = "default"
    neighbor_id: str
    interface: str
    state: OspfState
    role: OspfRole | None = None
    area: str | None = None
    address: str | None = None      # the neighbour's link-local address, where reported


class Ospfv3Neighbors(FeatureModel):
    """OSPFv3 neighbours in the IPv6 address family."""

    feature: ClassVar[str] = "ospfv3"

    neighbors: dict[str, Ospfv3Neighbor] = {}    # keyed "vrf|neighbor_id|interface"

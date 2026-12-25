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
    # 2: the area on IOS-XE, NX-OS and Junos, and the role on Junos
    schema_version: ClassVar[int] = 2

    neighbors: dict[str, OspfNeighbor] = {}    # keyed "vrf|neighbor_id|interface"


class Ospfv3Neighbor(Record):
    vrf: str = "default"
    # OSPFv3 runs once per address family, so one router can be a neighbour twice
    # on the same interface.
    address_family: Literal["ipv4", "ipv6"] = "ipv6"
    neighbor_id: str
    interface: str
    state: OspfState
    role: OspfRole | None = None
    area: str | None = None
    address: str | None = None      # the neighbour's link-local address, where reported


class Ospfv3Neighbors(FeatureModel):
    """OSPFv3 neighbours, in the IPv6 and the IPv4 address family."""

    feature: ClassVar[str] = "ospfv3"
    # 2: address_family added, and part of the key; the area on IOS-XE, NX-OS and Junos
    schema_version: ClassVar[int] = 2

    # keyed "vrf|address_family|neighbor_id|interface"
    neighbors: dict[str, Ospfv3Neighbor] = {}

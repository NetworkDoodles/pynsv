from __future__ import annotations

from typing import ClassVar, Literal

from .base import FeatureModel, Record

RouteProtocol = Literal[
    "connected", "local", "static", "bgp", "ospf", "isis", "eigrp", "rip", "other"
]


class NextHop(Record):
    address: str | None = None
    interface: str | None = None


class Route(Record):
    vrf: str = "default"
    prefix: str                     # 10.0.0.0/24
    protocol: RouteProtocol
    next_hops: list[NextHop] = []   # sorted, so ECMP order doesn't show as a change
    preference: int | None = None   # administrative distance
    metric: int | None = None


class Routes(FeatureModel):
    """The active route for each prefix, IPv4 and IPv6."""

    feature: ClassVar[str] = "routes"

    routes: dict[str, Route] = {}    # keyed "vrf|prefix"

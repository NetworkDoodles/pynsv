from __future__ import annotations

from typing import ClassVar, Literal

from .base import FeatureModel, Record

GatewayState = Literal["active", "standby", "listen", "down"]


class Gateway(Record):
    interface: str
    protocol: Literal["hsrp", "vrrp"]
    group: int
    address_family: Literal["ipv4", "ipv6"] = "ipv4"
    virtual_address: str | None = None
    state: GatewayState             # VRRP's master is active, and its backup is standby
    priority: int | None = None     # in use now, so after what tracking took off


class Gateways(FeatureModel):
    """HSRP and VRRP groups."""

    feature: ClassVar[str] = "gateways"

    # keyed "interface|protocol|group|address_family"
    gateways: dict[str, Gateway] = {}

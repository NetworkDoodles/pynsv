"""VLANs, port-channels and spanning tree."""
from __future__ import annotations

from typing import ClassVar, Literal

from .base import FeatureModel, Record

BundleProtocol = Literal["lacp", "pagp", "static"]
StpRole = Literal["root", "designated", "alternate", "backup", "master", "disabled"]
StpState = Literal["forwarding", "blocking", "learning", "listening", "disabled", "broken"]


class Vlan(Record):
    vlan_id: int
    name: str | None = None
    active: bool                    # False when it is suspended or shut down


class Vlans(FeatureModel):
    feature: ClassVar[str] = "vlans"

    vlans: dict[str, Vlan] = {}     # keyed by the VLAN's number


class PortChannel(Record):
    name: str
    protocol: BundleProtocol | None = None      # None when it has no ports to go by
    bundled: list[str] = []         # the ports that carry traffic for it
    unbundled: list[str] = []       # configured in it, and not carrying any


class PortChannels(FeatureModel):
    feature: ClassVar[str] = "port_channels"

    port_channels: dict[str, PortChannel] = {}      # keyed by name


class StpPort(Record):
    instance: str                   # VLAN10 or MST0
    interface: str
    role: StpRole
    state: StpState


class SpanningTree(FeatureModel):
    """What spanning tree does with each port, in each instance."""

    feature: ClassVar[str] = "spanning_tree"

    ports: dict[str, StpPort] = {}  # keyed "instance|interface"

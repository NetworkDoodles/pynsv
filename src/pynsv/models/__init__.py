"""Vendor-neutral feature models. One model per feature, same shape on every platform."""
from __future__ import annotations

from .arp import Arp, ArpEntry
from .base import FeatureModel, Record
from .bgp import BgpAddressFamily, BgpNeighbor, BgpNeighbors
from .failover import Failover, FailoverUnit
from .gateways import Gateway, Gateways
from .health import Health, HealthReading
from .interfaces import Interface, Interfaces
from .isis import IsisNeighbor, IsisNeighbors
from .lldp import LldpNeighbor, LldpNeighbors
from .ospf import OspfNeighbor, OspfNeighbors, Ospfv3Neighbor, Ospfv3Neighbors
from .routes import NextHop, Route, Routes
from .switching import PortChannel, PortChannels, SpanningTree, StpPort, Vlan, Vlans
from .vpn import Vpn, VpnTunnel
from .vxlan import Vni, Vxlan

_USUAL = (Interfaces, BgpNeighbors, OspfNeighbors, Ospfv3Neighbors, Routes, LldpNeighbors)
_MORE = (Vlans, PortChannels, SpanningTree, Arp, Gateways, IsisNeighbors, Vxlan, Health,
         Failover, Vpn)
MODELS: dict[str, type[FeatureModel]] = {m.feature: m for m in (*_USUAL, *_MORE)}
# What is read unless something else is asked for: these say something about any device.
FEATURES: tuple[str, ...] = tuple(m.feature for m in _USUAL)
# Read when they are asked for, and when a check is about them. Not on every platform yet.
MORE_FEATURES: tuple[str, ...] = tuple(m.feature for m in _MORE)

__all__ = [
    "FEATURES", "MODELS", "MORE_FEATURES", "FeatureModel", "Record",
    "Arp", "ArpEntry", "BgpAddressFamily", "BgpNeighbor", "BgpNeighbors", "Failover",
    "FailoverUnit", "Gateway", "Gateways",
    "Health", "HealthReading", "Interface", "Interfaces", "IsisNeighbor", "IsisNeighbors",
    "LldpNeighbor", "LldpNeighbors",
    "NextHop", "OspfNeighbor", "OspfNeighbors", "Ospfv3Neighbor", "Ospfv3Neighbors",
    "PortChannel", "PortChannels", "Route", "Routes", "SpanningTree", "StpPort", "Vlan", "Vlans",
    "Vni", "Vpn", "VpnTunnel", "Vxlan",
]

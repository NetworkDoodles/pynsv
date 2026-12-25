"""Vendor-neutral feature models. One model per feature, same shape on every platform."""
from __future__ import annotations

from .base import FeatureModel, Record
from .bgp import BgpAddressFamily, BgpNeighbor, BgpNeighbors
from .interfaces import Interface, Interfaces
from .lldp import LldpNeighbor, LldpNeighbors
from .ospf import OspfNeighbor, OspfNeighbors, Ospfv3Neighbor, Ospfv3Neighbors
from .routes import NextHop, Route, Routes

MODELS: dict[str, type[FeatureModel]] = {
    m.feature: m
    for m in (Interfaces, BgpNeighbors, OspfNeighbors, Ospfv3Neighbors, Routes, LldpNeighbors)
}
FEATURES: tuple[str, ...] = tuple(MODELS)

__all__ = [
    "FEATURES", "MODELS", "FeatureModel", "Record",
    "BgpAddressFamily", "BgpNeighbor", "BgpNeighbors", "Interface", "Interfaces", "LldpNeighbor",
    "LldpNeighbors", "NextHop", "OspfNeighbor", "OspfNeighbors", "Ospfv3Neighbor",
    "Ospfv3Neighbors", "Route", "Routes",
]

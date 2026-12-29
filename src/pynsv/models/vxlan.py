from __future__ import annotations

from typing import ClassVar

from .base import FeatureModel, Record


class Vni(Record):
    vni: int
    vlan: int | None = None         # the VLAN it carries, for one that is a layer 2 segment
    vrf: str | None = None          # the VRF it routes for, for a layer 3 one
    remote_vteps: list[str] = []    # the switches it floods to, configured or learned by EVPN


class Vxlan(FeatureModel):
    feature: ClassVar[str] = "vxlan"

    vnis: dict[str, Vni] = {}       # keyed by the VNI

from __future__ import annotations

from typing import ClassVar

from .base import FeatureModel, Record


class LldpNeighbor(Record):
    local_interface: str
    remote_system_name: str | None = None
    remote_port_id: str | None = None
    remote_port_description: str | None = None
    remote_chassis_id: str | None = None
    management_address: str | None = None


class LldpNeighbors(FeatureModel):
    feature: ClassVar[str] = "lldp"

    neighbors: dict[str, LldpNeighbor] = {}    # keyed "local_interface|remote_chassis_or_name"

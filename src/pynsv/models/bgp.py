from __future__ import annotations

from typing import ClassVar, Literal

from .base import FeatureModel, Record

BgpState = Literal["idle", "connect", "active", "opensent", "openconfirm", "established"]
BgpFamily = Literal["ipv4", "ipv6"]


class BgpAddressFamily(Record):
    # None while the session is down, and when it came up without this family
    prefixes_received: int | None = None


class BgpNeighbor(Record):
    vrf: str = "default"
    address: str
    remote_as: int
    state: BgpState
    admin_up: bool = True           # False when the neighbour is shut down in the config
    # The unicast families the neighbour is configured for. One session can carry both.
    address_families: dict[BgpFamily, BgpAddressFamily] = {}

    @property
    def prefixes_received(self) -> int | None:
        """Prefixes received in every family together. None when no family has a count.

        Worked out from ``address_families``, so it is not part of a snapshot.
        """
        counts = [family.prefixes_received for family in self.address_families.values()
                  if family.prefixes_received is not None]
        return sum(counts) if counts else None


class BgpNeighbors(FeatureModel):
    feature: ClassVar[str] = "bgp"
    schema_version: ClassVar[int] = 2    # 2: prefix counts per address family, and admin_up
    # A session that is down wanders between these by itself. Down before and down after
    # is not a change, whichever of them it was in each time.
    alike: ClassVar[dict[str, frozenset[str]]] = {
        "state": frozenset({"idle", "connect", "active", "opensent", "openconfirm"})}

    neighbors: dict[str, BgpNeighbor] = {}    # keyed "vrf|address"

from __future__ import annotations

from typing import ClassVar, Literal

from .base import FeatureModel, Record

FailoverState = Literal["active", "standby", "failed", "absent", "changing"]


class FailoverUnit(Record):
    unit: Literal["primary", "secondary"]   # fixed in the config; it doesn't say which is active
    # absent: never heard from. changing: on its way to another state, such as copying the config
    state: FailoverState
    version: str | None = None              # the software it runs
    failed_interfaces: list[str] = []       # the monitored ones that failed


class Failover(FeatureModel):
    """A pair of firewalls. No units means that failover is off."""

    feature: ClassVar[str] = "failover"

    units: dict[str, FailoverUnit] = {}     # keyed by primary and secondary

from __future__ import annotations

from typing import ClassVar, Literal

from .base import FeatureModel, Record

HealthKind = Literal["cpu", "memory", "temperature", "fan", "power"]
HealthState = Literal["ok", "warning", "critical", "unknown"]


class HealthReading(Record):
    kind: HealthKind
    name: str                           # what the device calls it
    state: HealthState | None = None    # what the device says of it. None: it gives a number only
    percent: int | None = None          # how much of a CPU or of memory is in use
    celsius: int | None = None


class Health(FeatureModel):
    """CPU, memory, temperature, fans and power supplies."""

    feature: ClassVar[str] = "health"
    volatile: ClassVar[frozenset[str]] = frozenset({"percent", "celsius"})
    partial: ClassVar[frozenset[str]] = frozenset({"state", "percent", "celsius"})

    readings: dict[str, HealthReading] = {}     # keyed "kind|name"

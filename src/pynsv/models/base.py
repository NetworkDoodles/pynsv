"""Base class for the vendor-neutral feature models."""
from __future__ import annotations

from typing import ClassVar

from pydantic import BaseModel, ConfigDict


class Record(BaseModel):
    """One row inside a feature model. Unknown fields are an error, not ignored."""

    model_config = ConfigDict(extra="forbid")


class FeatureModel(Record):
    """State of one feature on one device, in the same shape on every platform.

    ``volatile`` names fields that change on a healthy network (counters, timers).
    A diff leaves them out unless asked.

    ``rising`` names counters of things that should not happen, such as interface
    errors. A diff always lists one that went up. One that stayed, or fell because
    the counters were cleared or the device reloaded, is left out unless asked.

    ``alike`` names, for a field, values that a diff takes as one because a device
    moves between them with nothing changing: a BGP session that is down goes from
    idle to active and back. A diff lists a move between them only when asked for
    the volatile fields.
    """

    feature: ClassVar[str]
    schema_version: ClassVar[int] = 1
    volatile: ClassVar[frozenset[str]] = frozenset()
    rising: ClassVar[frozenset[str]] = frozenset()
    alike: ClassVar[dict[str, frozenset[str]]] = {}

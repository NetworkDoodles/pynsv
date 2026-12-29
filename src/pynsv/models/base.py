"""Base class for the vendor-neutral feature models."""
from __future__ import annotations

from typing import Any, ClassVar, TypeGuard

from pydantic import BaseModel, ConfigDict

# No port gets this far: at 800 Gb/s, with nothing but damaged frames of the smallest
# size, it takes about three months. A virtual Nexus 9000v can show higher numbers.
COUNT_LIMIT = 2**53


def is_count(value: Any) -> TypeGuard[int]:
    """Whether a number from a device can be a count of something."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < COUNT_LIMIT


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

    ``later`` names fields that not every platform gives, or that came after the
    model's version did. None there means that nobody looked, so a diff compares such
    a field only where both snapshots have it.

    ``partial`` names fields that some rows don't have by nature: a fan has no
    temperature. A check of every row passes over the rows without one.
    """

    feature: ClassVar[str]
    schema_version: ClassVar[int] = 1
    volatile: ClassVar[frozenset[str]] = frozenset()
    rising: ClassVar[frozenset[str]] = frozenset()
    alike: ClassVar[dict[str, frozenset[str]]] = {}
    later: ClassVar[frozenset[str]] = frozenset()
    partial: ClassVar[frozenset[str]] = frozenset()

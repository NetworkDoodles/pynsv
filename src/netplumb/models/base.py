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
    """

    feature: ClassVar[str]
    schema_version: ClassVar[int] = 1
    volatile: ClassVar[frozenset[str]] = frozenset()

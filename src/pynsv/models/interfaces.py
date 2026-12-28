from __future__ import annotations

from typing import Annotated, ClassVar

from pydantic import AfterValidator

from .base import FeatureModel, Record, is_count

# None when the device gives no counter, or a number too high to be a count.
ErrorCount = Annotated[int | None, AfterValidator(lambda n: n if is_count(n) else None)]


class Interface(Record):
    name: str
    admin_up: bool
    oper_up: bool
    description: str | None = None
    mtu: int | None = None
    speed_mbps: int | None = None
    mac_address: str | None = None      # aa:bb:cc:dd:ee:ff
    ipv4: list[str] = []                # address/length, e.g. 10.0.0.1/24
    ipv6: list[str] | None = None       # the same, link-local ones too. None: not read
    in_errors: ErrorCount = None
    out_errors: ErrorCount = None


class Interfaces(FeatureModel):
    feature: ClassVar[str] = "interfaces"
    rising: ClassVar[frozenset[str]] = frozenset({"in_errors", "out_errors"})
    later: ClassVar[frozenset[str]] = frozenset({"ipv6"})

    interfaces: dict[str, Interface] = {}     # keyed by interface name

from __future__ import annotations

from typing import ClassVar, Literal

from .base import FeatureModel, Record


class VpnTunnel(Record):
    peer: str                           # the address of the other end
    local: str                          # the traffic it carries, e.g. 10.1.0.0/24
    remote: str
    interface: str | None = None
    state: Literal["up", "down"]        # up: it has keys for both directions
    ike: Literal["ikev1", "ikev2"] | None = None
    transform: str | None = None        # e.g. "esp-aes-256 esp-sha-256-hmac"


class Vpn(FeatureModel):
    """Site-to-site IPsec tunnels. One that is down may not be listed at all."""

    feature: ClassVar[str] = "vpn"

    tunnels: dict[str, VpnTunnel] = {}  # keyed "peer|local|remote"

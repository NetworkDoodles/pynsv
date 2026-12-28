"""A connection someone asks about, and what a firewall would do with it."""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from .ranges import ICMP, ICMP6, PROTOCOLS, WITH_PORTS, address
from .rules import Rule, Verdict

_SERVICE = re.compile(r"([a-z][a-z0-9]*|\d{1,3})(?:/(\d{1,5}))?")


@dataclass(frozen=True)
class Flow:
    """A new connection: from, to, and a service such as ``tcp/443``, ``udp/53`` or ``icmp``.

    A firewall's own address can go by the name of its interface: to ``outside``, ``tcp/443``.
    ``source_port`` and ``interface`` (the one it arrives on) are for when the answer depends on
    them; it says so when it does. An ``icmp`` is a ping unless it names a type: ``icmp/3``.
    """
    source: str
    destination: str
    service: str
    source_port: int | None = None
    interface: str | None = None

    def numbers(self, own: Mapping[str, int] | None = None) -> tuple[int, int, int]:
        """Source, destination and service as the rules count them. ValueError if one is wrong."""
        own = own or {}
        source = address(self.source)
        destination = own[self.destination] if self.destination in own \
            else address(self.destination)
        if (source < 1 << 32) != (destination < 1 << 32):
            raise ValueError(f"{self.source} and {self.destination} are not both IPv4 or both IPv6")
        found = _SERVICE.fullmatch(self.service.lower())
        number = PROTOCOLS.get(found[1], int(found[1]) if found[1].isdigit() else 256) \
            if found else 256
        if not found or not 0 < number < 256:
            raise ValueError(f"'{self.service}' is not a service: write tcp/443, udp/53 or icmp")
        port = int(found[2]) if found[2] else None
        if number in (ICMP, ICMP6):
            kind = port if port is not None else 8 if number == ICMP else 128
            if kind > 255:
                raise ValueError(f"'{self.service}': an ICMP type goes up to 255")
            return source, destination, number << 16 | kind << 8
        if number in WITH_PORTS and port is None:
            raise ValueError(f"'{self.service}' needs a port, such as {self.service}/443")
        if number not in WITH_PORTS and port is not None:
            raise ValueError(f"'{self.service}': {found[1]} has no ports")
        if port is not None and port > 65535:
            raise ValueError(f"'{self.service}': a port goes up to 65535")
        return source, destination, number << 16 | (port or 0)

    def __str__(self) -> str:
        return f"{self.source} to {self.destination} {self.service}"


@dataclass(frozen=True)
class Answer:
    """What the firewall does with a new connection, and why."""
    verdict: Verdict
    reason: str
    rule: Rule | None = None            # the rule that decides, if one does
    depends_on: tuple[str, ...] = ()    # what would settle an "unsure"
    otherwise: Rule | None = None       # what decides if no rule in depends_on does
    arrives: str | None = None
    leaves: str | None = None
    steps: tuple[str, ...] = ()         # what the firewall does, in order
    vpn: bool = False                   # it arrives through a VPN

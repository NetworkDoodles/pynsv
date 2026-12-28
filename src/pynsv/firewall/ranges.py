"""Addresses, services and ports as ranges of whole numbers.

A firewall rule is a box: these sources, these destinations, these services. With every side
of the box a set of ranges, whether one rule hides another is arithmetic.

IPv4 and IPv6 share one line, IPv6 after IPv4. A service is the protocol's number followed by
the destination port, or for ICMP by the type and code.
"""
from __future__ import annotations

import ipaddress
from bisect import bisect_right
from collections.abc import Iterable

Ranges = tuple[tuple[int, int], ...]        # in order, and never touching each other

_V6 = 1 << 32
ANY4: Ranges = ((0, _V6 - 1),)
ANY6: Ranges = ((_V6, _V6 + (1 << 128) - 1),)
ANY: Ranges = ((0, _V6 + (1 << 128) - 1),)
ANY_SERVICE: Ranges = ((0, (1 << 24) - 1),)
ANY_PORT: Ranges = ((0, 65535),)

ICMP, TCP, UDP, ICMP6, SCTP = 1, 6, 17, 58, 132
WITH_PORTS = frozenset({TCP, UDP, SCTP})
PROTOCOLS = {"icmp": ICMP, "igmp": 2, "ipinip": 4, "tcp": TCP, "igrp": 9, "udp": UDP, "gre": 47,
             "esp": 50, "ah": 51, "icmp6": ICMP6, "eigrp": 88, "ospf": 89, "nos": 94, "pim": 103,
             "pcp": 108, "snp": 109, "sctp": SCTP}
_NAMES = {number: name for name, number in PROTOCOLS.items()}


def merge(ranges: Iterable[tuple[int, int]]) -> Ranges:
    out: list[tuple[int, int]] = []
    for low, high in sorted(ranges):
        if out and low <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], high))
        else:
            out.append((low, high))
    return tuple(out)


def overlap(a: Ranges, b: Ranges) -> Ranges:
    """What is in both."""
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        low, high = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if low <= high:
            out.append((low, high))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


def holds(ranges: Ranges, number: int) -> bool:
    at = bisect_right(ranges, number, key=lambda r: r[0]) - 1
    return at >= 0 and number <= ranges[at][1]


def address(text: str) -> int:
    """An address as a number. ValueError if it isn't one."""
    found = ipaddress.ip_address(text)
    return int(found) + (_V6 if found.version == 6 else 0)


def network(text: str) -> tuple[int, int]:
    """``10.1.0.0/16``, ``10.1.0.0/255.255.0.0`` or ``2001:db8::/32`` as a range."""
    found = ipaddress.ip_network(text, strict=False)
    return address(str(found.network_address)), address(str(found.broadcast_address))


def protocol(number: int, ports: Ranges = ANY_PORT) -> Ranges:
    """The services of one protocol: all of them, or those with these ports."""
    return tuple((number << 16 | low, number << 16 | high) for low, high in ports)


def show_address(number: int) -> str:
    return str(ipaddress.IPv6Address(number - _V6) if number >= _V6
               else ipaddress.IPv4Address(number))


def _show_range(low: int, high: int) -> str:
    if low == high:
        return show_address(low)
    size = high - low + 1
    base = low - _V6 if low >= _V6 else low
    if size & (size - 1) == 0 and base % size == 0:
        return f"{show_address(low)}/{(128 if low >= _V6 else 32) - size.bit_length() + 1}"
    return f"{show_address(low)}-{show_address(high)}"


def _listed(items: list[str], limit: int) -> str:
    more = len(items) - limit
    return ", ".join(items[:limit]) + (f" and {more} more" if more > 0 else "")


def show_addresses(ranges: Ranges, limit: int = 3) -> str:
    for whole, name in ((ANY, "any"), (ANY4, "any IPv4"), (ANY6, "any IPv6")):
        if ranges == whole:
            return name
    parts = [r for family in (ANY4, ANY6) for r in overlap(ranges, family)]
    return _listed([_show_range(low, high) for low, high in parts], limit) or "nothing"


def show_ports(ranges: Ranges, limit: int = 4) -> str:
    return _listed([f"{low}" if low == high else f"{low}-{high}" for low, high in ranges], limit)


def show_service(number: int) -> str:
    return _show_services(number, number)[0]


def _show_services(low: int, high: int) -> list[str]:
    first, last = low >> 16, high >> 16
    if first != last:       # several protocols: whole ones in the middle, maybe parts at the ends
        out = _show_services(low, first << 16 | 65535) if low & 65535 else []
        first += bool(low & 65535)
        whole = last if high & 65535 == 65535 else last - 1
        if first < whole:
            out.append(f"protocols {first}-{whole}")
        elif first == whole:
            out += _show_services(first << 16, first << 16 | 65535)
        return out + (_show_services(last << 16, high) if whole < last else [])
    name, low, high = _NAMES.get(first, f"protocol {first}"), low & 65535, high & 65535
    if (low, high) == (0, 65535) or first not in WITH_PORTS | {ICMP, ICMP6}:
        return [name]
    if first in WITH_PORTS:
        return [f"{name}/{low}" + (f"-{high}" if high != low else "")]
    if low == high:
        return [f"{name} type {low >> 8}" + (f" code {low & 255}" if low & 255 else "")]
    types = f"{low >> 8}" + (f"-{high >> 8}" if high >> 8 != low >> 8 else "")
    return [f"{name} type {types}"]


def show_services(ranges: Ranges, limit: int = 4) -> str:
    if ranges == ANY_SERVICE:
        return "any service"
    return _listed([text for low, high in ranges for text in _show_services(low, high)],
                   limit) or "nothing"

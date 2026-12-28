"""Addresses and services as ranges, and how they are written for people."""
from __future__ import annotations

import pytest

from pynsv.firewall.ranges import (
    ANY,
    ANY4,
    ANY6,
    ANY_SERVICE,
    ICMP,
    TCP,
    UDP,
    address,
    holds,
    merge,
    network,
    overlap,
    protocol,
    show_addresses,
    show_ports,
    show_service,
    show_services,
)


def between(low: str, high: str):
    return ((address(low), address(high)),)


@pytest.mark.parametrize("ranges, shown", [
    (ANY, "any"), (ANY4, "any IPv4"), (ANY6, "any IPv6"), ((), "nothing"),
    ((network("10.0.0.0/8"),), "10.0.0.0/8"),
    ((network("10.0.0.7/31"),), "10.0.0.6/31"),
    ((network("10.0.0.7/32"),), "10.0.0.7"),
    ((network("2001:db8::/32"),), "2001:db8::/32"),
    ((network("::/1"),), "::/1"),
    (between("10.0.0.1", "10.0.0.2"), "10.0.0.1-10.0.0.2"),         # two, but not a /31
    (between("10.0.0.0", "10.0.0.2"), "10.0.0.0-10.0.0.2"),
    (between("255.255.255.255", "::1"), "255.255.255.255, ::/127"),
    (merge(between(a, a)[0] for a in ("10.0.0.1", "10.0.0.3", "10.0.0.5", "10.0.0.7")),
     "10.0.0.1, 10.0.0.3, 10.0.0.5 and 1 more"),
    (merge(between(a, a)[0] for a in ("10.0.0.1", "10.0.0.3", "10.0.0.5")),
     "10.0.0.1, 10.0.0.3, 10.0.0.5"),
])
def test_addresses(ranges, shown):
    assert show_addresses(ranges) == shown


@pytest.mark.parametrize("ranges, shown", [
    (ANY_SERVICE, "any service"), ((), "nothing"),
    (protocol(TCP), "tcp"), (protocol(47), "gre"), (protocol(200), "protocol 200"),
    (protocol(TCP, ((80, 80),)), "tcp/80"), (protocol(TCP, ((80, 443),)), "tcp/80-443"),
    (protocol(UDP, ((0, 0), (9, 9))), "udp/0, udp/9"),
    (protocol(ICMP, ((8 << 8, 8 << 8 | 255),)), "icmp type 8"),
    (protocol(ICMP, ((3 << 8 | 4, 3 << 8 | 4),)), "icmp type 3 code 4"),
    (protocol(ICMP, ((3 << 8, 5 << 8 | 255),)), "icmp type 3-5"),
    # Ranges that go on into the next protocols
    (((TCP << 16 | 1024, 7 << 16 | 65535),), "tcp/1024-65535, protocol 7"),
    (((TCP << 16 | 1024, 9 << 16 | 65535),), "tcp/1024-65535, protocols 7-9"),
    (((15 << 16, UDP << 16 | 53),), "protocols 15-16, udp/0-53"),
    (((16 << 16, UDP << 16 | 53),), "protocol 16, udp/0-53"),
    (((TCP << 16 | 65535, 7 << 16),), "tcp/65535, protocol 7"),
])
def test_services(ranges, shown):
    assert show_services(ranges) == shown


def test_ports_and_one_service():
    assert show_ports(((1, 1), (5, 9), (11, 11), (13, 13), (15, 15))) == "1, 5-9, 11, 13 and 1 more"
    assert show_service(TCP << 16 | 443) == "tcp/443"
    assert show_service(ICMP << 16 | 8 << 8) == "icmp type 8"


def test_arithmetic():
    assert merge([(5, 6), (1, 2), (3, 3), (8, 9), (1, 1)]) == ((1, 3), (5, 6), (8, 9))
    assert overlap(((1, 5), (8, 9)), ((2, 2), (5, 8))) == ((2, 2), (5, 5), (8, 8))
    assert overlap(((1, 5),), ((6, 9),)) == ()
    for number, inside in ((0, False), (1, True), (5, True), (6, False), (8, True), (10, False)):
        assert holds(((1, 5), (8, 9)), number) is inside

"""The way a packet takes, in networks small enough to work it out by hand."""
from __future__ import annotations

import pytest

from drawings import drawn, follow, ways
from pynsv.paths import Known, Network, compare, faults
from pynsv.paths.changes import unsure
from pynsv.paths.network import address_of, holds, prefix_of, show


@pytest.mark.parametrize("text", ["10.0.0.0", "10.0.0.0/", "10.0.0.0/x", "10.0.0.0/33",
                                  "10.0.0.0/-1", "2001:db8::/129", "10.0.0/24", "", "/24"])
def test_what_is_not_a_prefix(text):
    with pytest.raises(ValueError, match="is not a"):
        prefix_of(text)


def test_what_is_in_a_prefix():
    for prefix, inside, outside in (
            ("10.1.0.0/16", ("10.1.2.3", "10.1.0.0/16", "10.1.2.0/24"), ("10.2.0.0", "10.0.0.0/8")),
            ("10.0.0.0/16", ("10.0.0.0/24",), ("10.0.0.0/8",)),
            ("0.0.0.0/0", ("0.0.0.1", "0.0.0.0/0"), ("::1", "::/0"))):
        for text in (*inside, *outside):
            what = prefix_of(text) if "/" in text else address_of(text)
            assert holds(prefix_of(prefix), what) == (text in inside), text


LINE = """
    r1
      Ethernet1 10.0.12.1/30
      10.0.23.0/30 ospf 10.0.12.2 Ethernet1
      10.0.30.0/24 ospf 10.0.12.2 Ethernet1
      10.255.0.3/32 ospf 10.0.12.2 Ethernet1
    r2
      Ethernet1 10.0.12.2/30
      Ethernet2 10.0.23.1/30
      10.0.30.0/24 ospf 10.0.23.2 Ethernet2
      10.255.0.3/32 ospf 10.0.23.2 Ethernet2
    r3
      Ethernet1 10.0.23.2/30
      Vlan30 10.0.30.1/24
      Loopback0 10.255.0.3/32
      10.0.12.0/30 ospf 10.0.23.1 Ethernet1
      0.0.0.0/0 static 203.0.113.1
      Ethernet9 203.0.113.2/30
"""


@pytest.mark.parametrize("start, address, expected", [
    ("r1", "10.255.0.3", "r1 > r2 > r3 own"),
    ("r1", "10.0.30.1", "r1 > r2 > r3 own"),            # the gateway itself
    ("r1", "10.0.30.77", "r1 > r2 > r3 lan Vlan30"),    # a host behind it
    ("r1", "10.0.23.2", "r1 > r2 > r3 own"),            # an address on a network of r2
    ("r1", "10.0.23.1", "r1 > r2 own"),
    ("r1", "10.0.12.1", "r1 own"),
    ("r1", "192.0.2.1", "r1 none"),
    ("r3", "192.0.2.1", "r3 out Ethernet9 203.0.113.1"),
    ("r3", "10.0.12.1", "r3 > r2 > r1 own"),
    ("r1", "2001:db8::1", "r1 none"),                   # there is no IPv6 table
])
def test_a_line_of_routers(start, address, expected):
    assert ways(LINE, start, address) == [expected]


FABRIC = """
    leaf1
      Ethernet1 10.1.0.1/31
      Ethernet2 10.1.0.3/31
      10.0.20.0/24 bgp 10.1.0.0 Ethernet1, 10.1.0.2 Ethernet2
      10.0.0.0/8 bgp 10.1.0.0 Ethernet1
    spine1
      Ethernet1 10.1.0.0/31
      Ethernet2 10.1.0.4/31
      10.0.20.0/24 bgp 10.1.0.5 Ethernet2
    spine2
      Ethernet1 10.1.0.2/31
      Ethernet2 10.1.0.6/31
      10.0.20.0/24 bgp 10.1.0.7 Ethernet2
    leaf2
      Ethernet1 10.1.0.5/31
      Ethernet2 10.1.0.7/31
      Vlan20 10.0.20.1/24
"""


def test_every_equal_cost_way_is_followed():
    assert ways(FABRIC, "leaf1", "10.0.20.9") == [
        "leaf1 > spine1 > leaf2 lan Vlan20", "leaf1 > spine2 > leaf2 lan Vlan20"]


def test_one_of_the_ways_can_be_the_one_that_fails():
    broken = FABRIC.replace("10.0.20.0/24 bgp 10.1.0.7 Ethernet2", "")
    assert ways(broken, "leaf1", "10.0.20.9") == [
        "leaf1 > spine1 > leaf2 lan Vlan20", "leaf1 > spine2 none"]
    ends = follow(broken, "leaf1", "10.0.20.9").fate.ends
    assert {(end.kind, end.lost) for end in ends} == {("lan", False), ("none", True)}


def test_the_longest_prefix_decides():
    assert ways(FABRIC, "leaf1", "10.0.21.9") == ["leaf1 > spine1 none"]


def test_a_loop():
    network = """
        r1
          Ethernet1 10.0.12.1/30
          0.0.0.0/0 static 10.0.12.2
        r2
          Ethernet1 10.0.12.2/30
          Ethernet2 10.0.23.1/30
          10.0.0.0/16 static 10.0.12.1, 10.0.23.2
        r3
          Ethernet1 10.0.23.2/30
          Vlan30 10.0.30.1/24
    """
    assert ways(network, "r1", "10.0.30.9") == ["r1 > r2 > r1 ...", "r1 > r2 > r3 lan Vlan30"]
    ends = {end.kind: end for end in follow(network, "r1", "10.0.30.9").fate.ends}
    assert ends["loop"].among == ("r1", "r2")
    assert ways(network, "r3", "10.0.30.9") == ["r3 lan Vlan30"]


def test_a_device_that_sends_into_a_loop_is_not_in_it():
    network = """
        r0
          Ethernet1 10.0.1.1/30
          0.0.0.0/0 static 10.0.1.2
        r1
          Ethernet1 10.0.1.2/30
          Ethernet2 10.0.12.1/30
          0.0.0.0/0 static 10.0.12.2
        r2
          Ethernet1 10.0.12.2/30
          0.0.0.0/0 static 10.0.12.1
    """
    end, = follow(network, "r0", "192.0.2.1").fate.ends
    assert (end.kind, end.among) == ("loop", ("r1", "r2"))


def test_two_loops_on_the_ways_of_one_packet():
    network = """
        r1
          Ethernet1 10.0.12.1/30
          0.0.0.0/0 static 10.0.12.2
        r2
          Ethernet1 10.0.12.2/30
          Ethernet2 10.0.23.1/30
          0.0.0.0/0 static 10.0.12.1, 10.0.23.2
        r3
          Ethernet1 10.0.23.2/30
          Ethernet2 10.0.34.1/30
          0.0.0.0/0 static 10.0.34.2
        r4
          Ethernet1 10.0.34.2/30
          0.0.0.0/0 static 10.0.34.1
    """
    assert {end.among for end in follow(network, "r1", "192.0.2.1").fate.ends} == {
        ("r1", "r2"), ("r3", "r4")}


# A next hop that isn't on a network of the device. BGP gives those.
RECURSIVE = """
    r1
      Ethernet1 10.0.12.1/30
      Ethernet2 10.0.13.1/30
      10.255.0.9/32 ospf 10.0.12.2 Ethernet1, 10.0.13.2 Ethernet2
      192.0.2.0/24 bgp 10.255.0.9
      198.51.100.0/24 bgp 192.0.2.7
      203.0.113.0/24 bgp 10.99.0.1
    r2
      Ethernet1 10.0.12.2/30
      Ethernet2 10.0.29.1/30
      192.0.2.0/24 bgp 10.0.29.2 Ethernet2
      198.51.100.0/24 static Null0
    r3
      Ethernet1 10.0.13.2/30
      Ethernet2 10.0.39.1/30
      192.0.2.0/24 bgp 10.0.39.2 Ethernet2
    r9
      Loopback0 10.255.0.9/32
      Ethernet1 10.0.29.2/30
      Ethernet2 10.0.39.2/30
      Vlan2 192.0.2.1/24
"""


@pytest.mark.parametrize("address, expected", [
    ("192.0.2.5", ["r1 > r2 > r9 lan Vlan2", "r1 > r3 > r9 lan Vlan2"]),
    # By way of 192.0.2.7, which is itself by way of 10.255.0.9.
    ("198.51.100.1", ["r1 > r2 dropped", "r1 > r3 none"]),
    ("203.0.113.1", ["r1 unresolved 10.99.0.1"]),
])
def test_the_device_looks_a_next_hop_up_too(address, expected):
    assert ways(RECURSIVE, "r1", address) == expected


@pytest.mark.parametrize("routes, expected", [
    ("0.0.0.0/0 static 10.0.12.2", "r1 > r2 own"),
    # The only way to the next hop is the route that has it.
    ("10.99.0.0/16 bgp 10.99.0.1", "r1 unresolved 10.99.0.1"),
    ("10.99.0.0/16 bgp 10.98.0.1\n10.98.0.0/16 static 10.99.0.1", "r1 unresolved 10.99.0.1"),
])
def test_a_next_hop_by_way_of_another_route(routes, expected):
    routes = "\n      ".join(routes.splitlines())
    found = ways(f"""
    r1
      Ethernet1 10.0.12.1/30
      10.99.7.0/24 bgp 10.99.0.1
      {routes}
    r2
      Ethernet1 10.0.12.2/30
      Loopback0 10.99.7.7/32
    """, "r1", "10.99.7.7")
    assert found == [expected]


VRFS = """
    pe1
      Ethernet1 10.0.0.1/30
      Ethernet2 10.0.0.1/30 vrf RED
      Loopback0 10.255.0.1/32
      10.255.0.2/32 ospf 10.0.0.2 Ethernet1
      10.8.0.0/24 ospf 10.0.0.2 Ethernet1
      10.8.0.0/24 static 10.0.0.2 Ethernet2 vrf RED
      10.7.0.0/24 bgp 10.255.0.2 vrf RED
      10.6.0.0/24 bgp 10.255.0.2 Ethernet1 vrf RED
      10.5.0.0/24 bgp 10.255.0.2 Vxlan1 vrf RED
      10.4.0.0/24 bgp - vrf RED
      10.3.0.0/24 bgp 10.0.0.2 Ethernet2 vrf BLUE
      0.0.0.0/0 static 10.0.0.2 vrf GREEN
      lldp Ethernet1 pe2 Ethernet1
      lldp Ethernet2 ce1 Ethernet1
    pe2
      Ethernet1 10.0.0.2/30
      Loopback0 10.255.0.2/32
      Vlan8 10.8.0.1/24
    ce1
      Ethernet1 10.0.0.2/30
      Vlan8 10.8.0.1/24
      Vlan3 10.3.0.1/24
"""


@pytest.mark.parametrize("start, address, expected", [
    ("pe1", "10.8.0.9", "pe1 > pe2 lan Vlan8"),
    ("pe1 RED", "10.8.0.9", "pe1 RED > ce1 lan Vlan8"),     # the same address, in the other VRF
    ("pe1 RED", "10.7.0.9", "pe1 RED vpn 10.255.0.2"),      # only the main table has a way to it
    ("pe1 RED", "10.6.0.9", "pe1 RED vpn Ethernet1 10.255.0.2"),
    ("pe1 RED", "10.5.0.9", "pe1 RED vpn Vxlan1 10.255.0.2"),
    ("pe1 RED", "10.4.0.9", "pe1 RED vpn"),
    ("pe1 BLUE", "10.3.0.9", "pe1 BLUE > ce1 lan Vlan3"),   # a route that leaks into another VRF
    ("pe1 GREEN", "10.8.0.9", "pe1 GREEN vpn 10.0.0.2"),
    ("pe1 RED", "10.255.0.1", "pe1 RED none"),
])
def test_vrfs(start, address, expected):
    assert ways(VRFS, start, address) == [expected]


@pytest.mark.parametrize("ports, expected", [
    # On a link between two, it can only be the other one.
    ("r1 10.0.0.1/30, r2 10.0.0.2/30", "r1 > r2 none"),
    ("r1 10.0.0.0/31, r2 10.0.0.1/31", "r1 > r2 none"),
    ("r1 2001:db8::/127, r2 2001:db8::1/127", "r1 > r2 none"),
    ("r1 10.0.0.1/30, r2 10.0.1.2/30", "r1 out Tunnel0"),
    # One of its networks is enough to know that it is such a link.
    ("r1 10.0.0.1/30, r1 10.8.0.1/24, r2 10.0.0.2/30, r2 10.8.0.2/24", "r1 > r2 none"),
    # On a network with more, it is whoever answers.
    ("r1 10.0.0.1/29, r2 10.0.0.2/29", "r1 unsure Tunnel0 r2"),
    ("r1 10.0.0.1/29, r10 10.0.0.3/29, r2 10.0.0.2/29", "r1 unsure Tunnel0 r2|r10"),
    ("r1 10.0.0.1/29", "r1 out Tunnel0"),
])
def test_a_route_that_names_only_an_interface(ports, expected):
    address = "2001:db8:9::1" if "::" in ports else "192.0.2.1"
    devices: dict[str, list[str]] = {}
    for device, port in (one.split() for one in ports.split(", ")):
        devices.setdefault(device, [device]).append(f"  Tunnel0 {port}")
    devices["r1"].append(f"  {'::/0' if '::' in ports else '0.0.0.0/0'} static Tunnel0")
    text = "\n".join(line for lines in devices.values() for line in lines)
    assert ways(text, "r1", address) == [expected]


# IPv6


def test_a_link_local_next_hop_is_the_device_on_that_link():
    """fe80::1 is on every link. The one on this link is on the same network."""
    network = """
        r1
          Ethernet1 2001:db8:12::1/64
          Ethernet1 fe80::1/64
          Ethernet2 2001:db8:13::1/64
          Ethernet2 fe80::1/64
          2001:db8:3::/64 ospf fe80::2 Ethernet2
          2001:db8:2::/64 ospf fe80::2 Ethernet1
          lldp Ethernet1 r2
          lldp Ethernet2 r3
        r2
          Ethernet1 2001:db8:12::2/64
          Ethernet1 fe80::2/64
          Vlan2 2001:db8:2::1/64
        r3
          Ethernet1 2001:db8:13::2/64
          Ethernet1 fe80::2/64
          Vlan3 2001:db8:3::1/64
    """
    assert ways(network, "r1", "2001:db8:3::9") == ["r1 > r3 lan Vlan3"]
    assert ways(network, "r1", "2001:db8:2::9") == ["r1 > r2 lan Vlan2"]
    # Without LLDP, the global addresses on the links tell them apart.
    alone = "\n".join(line for line in network.splitlines() if "lldp" not in line)
    assert ways(alone, "r1", "2001:db8:3::9") == ["r1 > r3 lan Vlan3"]


def test_links_with_nothing_but_link_local_addresses():
    network = """
        r1
          Ethernet1 fe80::1/64
          Ethernet2 fe80::1/64
          2001:db8:3::/64 ospf fe80::2 Ethernet2
          lldp Ethernet1 r2
          lldp Ethernet2 r3
        r2
          Ethernet1 fe80::2/64
        r3
          Ethernet1 fe80::2/64
          Vlan3 2001:db8:3::1/64
    """
    assert ways(network, "r1", "2001:db8:3::9") == ["r1 > r3 lan Vlan3"]
    alone = "\n".join(line for line in network.splitlines() if "lldp" not in line)
    assert ways(alone, "r1", "2001:db8:3::9") == ["r1 unsure Ethernet2 fe80::2 r2|r3"]


# IOS-XE and NX-OS don't say which link-local addresses they have.
SILENT = """
    r1
      Ethernet1 2001:db8:12::1/64
      Ethernet1 10.0.12.1/30
      2001:db8:3::/64 ospf fe80::5eff:fe00:5307 Ethernet1
    r2
      Ethernet1 10.0.12.2/30 {state}
      2001:db8:3::/64 connected Vlan3
      mac Ethernet1 {mac}
"""


@pytest.mark.parametrize("mac, state, expected", [
    ("02:00:5e:00:53:07", "", "r1 > r2 lan Vlan3"),     # the usual one, which is made from this
    # This is not r2's usual one. Somebody can have given it another.
    ("02:00:5e:00:53:08", "", "r1 unsure Ethernet1 fe80::5eff:fe00:5307 r2"),
    ("02:00:5e:00:53:07", "down", "r1 down Ethernet1 fe80::5eff:fe00:5307 r2 Ethernet1"),
])
def test_a_link_local_address_that_is_made_from_the_mac(mac, state, expected):
    network = SILENT.format(mac=mac, state=state)
    assert ways(network, "r1", "2001:db8:3::9") == [expected]


def test_a_device_that_lists_its_link_local_addresses_has_no_other():
    network = SILENT.format(mac="02:00:5e:00:53:07", state="") + "      Ethernet1 fe80::2/64\n"
    assert ways(network, "r1", "2001:db8:3::9") == ["r1 out Ethernet1 fe80::5eff:fe00:5307"]


ELSEWHERE = """
    r1
      Ethernet1 {ours}
      ::/0 static fe80::2 Ethernet1
      {seen}
    r3
      Ethernet1 {theirs}
      Ethernet1 fe80::2/64 {state}
"""


@pytest.mark.parametrize("ours, theirs, state, seen, expected", [
    ("2001:db8:12::1/64", "2001:db8:12::3/64", "", "", "r1 > r3 none"),
    # Every link can have an fe80::2, and this one is on another link.
    ("2001:db8:12::1/64", "2001:db8:13::3/64", "", "", "r1 out Ethernet1 fe80::2"),
    ("2001:db8:12::1/64", "2001:db8:13::3/64", "", "lldp Ethernet2 r3", "r1 out Ethernet1 fe80::2"),
    ("2001:db8:12::1/64", "2001:db8:13::3/64 down", "down", "", "r1 out Ethernet1 fe80::2"),
    ("2001:db8:12::1/64", "2001:db8:12::3/64 down", "down", "",
     "r1 down Ethernet1 fe80::2 r3 Ethernet1"),
    # OSPFv3 doesn't mind two networks on one link.
    ("2001:db8:12::1/64", "2001:db8:13::3/64", "", "lldp Ethernet1 r3", "r1 > r3 none"),
    # Nothing says that they are on two links, or on one.
    ("fe80::1/64", "2001:db8:13::3/64", "", "", "r1 unsure Ethernet1 fe80::2 r3"),
    ("2001:db8:12::1/64", "fe80::7/64", "", "", "r1 unsure Ethernet1 fe80::2 r3"),
    ("2001:db8:12::1/64", "fe80::7/64 down", "down", "", "r1 unsure Ethernet1 fe80::2 r3"),
])
def test_a_link_local_address_on_another_link_is_another_one(ours, theirs, state, seen, expected):
    network = ELSEWHERE.format(ours=ours, theirs=theirs, state=state, seen=seen)
    assert ways(network, "r1", "2001:db8:9::1") == [expected]
    # r3 had it at the other moment too. That doesn't make it the one that is gone.
    assert ways(network, "r1", "2001:db8:9::1", before=network) == [expected]


@pytest.mark.parametrize("ours, theirs", [
    ("2001:db8:12::1/64", "2001:db8:13::3/64"), ("fe80::1/64", "fe80::7/64")])
def test_no_other_link_has_an_address_that_is_made_from_a_mac(ours, theirs):
    network = ELSEWHERE.replace("fe80::2", "fe80::5eff:fe00:5302").format(
        ours=ours, theirs=theirs, state="", seen="")
    assert ways(network, "r1", "2001:db8:9::1") == ["r1 > r3 none"]


def test_link_local_addresses_that_all_routers_share():
    """r1 and r3 both have fe80::1. That doesn't make two sites of them."""
    assert ways("""
        r1
          Ethernet1 2001:db8:12::1/64
          Ethernet1 fe80::1/64
          2001:db8:2::/64 static 2001:db8:12::2
        r2
          Ethernet1 2001:db8:12::2/64
          Vlan2 2001:db8:2::1/64
        r3
          Ethernet1 2001:db8:13::1/64
          Ethernet1 fe80::1/64
    """, "r1", "2001:db8:2::9") == ["r1 > r2 lan Vlan2"]


def test_a_neighbour_on_a_link_without_addresses_can_have_the_next_hop():
    network = """
        r1
          Ethernet1 fe80::1/64
          ::/0 static fe80::2 Ethernet1
          lldp Ethernet1 r2
        r2
          port Ethernet1
    """
    assert ways(network, "r1", "2001:db8:9::1") == ["r1 unsure Ethernet1 fe80::2 r2"]
    assert ways(network.replace("lldp Ethernet1 r2", ""), "r1", "2001:db8:9::1") == [
        "r1 out Ethernet1 fe80::2"]


def test_a_mac_can_be_all_that_is_known_of_a_device():
    network = """
        r1
          Ethernet1 2001:db8:12::1/64
          2001:db8:3::/64 ospf fe80::200:5eff:fe00:5307 Ethernet1
        r2
          mac Ethernet1 00:00:5e:00:53:07
          no routes: it timed out
    """
    assert ways(network, "r1", "2001:db8:3::9") == ["r1 > r2 unread"]
    assert wrong(network) == {}


# Who has the next hop


# Two sites that use the same addresses, and a hub that has a link to each.
SITES = """
    hub
      Ethernet1.100 192.168.1.1/30
      Ethernet2.100 192.168.1.1/30 vrf B
      10.1.0.0/24 static 192.168.1.2 Ethernet1.100
      10.1.0.0/24 static 192.168.1.2 Ethernet2.100 vrf B
      {seen}
    site1
      Ethernet1 192.168.1.2/30
      Vlan10 10.1.0.1/24
      Loopback0 10.255.0.1/32
    site2
      Ethernet1 192.168.1.2/30
      Vlan10 10.1.0.1/24
      Loopback0 10.255.0.2/32
"""


@pytest.mark.parametrize("seen, one, two", [
    ("lldp Ethernet1 site1\n      lldp Ethernet2 site2", "site1", "site2"),
    ("lldp Et1 site1.lab.example\n      lldp Et2 SITE2", "site1", "site2"),
    ("ospf Ethernet1.100 10.255.0.1\n      ospf Ethernet2.100 10.255.0.2", "site1", "site2"),
    ("lldp Ethernet1 site1\n      lldp Ethernet2 -", "site1", None),
    ("lldp Ethernet1 phone", None, None),
    # Whoever is seen on one port of a router says nothing of another port.
    ("lldp Ethernet2 site1", None, "site1"),
    ("port Ethernet7\n      lldp Ethernet7 site2", None, None),
    ("", None, None),
])
def test_two_devices_with_one_address(seen, one, two):
    network = SITES.format(seen=seen)
    for start, port, expected in (("hub", "Ethernet1.100", one), ("hub B", "Ethernet2.100", two)):
        assert ways(network, start, "10.1.0.9") == [
            f"{start} > {expected} lan Vlan10" if expected else
            f"{start} unsure {port} 192.168.1.2 site1|site2"]


@pytest.mark.parametrize("ports, one, two", [
    (("Et1", "Et2"), "site2", "site1"),
    (("Et1", None), "site2", None),
    ((None, "some port"), None, None),      # that doesn't say which port of the hub it is
])
def test_the_other_end_can_be_the_one_that_says_who_is_there(ports, one, two):
    second, first = (f"      lldp Ethernet1 hub {port or ''}\n" for port in ports)
    network = SITES.format(seen="").replace("    site2", first + "    site2") + second
    for start, port, expected in (("hub", "Ethernet1.100", one), ("hub B", "Ethernet2.100", two)):
        assert ways(network, start, "10.1.0.9") == [
            f"{start} > {expected} lan Vlan10" if expected else
            f"{start} unsure {port} 192.168.1.2 site1|site2"]


@pytest.mark.parametrize("port", ["Vlan5", "Port-channel5", "irb.5", "ae5.0"])
def test_a_vlan_and_a_port_channel_are_made_of_ports(port):
    """They see nobody themselves. Their ports do, and have no network of their own."""
    network = f"""
        r1
          {port} 10.0.5.9/24
          Ethernet3 10.0.6.9/24
          Ethernet4 10.0.7.9/24 apart
          port Ethernet1
          port Ethernet2
          0.0.0.0/0 static 10.0.5.1 {port}
          lldp Ethernet1 leaf1
          lldp Ethernet2 leaf2
          lldp Ethernet3 leaf3
          lldp Ethernet4 leaf4
        leaf1
          Vlan5 10.0.5.1/24
        leaf2
          Vlan5 10.0.5.1/24
        leaf3
          Vlan5 10.0.5.1/24
        leaf4
          Vlan5 10.0.5.1/24
    """
    assert ways(network, "r1", "192.0.2.1") == ["r1 > leaf1 none", "r1 > leaf2 none"]
    # OSPF knows which of the devices on those ports are in this VLAN.
    router = network + "          Loopback0 10.255.0.4/32\n"
    router = router.replace("lldp Ethernet1", f"ospf {port} 10.255.0.4\n          lldp Ethernet1")
    assert ways(router, "r1", "192.0.2.1") == ["r1 > leaf4 none"]


def test_a_port_with_only_a_link_local_address_is_not_in_a_vlan():
    """What it sees is at its own other end."""
    assert ways("""
        r1
          Vlan5 fe80::9/64
          Vlan5 2001:db8:5::9/64
          Ethernet3 fe80::9/64
          port Ethernet1
          ::/0 static fe80::1 Vlan5
          lldp Ethernet1 leaf1
          lldp Ethernet3 leaf3
        leaf1
          Vlan5 fe80::1/64
        leaf3
          Ethernet1 fe80::1/64
    """, "r1", "2001:db8:9::1") == ["r1 > leaf1 none"]


def test_two_devices_with_one_name_in_two_domains():
    network = SITES.replace("site1\n", "site.north.example\n").replace(
        "site2\n", "site.south.example\n")
    for name, expected in (("site.north.example", "hub > site.north.example lan Vlan10"),
                           ("site", "hub unsure Ethernet1.100 192.168.1.2 "
                                    "site.north.example|site.south.example")):
        assert ways(network.format(seen=f"lldp Ethernet1 {name}"), "hub", "10.1.0.9") == [expected]
    # One device goes by its short name as well.
    network = SITES.replace("site1\n", "site1.north.example\n")
    assert ways(network.format(seen="lldp Ethernet1 site1"), "hub", "10.1.0.9") == [
        "hub > site1.north.example lan Vlan10"]


def test_a_cable_from_one_vrf_to_another():
    """The device sees itself, and somewhere else is another one with the same addresses."""
    network = """
        r1
          Ethernet1 192.168.1.1/30
          Ethernet2 192.168.1.2/30 vrf B
          Vlan10 10.1.0.1/24 vrf B
          10.1.0.0/24 static 192.168.1.2
          lldp Ethernet1 r1 Ethernet2
        site1
          Ethernet1 192.168.1.2/30
          Vlan10 10.1.0.1/24
    """
    assert ways(network, "r1", "10.1.0.9") == ["r1 > r1 B lan Vlan10"]


NOBODY = """
    r1
      Ethernet1 10.0.0.1/24
      0.0.0.0/0 static 10.0.0.2
    {neighbor}
"""


@pytest.mark.parametrize("neighbor, expected", [
    ("", "r1 out Ethernet1 10.0.0.2"),
    ("r2\n      Ethernet1 10.0.0.3/24", "r1 out Ethernet1 10.0.0.2"),
    ("r2\n      Ethernet1 10.0.0.2/24 down", "r1 down Ethernet1 10.0.0.2 r2 Ethernet1"),
    # It is there, and the only tables that r2 gave don't say in which VRF.
    ("r2\n      Ethernet1 10.0.0.2/24 apart", "r1 unsure Ethernet1 10.0.0.2 r2"),
    ("r2\n      Ethernet1 10.0.0.2/24 apart\n      lldp Ethernet1 r1 Et1",
     "r1 unsure Ethernet1 10.0.0.2 r2"),
    # r2 is on that network, and doesn't say with which address.
    ("r2\n      10.0.0.0/24 connected Ethernet1", "r1 unsure Ethernet1 10.0.0.2 r2"),
    ("r2\n      Ethernet1 10.0.0.2/24\n      no routes: it timed out", "r1 > r2 unread"),
    ("r2\n      Ethernet1 10.0.0.2/24\n      no routes", "r1 > r2 unread"),
    ("r2\n      Ethernet1 10.0.0.2/24 down\n      no routes",
     "r1 down Ethernet1 10.0.0.2 r2 Ethernet1"),
    # Neither of these is a network that r2 is on.
    ("r2\n      10.0.0.0/24 connected Null0", "r1 out Ethernet1 10.0.0.2"),
    ("r2\n      10.0.0.0/24 connected", "r1 out Ethernet1 10.0.0.2"),
    # Another site can use the same addresses. That r2 has this one doesn't put it at the other
    # end of r1's port, unless they see each other.
    ("r2\n      Ethernet1 10.0.0.2/30", "r1 unsure Ethernet1 10.0.0.2 r2"),
    ("r2\n      Ethernet1 10.0.0.2/30 down", "r1 unsure Ethernet1 10.0.0.2 r2"),
    ("r2\n      Ethernet1 10.0.0.2/30\n      no routes", "r1 unsure Ethernet1 10.0.0.2 r2"),
    ("r2\n      Loopback0 10.0.0.2/32", "r1 unsure Ethernet1 10.0.0.2 r2"),
    ("r2\n      Loopback0 10.0.0.2/32\n      lldp Ethernet7 r1 Et1", "r1 > r2 none"),
    ("r2\n      Ethernet1 10.0.0.2/30\n    r3\n      Ethernet1 10.0.0.2/24", "r1 > r3 none"),
])
def test_a_next_hop_that_nobody_can_be_seen_to_have(neighbor, expected):
    assert ways(NOBODY.format(neighbor=neighbor), "r1", "192.0.2.1") == [expected]


NO_ANSWER = """
    r1
      Ethernet1 10.0.0.1/24
      Ethernet2 10.0.9.1/30
      0.0.0.0/0 static {hop}
      {seen}
    r2
      no answer: it timed out
    r3
      no answer: refused
    {more}
"""


@pytest.mark.parametrize("hop, seen, more, expected", [
    ("10.0.0.2", "", "", "unsure Ethernet1 10.0.0.2 r2|r3"),
    ("Ethernet2", "", "", "unsure Ethernet2 r2|r3"),
    ("Tunnel1", "", "", "unsure Tunnel1 r2|r3"),
    # r1 sees one of them there. Any other name can be what r2 or r3 calls itself.
    ("10.0.0.2", "lldp Ethernet1 r3 Et7", "", "unsure Ethernet1 10.0.0.2 r3"),
    ("Ethernet2", "lldp Ethernet2 r3 Et7", "", "unsure Ethernet2 r3"),
    ("10.0.0.2", "lldp Ethernet2 r3 Et7", "", "unsure Ethernet1 10.0.0.2 r2|r3"),
    ("10.0.0.2", "lldp Ethernet1 r9 Et7", "", "unsure Ethernet1 10.0.0.2 r2|r3"),
    # The address is on r4, or r4 could have it, so it needn't be one of the two.
    ("10.0.0.2", "", "r4\n      Ethernet1 10.0.0.2/24", "> r4 none"),
    ("10.0.0.2", "", "r4\n      Ethernet1 10.0.0.2/24 down",
     "down Ethernet1 10.0.0.2 r4 Ethernet1"),
    ("10.0.0.2", "", "r4\n      10.0.0.0/24 connected Ethernet1", "unsure Ethernet1 10.0.0.2 r4"),
    ("10.0.0.2", "", "r4\n      Ethernet1 10.0.0.3/24", "unsure Ethernet1 10.0.0.2 r2|r3"),
    # Nobody is asked for these.
    ("Null0", "", "", "dropped"),
    ("-", "", "", "vpn"),
])
def test_a_device_that_said_nothing_could_have_any_address(hop, seen, more, expected):
    network = NO_ANSWER.format(hop=hop, seen=seen, more=more)
    assert ways(network, "r1", "192.0.2.1") == [f"r1 {expected}"]
    assert ways(network, "r1", "10.0.0.77") == ["r1 lan Ethernet1"]     # that is a host


def test_a_device_that_said_something_says_which_addresses_it_has():
    """Its interfaces do, and so do its connected routes."""
    r2 = "r2\n      Vlan7 10.0.7.1/24"
    assert ways(NOBODY.format(neighbor=f"{r2}\n      no routes: it timed out"), "r1",
                "192.0.2.1") == ["r1 out Ethernet1 10.0.0.2"]
    for more in ("", " vrf RED"):
        snapshot = drawn(NOBODY.format(neighbor=r2 + more))
        del snapshot.devices["r2"].features["interfaces"]
        assert ways(snapshot, "r1", "192.0.2.1") == ["r1 out Ethernet1 10.0.0.2"]


@pytest.mark.parametrize("r2, r3, expected", [
    ("no answer: refused", "no answer: refused", "unsure Ethernet1 10.0.0.2 r2|r3"),
    ("Ethernet1 10.0.0.2/24", "no answer: refused", "> r2 unread"),
    # The other snapshot says which addresses r2 has, and this isn't one of them.
    ("Ethernet1 10.0.0.3/24", "no answer: refused", "unsure Ethernet1 10.0.0.2 r3"),
    ("Ethernet1 10.0.0.3/24", "Ethernet1 10.0.0.4/24", "out Ethernet1 10.0.0.2"),
])
def test_another_snapshot_knows_the_addresses_of_a_device_that_said_nothing(r2, r3, expected):
    before = NOBODY.format(neighbor=f"r2\n      {r2}\n    r3\n      {r3}")
    after = NO_ANSWER.format(hop="10.0.0.2", seen="", more="")
    assert ways(after, "r1", "192.0.2.1", before) == [f"r1 {expected}"]
    if ">" not in expected:         # and the other way around, this one tells about the other
        assert ways(before, "r1", "192.0.2.1", after) == [f"r1 {expected}"]


@pytest.mark.parametrize("now, expected", [
    ("r2\n      Ethernet1 10.0.0.3/24", "r1 gone Ethernet1 10.0.0.2 r2"),
    ("r2\n      no routes: it timed out", "r1 > r2 unread"),
    ("r2\n      Ethernet1 10.0.0.2/24 apart", "r1 unsure Ethernet1 10.0.0.2 r2"),
    ("r2\n      Loopback0 10.0.0.2/32", "r1 unsure Ethernet1 10.0.0.2 r2"),     # it still has it
    ("r2\n      Ethernet1 10.0.0.3/24\n    r3\n      Loopback0 10.0.0.2/32",
     "r1 gone Ethernet1 10.0.0.2 r2"),
    ("r3\n      Ethernet1 10.0.0.3/24", "r1 > r2 unread"),      # r2 wasn't read this time
    # Its interfaces weren't read, and it is still on that network.
    ("r2\n      10.0.0.0/24 connected Ethernet1", "r1 unsure Ethernet1 10.0.0.2 r2"),
])
def test_a_next_hop_that_a_device_had_before(now, expected):
    before = NOBODY.format(neighbor="r2\n      Ethernet1 10.0.0.2/24")
    after = NOBODY.format(neighbor=now)
    assert ways(after, "r1", "192.0.2.1", before) == [expected]
    # A packet to the address itself ends the same way.
    assert ways(after, "r1", "10.0.0.2", before) == [expected]


@pytest.mark.parametrize("now, expected", [
    ("Ethernet1 fe80::5/64\n          Ethernet2 fe80::2/64\n          Ethernet2 2001:db8:23::2/64",
     "r1 gone Ethernet1 fe80::2 r2"),
    # The link has another network now, or none. It can still be the same link.
    ("Ethernet1 fe80::2/64\n          Ethernet1 2001:db8:99::2/64",
     "r1 unsure Ethernet1 fe80::2 r2"),
    ("Ethernet1 fe80::2/64", "r1 unsure Ethernet1 fe80::2 r2"),
])
def test_a_link_local_next_hop_that_a_device_had_before(now, expected):
    network = """
        r1
          Ethernet1 2001:db8:12::1/64
          ::/0 ospf fe80::2 Ethernet1
        r2
          {}
    """
    before = network.format("Ethernet1 fe80::2/64\n          Ethernet1 2001:db8:12::2/64")
    assert ways(network.format(now), "r1", "2001:db8:9::1", before) == [expected]


def test_a_host_is_on_the_network_even_if_a_device_elsewhere_has_its_address():
    network = NOBODY.format(neighbor="r2\n      Loopback0 10.0.0.2/32")
    assert ways(network, "r1", "10.0.0.2") == ["r1 lan Ethernet1"]


@pytest.mark.parametrize("before, expected", [
    ("", "r1 lan Ethernet1"),
    ("r1\n  Ethernet1 10.0.0.1/24", "r1 lan Ethernet1"),
    # It was r2's address, and r2 doesn't tell if it still is.
    ("r1\n  Ethernet1 10.0.0.1/24\nr2\n  Ethernet1 10.0.0.7/24", "r1 unsure Ethernet1 10.0.0.7 r2"),
])
def test_an_address_on_the_network_is_a_host_unless_a_device_had_it(before, expected):
    network = NOBODY.format(neighbor="r2\n      10.0.0.0/24 connected Ethernet1")
    assert ways(network, "r1", "10.0.0.7", before) == [expected]


@pytest.mark.parametrize("state, expected", [
    ("", "r1 > r2 none"), ("down", "r1 down Ethernet1 10.255.0.2 r2 Loopback0")])
def test_a_port_without_an_address_leads_to_whoever_has_the_next_hop(state, expected):
    assert ways(f"""
        r1
          0.0.0.0/0 ospf 10.255.0.2 Ethernet1
        r2
          Loopback0 10.255.0.2/32 {state}
    """, "r1", "192.0.2.1") == [expected]


def test_who_is_at_the_other_end_of_a_link_can_be_a_device_that_was_not_read():
    assert ways("""
        r1
          Tunnel0 10.0.0.1/30
          0.0.0.0/0 static Tunnel0
        r2
          Tunnel0 10.0.0.2/30
          no routes
    """, "r1", "192.0.2.1") == ["r1 > r2 unread"]


def test_a_neighbour_that_names_no_port_says_nothing_of_a_route_without_one():
    assert ways("""
        r1
          10.0.0.7/32 static 10.0.0.7
        r2
          Loopback0 10.0.0.7/32
          lldp Ethernet1 r1
        r3
          Loopback0 10.0.0.7/32
    """, "r1", "10.0.0.7") == ["r1 lan"]


@pytest.mark.parametrize("route, address, expected", [
    ("192.0.2.0/24 static Null0", "192.0.2.1", "r1 dropped"),
    ("192.0.2.0/24 static", "192.0.2.1", "r1 dropped"),                     # a reject on Junos
    ("10.0.0.7/32 other 10.0.0.7 Ethernet1", "10.0.0.7", "r1 lan Ethernet1"),   # a host on NX-OS
    ("10.0.0.1/32 local Ethernet1", "10.0.0.1", "r1 own"),
    ("10.0.9.2/32 connected Dialer1", "10.0.9.2", "r1 lan Dialer1"),    # who has dialled in
    ("10.0.9.2/32 connected Loopback1", "10.0.9.2", "r1 own"),
    ("224.0.0.0/4 static Null0", "224.0.0.5", "r1 none"),       # nobody looks a group up
    ("fe80::/10 connected Null0", "fe80::1", "r1 none"),
])
def test_routes_that_are_not_to_a_next_hop(route, address, expected):
    assert ways(f"""
    r1
      Ethernet1 10.0.0.1/24
      {route}
    """, "r1", address) == [expected]


def test_the_route_says_that_an_address_is_there_where_the_interface_does_not():
    """IOS-XE and NX-OS don't list the IPv6 addresses of an interface, but have a local route."""
    network = """
        r1
          Ethernet1 2001:db8::1/64
          ::/0 static 2001:db8::2
        r2
          2001:db8::/64 connected Ethernet1
          2001:db8::2/128 local Ethernet1
          2001:db8:ff::2/128 connected Loopback0
    """
    assert ways(network, "r1", "2001:db8:ff::2") == ["r1 > r2 own"]


# All of them


def said(before: str, after: str) -> dict[str, list[str]]:
    """What became of each path: {'lost': ['10.0.0.0/24 from r1']}"""
    found = compare(Known(drawn(before), "before"), Known(drawn(after), "after"))
    kinds: dict[str, list[str]] = {}
    for group in found.groups:
        for prefix, nodes in group.paths.items():
            names = ", ".join(" ".join(node).removesuffix(" default") for node in nodes)
            kinds.setdefault(group.said.kind + " partly" * group.said.partly, []).append(
                f"{show(prefix)} from {names}")
    if found.missing:
        kinds["missing"] = [f"{device}: {why}" for device, why in found.missing.items()]
    return kinds


def test_nothing_changed():
    assert said(FABRIC, FABRIC) == {}


def test_a_route_that_is_gone_on_one_of_the_ways():
    after = FABRIC.replace("10.0.20.0/24 bgp 10.1.0.7 Ethernet2", "")
    assert said(FABRIC, after) == {
        "lost partly": ["10.0.20.0/24 from leaf1", "10.0.20.1/32 from leaf1"],
        "lost": ["10.0.20.0/24 from spine2", "10.0.20.1/32 from spine2"]}
    assert said(after, FABRIC) == {
        "found": ["10.0.20.0/24 from leaf1, spine2", "10.0.20.1/32 from leaf1, spine2"]}


def test_a_way_that_is_gone_is_told_apart_from_a_path_that_is_lost():
    after = FABRIC.replace("10.1.0.0 Ethernet1, 10.1.0.2 Ethernet2", "10.1.0.2 Ethernet2")
    assert said(FABRIC, after) == {
        "fewer": ["10.0.20.0/24 from leaf1", "10.0.20.1/32 from leaf1"]}
    assert said(after, FABRIC) == {
        "more": ["10.0.20.0/24 from leaf1", "10.0.20.1/32 from leaf1"]}


def test_another_way_and_another_place():
    before = FABRIC.replace("10.1.0.0 Ethernet1, 10.1.0.2 Ethernet2", "10.1.0.0 Ethernet1")
    other = FABRIC.replace("10.1.0.0 Ethernet1, 10.1.0.2 Ethernet2", "10.1.0.2 Ethernet2")
    assert said(before, other) == {
        "other": ["10.0.20.0/24 from leaf1", "10.0.20.1/32 from leaf1"]}
    outside = before.replace("10.0.20.0/24 bgp 10.1.0.5 Ethernet2",
                             "10.0.20.0/24 bgp 10.1.0.9 Ethernet2")
    assert said(before, outside) == {
        "elsewhere": ["10.0.20.0/24 from leaf1, spine1", "10.0.20.1/32 from leaf1, spine1"]}


def test_another_place_is_said_before_the_number_of_ways():
    one = "r1\n  Vlan1 10.0.0.1/24\n  0.0.0.0/0 static 10.0.0.4"
    two = one.replace("10.0.0.4", "10.0.0.2, 10.0.0.3")
    assert said(one, two) == said(two, one) == {"elsewhere": ["0.0.0.0/0 from r1"]}


@pytest.mark.parametrize("first, second, kind", [
    ("10.0.12.2", "203.0.113.2", ""),
    ("10.0.21.2", "203.0.113.2", "other"),      # it goes round over the other link
    ("10.0.12.2", "203.0.113.3", "elsewhere"),
    ("10.0.12.2", "10.0.21.1", "lost"),
])
def test_a_path_with_a_loop_on_it_can_still_change(first, second, kind):
    network = """
        r1
          Ethernet1 10.0.12.1/30
          Ethernet2 10.0.21.1/30
          0.0.0.0/0 static {}
        r2
          Ethernet1 10.0.12.2/30
          Ethernet2 10.0.21.2/30
          Ethernet3 203.0.113.1/24
          0.0.0.0/0 static 10.0.12.1, {}
    """
    found = said(network.format("10.0.12.2", "203.0.113.2"), network.format(first, second))
    assert [name for name, lines in found.items() if "0.0.0.0/0 from r1, r2" in lines] == (
        [kind] if kind else [])


def test_what_changes_beyond_a_loop_changes_the_way_out_of_it():
    network = """
        r1
          Ethernet1 10.0.12.1/30
          0.0.0.0/0 static 10.0.12.2
        r2
          Ethernet1 10.0.12.2/30
          Ethernet2 10.0.23.1/30
          0.0.0.0/0 static 10.0.12.1, 10.0.23.2
        r3
          Ethernet1 10.0.23.2/30
          Ethernet2 10.0.34.1/30
          Ethernet3 10.0.43.1/30
          0.0.0.0/0 static {}
        r4
          Ethernet1 10.0.34.2/30
          Ethernet2 10.0.43.2/30
          Ethernet3 203.0.113.1/24
          0.0.0.0/0 static 203.0.113.2
    """
    found = said(network.format("10.0.34.2"), network.format("10.0.43.2"))
    assert "0.0.0.0/0 from r1, r2, r3" in found["other"]


def test_a_vrf_that_is_only_in_one_of_the_two():
    before = """
        r1
          Ethernet1 10.0.0.1/24
          Vlan5     10.0.5.1/24 vrf RED
          10.0.6.0/24 static 10.0.5.9 vrf RED
    """
    after = "r1\n  Ethernet1 10.0.0.1/24"
    paths = ["10.0.5.0/24 from r1 RED", "10.0.6.0/24 from r1 RED"]
    assert said(before, after) == {"lost": paths}
    assert said(after, before) == {"found": paths}


def test_a_packet_that_is_lost_in_another_place_is_still_lost():
    before = FABRIC.replace("10.0.20.0/24 bgp 10.1.0.7 Ethernet2", "")
    after = before.replace("Ethernet2 10.1.0.6/31",
                           "Ethernet2 10.1.0.6/31\n      10.0.20.0/24 static Null0")
    assert said(before, after) == {
        "still partly": ["10.0.20.0/24 from leaf1", "10.0.20.1/32 from leaf1"],
        "still": ["10.0.20.0/24 from spine2", "10.0.20.1/32 from spine2"]}


def test_the_way_to_nowhere_is_no_news():
    network = """
        r1
          Ethernet1 10.0.12.1/30
          Ethernet2 10.0.13.1/30
          0.0.0.0/0 static {hop}
        r2
          Ethernet1 10.0.12.2/30
          Ethernet2 10.0.24.1/30
          0.0.0.0/0 static 10.0.24.2
        r3
          Ethernet1 10.0.13.2/30
          Ethernet2 10.0.34.1/30
          0.0.0.0/0 static 10.0.34.2
        r4
          Ethernet1 10.0.24.2/30
          Ethernet2 10.0.34.2/30
          0.0.0.0/0 static Null0
    """
    found = said(network.format(hop="10.0.12.2"), network.format(hop="10.0.13.2"))
    assert not any(line.startswith("0.0.0.0/0") for lines in found.values() for line in lines)
    assert "other" in found         # to the addresses of r4


def test_a_link_that_goes_down():
    after = FABRIC.replace("Ethernet2 10.1.0.6/31", "Ethernet2 10.1.0.6/31 down").replace(
        "Ethernet2 10.1.0.7/31", "Ethernet2 10.1.0.7/31 down").replace(
        "10.0.20.0/24 bgp 10.1.0.7 Ethernet2", "").replace(
        "10.1.0.0 Ethernet1, 10.1.0.2 Ethernet2", "10.1.0.0 Ethernet1")
    assert said(FABRIC, after) == {
        "fewer": ["10.0.20.0/24 from leaf1", "10.0.20.1/32 from leaf1"],
        # That the two ends don't reach their own address any more isn't listed.
        "lost": ["10.0.20.0/24 from spine2", "10.0.20.1/32 from spine2",
                 "10.1.0.6/32 from leaf2", "10.1.0.7/32 from spine2"]}


def test_an_address_that_moved_to_nobody():
    """r2 has another address now, and r1 still sends to the old one."""
    before = NOBODY.format(neighbor="r2\n      Ethernet1 10.0.0.2/24\n      Vlan9 192.0.2.1/24")
    after = before.replace("10.0.0.2/24", "10.0.0.3/24")
    found = compare(Known(drawn(before)), Known(drawn(after)))
    group, = (group for group in found.groups if (4, 0, 0) in group.paths)
    end, = group.said.ends
    assert (group.said.kind, end.kind, end.among) == ("still", "gone", ("r2",))
    lost = {frozenset(map(show, group.paths)) for group in found.groups
            if group.said.kind == "lost"}
    assert lost == {frozenset({"10.0.0.2/32"}), frozenset({"192.0.2.0/24", "192.0.2.1/32"})}


def test_an_address_that_moved_from_one_dead_port_to_another():
    """The packet is still lost at the same place."""
    before = """
        r1
          Ethernet1 10.0.0.1/24
          0.0.0.0/0 static 10.0.0.9
        r2
          Ethernet1 10.0.0.9/24 down
        r3
          Ethernet1 10.0.0.9/24 down
    """
    for one, other in (("r2", "r3"), ("r3", "r2")):
        first, second = (before.replace(f"{name}\n          Ethernet1 10.0.0.9/24", name + """
          Ethernet1 10.0.0.8/24""") for name in (one, other))
        assert ways(first, "r1", "192.0.2.1") == [f"r1 down Ethernet1 10.0.0.9 {other} Ethernet1"]
        assert not any(line.startswith("0.0.0.0/0") for lines in said(first, second).values()
                       for line in lines)


def test_a_device_that_could_not_be_read_is_not_called_a_change():
    after = LINE + "      no routes: it timed out\n"
    # Its addresses are known from its interfaces, so a packet to those still arrives.
    assert said(LINE, after) == {"missing": ["r3: it timed out (in after)"],
                                 "unknown": ["10.0.30.0/24 from r1, r2"]}


def test_a_device_that_is_in_one_of_the_two():
    after = LINE[:LINE.index("    r3")]
    found = said(LINE, after)
    assert found == {"missing": ["r3: it is only in before"], "unknown": [
        "10.0.23.2/32 from r1, r2", "10.0.30.0/24 from r1, r2", "10.0.30.1/32 from r1, r2",
        "10.255.0.3/32 from r1, r2"]}
    assert said(after, LINE) == {**found, "missing": ["r3: it is only in after"]}


def test_a_device_and_those_that_send_to_it_have_one_thing_to_say():
    """And devices that all lose a route of their own have one thing to say as well."""
    lost = "10.0.20.0/24 bgp 10.1.0.5 Ethernet2"
    before = FABRIC.replace("10.1.0.0 Ethernet1, 10.1.0.2 Ethernet2", "10.1.0.0 Ethernet1")
    found = compare(Known(drawn(before)), Known(drawn(before.replace(lost, ""))))
    group, = found.groups
    end, = group.said.ends
    assert (end.kind, end.node) == ("none", ("spine1", "default"))
    assert group.paths[4, 10 << 24 | 20 << 8, 24] == [("leaf1", "default"), ("spine1", "default")]

    routers = "\n".join(f"r{n}\n  Vlan1 10.0.1.{n}/24\n  0.0.0.0/0 static 10.0.1.254"
                        for n in range(1, 12))
    found = compare(Known(drawn(routers)), Known(drawn(
        routers.replace("0.0.0.0/0 static 10.0.1.254", ""))))
    group, = found.groups
    assert [(end.kind, end.node) for end in group.said.ends] == [("none", ("", ""))]
    assert [device for device, _ in group.paths[4, 0, 0]] == [f"r{n}" for n in range(1, 12)]


def test_the_first_and_last_address_of_a_network_are_not_paths():
    before = "r1\n  Vlan1 10.0.1.1/24\nr2\n  Vlan1 10.0.1.2/24"
    found = compare(Known(drawn(before)), Known(drawn(before + "\n  Vlan2 10.0.2.1/24")))
    assert [show(prefix) for prefix, _ in found.destinations] == [
        "10.0.1.0/24", "10.0.1.1/32", "10.0.1.2/32", "10.0.2.0/24", "10.0.2.1/32"]
    # Everybody has the same link-local ones, and nobody sends there from another network.
    ends = "r1\n  Ethernet1 fe80::1/64\n  Ethernet1 2001:db8::1/64"
    found = compare(Known(drawn(ends)), Known(drawn(ends)))
    assert [show(prefix) for prefix, _ in found.destinations] == [
        "2001:db8::/64", "2001:db8::1/128"]
    ends = "r1\n  Loopback1 10.0.1.1/24"
    found = compare(Known(drawn(ends)), Known(drawn(ends)))
    assert [show(prefix) for prefix, _ in found.destinations] == ["10.0.1.0/24", "10.0.1.1/32"]
    # On a link between two, they are the addresses of the two.
    ends = "r1\n  Ethernet1 10.0.0.0/31\nr2\n  Ethernet1 10.0.0.1/31"
    found = compare(Known(drawn(ends)), Known(drawn(ends)))
    assert [show(prefix) for prefix, _ in found.destinations] == ["10.0.0.0/32", "10.0.0.1/32"]


def wrong(text: str) -> dict[str, list[str]]:
    _, _, found = faults(Known(drawn(text)))
    lines: dict[str, list[str]] = {}
    for end, paths in found.items():
        for prefix, nodes in paths.items():
            names = ", ".join(device for device, _ in nodes)
            lines.setdefault(f"{end.kind} {end.node[0]}", []).append(f"{show(prefix)} from {names}")
    return lines


def test_what_is_wrong_in_one_snapshot():
    assert wrong(FABRIC) == {"none spine1": ["10.0.0.0/8 from leaf1", "10.1.0.6/32 from leaf1",
                                            "10.1.0.7/32 from leaf1"]}
    assert wrong(LINE) == {}


def test_a_route_to_nowhere_is_meant_to_be_one():
    assert wrong(NOBODY.format(neighbor="r2\n      Ethernet1 10.0.0.2/24\n"
                                      "      0.0.0.0/0 static Null0")) == {}


def test_a_next_hop_on_a_port_that_is_down_and_one_without_a_way_to_it():
    assert wrong(NOBODY.format(neighbor="r2\n      Ethernet1 10.0.0.2/24 down"))[
        "down r1"][0] == "0.0.0.0/0 from r1"
    assert wrong("r1\n  10.0.0.0/8 bgp 192.0.2.1") == {"unresolved r1": ["10.0.0.0/8 from r1"]}


def test_a_switch_that_does_not_route_is_not_missed():
    """It has an address, and that is all: no packet is followed from it, or on from it."""
    snapshot = drawn(LINE + "    sw1\n      Vlan30 10.0.30.2/24\n"
                     "      mac Vlan30 00:00:5e:00:53:30\n      no routes\n")
    snapshot.devices["r3"].features["routes"]["routes"]["default|10.9.0.0/16"] = {
        "vrf": "default", "prefix": "10.9.0.0/16", "protocol": "static",
        "next_hops": [{"address": "10.0.30.2", "interface": None}]}
    assert Known(snapshot).unread == {"sw1": "its routes are not in the snapshot"}
    snapshot.devices["sw1"].unsupported["routes"] = "IP routing not enabled"
    assert Known(snapshot).unread == {}
    assert ways(snapshot, "r1", "10.0.30.2") == ["r1 > r2 > r3 > sw1 own"]
    assert ways(snapshot, "r3", "10.9.0.1") == ["r3 > sw1 none"]
    assert compare(Known(snapshot), Known(snapshot)).starts == [
        (device, "default") for device in ("r1", "r2", "r3")]


def test_next_hops_that_can_not_be_placed_are_listed_in_order():
    found = unsure([Network(Known(drawn("""
        r10
          Ethernet1 10.0.0.1/24
          10.1.0.0/16 static 10.0.0.9
          10.2.0.0/16 static 10.0.0.8
          10.3.0.0/16 static Ethernet1
          10.4.0.0/16 static 10.0.0.9
        r2
          Ethernet1 10.0.0.2/24
          10.1.0.0/16 static 10.0.0.9
        r3
          10.0.0.0/24 connected Ethernet1
    """)))])
    assert [(end.node[0], end.address and show(end.address), end.among) for end in found] == [
        ("r2", "10.0.0.9", ("r3",)), ("r10", None, ("r2", "r3")), ("r10", "10.0.0.8", ("r3",)),
        ("r10", "10.0.0.9", ("r3",))]

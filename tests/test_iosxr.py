"""What the golden cases of IOS-XR don't reach."""
from __future__ import annotations

from pathlib import Path

import pytest

from pynsv import collectors
from pynsv.collectors import ParseError

GOLDEN = Path(__file__).parent / "golden" / "iosxr"
IPV4, IPV6 = "Table ID: 0xe0000003   RD version: 3", "Table ID: 0xe0800003   RD version: 3"


def test_a_long_bgp_address_on_a_line_of_its_own_and_a_dotted_as_number():
    summary = (
        "Address Family: IPv6 Unicast\n"
        "Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd\n"
        "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1\n"
        "                  0  1.10      12      14        4    0    0 00:05:01          7\n"
        "2001:db8::2       0 65002       0       0        1    0    0 1d02h    Idle (Admin)\n")
    found = collectors.get("iosxr", "bgp").read(summary, "").neighbors
    assert {key: (peer.remote_as, peer.state, peer.prefixes_received, peer.admin_up)
            for key, peer in found.items()} == {
        "default|2001:db8:aaaa:bbbb:cccc:dddd:eeee:1": (65546, "established", 7, True),
        "default|2001:db8::2": (65002, "idle", None, False)}


def test_the_table_of_a_vrf_says_which_family_it_is():
    row = "10.0.0.9          0 65009       5       5        4    0    0 00:01:10          {}\n"
    said = "".join(f"VRF: RED\n--------\n{table}\n{row.format(count)}"
                   for table, count in ((IPV6, 3), (IPV4, 2)))
    (peer,) = collectors.get("iosxr", "bgp").read("", said).neighbors.values()
    assert {name: family.prefixes_received for name, family in peer.address_families.items()} == {
        "ipv4": 2, "ipv6": 3}


def test_a_neighbour_with_only_vpn_routes_is_listed_without_a_family():
    said = ("Address Family: VPNv4 Unicast\n-----\nTable ID: 0x0   RD version: 0\n"
            "10.255.0.9        0 65003       5       5        4    0    0 00:01:10          6\n")
    (peer,) = collectors.get("iosxr", "bgp").read(said, "").neighbors.values()
    assert (peer.state, peer.address_families) == ("established", {})


def test_a_backup_path_carries_nothing():
    said = ("O    10.9.0.0/24 [110/20] via 10.0.0.1, 1d02h, TenGigE0/0/0/1\n"
            "                 [110/0] via 10.0.0.5, 1d02h, TenGigE0/0/0/2 (!)\n"
            "i L2 10.8.0.0/24 [115/20] via 10.0.0.1, 2w3d, Bundle-Ether10.200\n"
            "O E2 10.7.0.0/24 [110/1] via 10.0.0.1, 00:00:03, HundredGigE0/0/0/3\n")
    found = collectors.get("iosxr", "routes").read(said, "").routes
    assert [(key, route.protocol, [hop.interface for hop in route.next_hops])
            for key, route in found.items()] == [
        ("default|10.9.0.0/24", "ospf", ["TenGigE0/0/0/1"]),
        ("default|10.8.0.0/24", "isis", ["Bundle-Ether10.200"]),
        ("default|10.7.0.0/24", "ospf", ["HundredGigE0/0/0/3"])]


@pytest.mark.parametrize("feature", sorted(
    one.feature for one in collectors.available() if one.platform == "iosxr"))
def test_a_refused_command_is_not_an_empty_table(feature):
    with pytest.raises(ParseError):
        collectors.get("iosxr", feature).read("% Permission denied\n", "")


def test_an_arp_entry_whose_vrf_is_unknown_is_not_put_in_the_default_one():
    text = (GOLDEN / "arp" / "xrv9k_7_4_clab_live" / "input.txt").read_text()
    with pytest.raises(ParseError, match="which VRF"):
        collectors.get("iosxr", "arp").read(text, "")

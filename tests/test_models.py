"""The point of the models: the same network state looks the same on every platform."""
import json
from pathlib import Path

import pytest

from pynsv import collectors
from pynsv.collectors._util import canonical_interface, normalize_mac
from pynsv.models import MODELS

GOLDEN = Path(__file__).parent / "golden"


def _basic(platform, feature, case="basic"):
    folder = GOLDEN / platform / feature / case
    context = folder / "context.txt"
    return collectors.get(platform, feature).read(
        (folder / "input.txt").read_text(), context.read_text() if context.exists() else "")


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_a_connected_route_has_the_same_shape_everywhere(platform):
    route = _basic(platform, "routes").routes["default|10.0.12.0/30"]
    assert route.protocol == "connected"
    assert (route.preference, route.metric) == (0, 0)
    (hop,) = route.next_hops
    assert hop.address is None and hop.interface


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_ecmp_next_hops_are_sorted(platform):
    case = "ecmp" if platform == "iosxe" else "basic"
    text = (GOLDEN / platform / "routes" / case / "input.txt").read_text()
    multi = [r for r in collectors.get(platform, "routes").parse(text).routes.values()
             if len(r.next_hops) > 1]
    assert multi, "fixture has no ECMP route"
    for route in multi:
        addresses = [h.address for h in route.next_hops]
        assert addresses == sorted(addresses)


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_an_established_bgp_peer_reports_prefixes_and_a_down_one_does_not(platform):
    case = "iol_17_18_vrf_clab_live" if platform == "iosxe" else "basic"
    peers = _basic(platform, "bgp", case).neighbors.values()
    assert any(p.state == "established" and p.prefixes_received is not None for p in peers)
    assert all(p.prefixes_received is None for p in peers if p.state != "established")


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_mac_addresses_are_normalized(platform):
    macs = [i.mac_address for i in _basic(platform, "interfaces").interfaces.values()
            if i.mac_address]
    assert macs and all(len(m) == 17 and m == m.lower() and m.count(":") == 5 for m in macs)


@pytest.mark.parametrize("name", MODELS)
def test_every_model_exports_a_json_schema(name):
    schema = MODELS[name].model_json_schema()
    assert schema["type"] == "object" and json.dumps(schema)


def test_unknown_fields_are_an_error():
    with pytest.raises(ValueError):
        MODELS["bgp"].model_validate({"neighbors": {}, "extra": 1})


@pytest.mark.parametrize("name, platform, expected", [
    ("Gi0/0/1", "iosxe", "GigabitEthernet0/0/1"), ("Te1/1/4", "iosxe", "TenGigabitEthernet1/1/4"),
    ("GigabitEthernet1", "iosxe", "GigabitEthernet1"), ("Eth1/1", "nxos", "Ethernet1/1"),
    ("Lo0", "nxos", "loopback0"), ("Po10", "nxos", "port-channel10"), ("Et3", "eos", "Ethernet3"),
    ("ge-0/0/0.0", "junos", "ge-0/0/0.0"), ("mgmt0", "nxos", "mgmt0"),
])
def test_canonical_interface(name, platform, expected):
    assert canonical_interface(name, platform) == expected


@pytest.mark.parametrize("value, expected", [
    ("5254.0012.0101", "52:54:00:12:01:01"), ("00-1C-73-AA-BB-01", "00:1c:73:aa:bb:01"),
    ("", None), ("oob-sw-01", None), (None, None),
])
def test_normalize_mac(value, expected):
    assert normalize_mac(value) == expected


def test_iosxe_refused_command_is_an_error_not_an_empty_table():
    import pytest

    from pynsv import collectors

    bgp = collectors.get("iosxe", "bgp")
    assert bgp.parse("% BGP not active\n").neighbors == {}
    with pytest.raises(collectors.ParseError):
        bgp.parse("% Invalid input detected at '^' marker.\n")


# --- IOS-XE: VRFs come from a second command

IOSXE = GOLDEN / "iosxe"


def test_iosxe_neighbours_land_in_their_vrf():
    bgp = _basic("iosxe", "bgp", "iol_17_18_vrf_clab_live").neighbors
    assert bgp["RED|10.9.0.4"].vrf == "RED" and bgp["RED|10.9.0.4"].state == "established"
    assert bgp["default|10.1.0.1"].vrf == "default"
    ospf = _basic("iosxe", "ospf", "iosv_15_9_vrf_clab_live").neighbors
    assert ospf["RED|10.99.0.2|GigabitEthernet0/1.100"].vrf == "RED"
    assert ospf["default|10.255.0.2|GigabitEthernet0/1"].vrf == "default"
    routes = _basic("iosxe", "routes", "iol_17_18_vrf_clab_live").routes
    assert {"default", "RED"} <= {r.vrf for r in routes.values()}


SUMMARY = """\
For address family: VPNv4 Unicast
BGP router identifier 10.255.0.2, local AS number 65002

Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
10.9.0.4        4        65004       5       5        4    0    0 00:00:56        2
10.9.0.4        4        65005       0       0        1    0    0 never    Idle
"""


def test_iosxe_one_address_in_two_vrfs_is_two_neighbours():
    listed = ("For address family: VPNv4 Unicast\n"
              "BGP neighbor is 10.9.0.4,  vrf RED,  remote AS 65004, external link\n"
              "BGP neighbor is 10.9.0.4,  vrf BLUE,  remote AS 65005, external link\n")
    found = collectors.get("iosxe", "bgp").read(SUMMARY, listed).neighbors
    assert {k: (n.remote_as, n.state) for k, n in found.items()} == {
        "RED|10.9.0.4": (65004, "established"), "BLUE|10.9.0.4": (65005, "idle")}


def test_iosxe_a_vrf_neighbour_with_no_vrf_named_is_an_error_not_a_guess():
    with pytest.raises(collectors.ParseError, match="can't tell which VRF"):
        collectors.get("iosxe", "bgp").read(SUMMARY, "")


def test_a_collector_falls_back_and_tolerates_a_missing_second_command():
    from pynsv.transport import CommandNotSupported
    sent = []

    def send(command):
        sent.append(command)
        if command in ("show ip route vrf *", "show ipv6 route", "show vrf"):
            raise CommandNotSupported("% Invalid input detected at '^' marker.")
        name = "routes/c2960x_svis" if "route" in command else "ospf/iosv_15_9_clab_live"
        return (IOSXE / name / "input.txt").read_text()

    assert collectors.get("iosxe", "routes").run(send).routes
    ospf = collectors.get("iosxe", "ospf").run(send).neighbors
    assert ospf and {n.vrf for n in ospf.values()} == {"default"}
    assert sent == ["show ip route vrf *", "show ip route", "show ipv6 route", "show vrf",
                    "show ip ospf neighbor", "show vrf"]


def test_iosxe_asks_for_ipv6_routes_in_each_vrf_that_has_ipv6():
    from pynsv.collectors.iosxe import _ipv6_vrfs
    from pynsv.transport import CommandNotSupported
    case = IOSXE / "routes" / "iol_17_18_ipv6_vrf_clab_live"
    listing = """\
  Name                             Default RD            Protocols   Interfaces
  BLUE                             <not set>             ipv4,ipv6   Lo200
                                                                     Et0/3
  GREEN                            <not set>             ipv4
  SIX                              65000:6               ipv6
"""
    assert _ipv6_vrfs(listing) == ["BLUE", "SIX"]
    assert _ipv6_vrfs("") == []
    sent = []

    def send(command):
        sent.append(command)
        if command == "show vrf":
            return listing
        if command == "show ip route vrf *":
            return (case / "input.txt").read_text()
        if command == "show ipv6 route vrf BLUE":
            return (case / "context.txt").read_text()
        raise CommandNotSupported("% IPv6 routing table SIX does not exist")

    routes = collectors.get("iosxe", "routes").run(send).routes
    assert sent == ["show ip route vrf *", "show ipv6 route", "show vrf",
                    "show ipv6 route vrf BLUE", "show ipv6 route vrf SIX"]
    assert routes["BLUE|2001:db8:d::/48"].next_hops[0].address == "2001:db8:b::2"
    assert routes["BLUE|2001:db8:c::/48"].next_hops[0].interface == "Null0"


def test_a_collector_tries_each_fallback_in_turn():
    from pynsv.transport import CommandNotSupported
    oldest = GOLDEN / "iosxe" / "ospfv3" / "iol_17_18_ipv6_ospf_command_clab_live" / "input.txt"
    sent = []

    def send(command):
        sent.append(command)
        if command != "show ipv6 ospf neighbor":
            raise CommandNotSupported(f"% Invalid input detected at '^' marker. ({command})")
        return oldest.read_text()

    neighbors = collectors.get("iosxe", "ospfv3").run(send).neighbors
    assert sent == ["show ospfv3 vrf * neighbor", "show ospfv3 neighbor",
                    "show ipv6 ospf neighbor"]
    assert len(neighbors) == 3 and {n.address_family for n in neighbors.values()} == {"ipv6"}

    def refuse(command):
        raise CommandNotSupported(f"% Invalid input detected at '^' marker. ({command})")

    # A device that knows none of them hasn't got the feature.
    with pytest.raises(CommandNotSupported, match="show ipv6 ospf neighbor"):
        collectors.get("iosxe", "ospfv3").run(refuse)


# --- OSPFv3 address families

OSPFV3_BOTH = {"iosxe": "iol_17_18_vrf_both_families_clab_live",
               "eos": "ceos_4_37_vrf_both_families_clab_live",
               "junos": "evo_26_2_vrf_both_realms_clab_live"}


@pytest.mark.parametrize("platform", sorted(OSPFV3_BOTH))
def test_a_router_can_be_an_ospfv3_neighbour_once_per_family(platform):
    """The same router on the same interface is two entries, in a VRF as well."""
    neighbors = _basic(platform, "ospfv3", OSPFV3_BOTH[platform]).neighbors
    seen = {}
    for key, n in neighbors.items():
        assert key == f"{n.vrf}|{n.address_family}|{n.neighbor_id}|{n.interface}"
        seen.setdefault((n.vrf, n.neighbor_id, n.interface), set()).add(n.address_family)
    twice = {vrf for (vrf, _, _), families in seen.items() if families == {"ipv4", "ipv6"}}
    assert twice == {"default", "RED"}


def test_nxos_ospfv3_is_ipv6_only():
    neighbors = _basic("nxos", "ospfv3", "n9kv_9_3_vrf_clab_live").neighbors
    assert {n.address_family for n in neighbors.values()} == {"ipv6"}
    assert {n.vrf for n in neighbors.values()} == {"default", "BLUE"}


def test_junos_leaves_out_the_multicast_realms():
    folder = GOLDEN / "junos" / "ospfv3" / "evo_26_2_vrf_both_realms_clab_live"
    text = (folder / "input.txt").read_text().replace("ipv4-unicast", "ipv4-multicast")
    neighbors = collectors.get("junos", "ospfv3").read(text).neighbors
    assert len(neighbors) == 2 and {n.address_family for n in neighbors.values()} == {"ipv6"}


# --- IPv6

IPV6_CASES = {"iosxe": "iol_17_18", "eos": "ceos_4_37", "nxos": "n9kv_9_3", "junos": "evo_26_2"}


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_ipv6_neighbours_and_routes_sit_beside_ipv4(platform):
    case = f"{IPV6_CASES[platform]}_ipv6_clab_live"
    peers = _basic(platform, "bgp", case).neighbors
    up = [p for key, p in peers.items() if ":" in key and p.state == "established"]
    assert up and all(p.prefixes_received for p in up)
    assert any(":" not in key for key in peers)
    routes = _basic(platform, "routes", case).routes
    learned = [r for key, r in routes.items() if ":" in key and r.protocol == "bgp"]
    assert learned and all(":" in r.next_hops[0].address for r in learned)
    assert any(":" not in key for key in routes)
    # Lower case and compressed everywhere, so the same prefix has the same key on every platform.
    assert all(key == key.lower() for key in routes if ":" in key)


def test_iosxe_reads_a_bgp_row_that_wraps_and_a_dotted_as_number():
    summary = (
        "For address family: IPv6 Unicast\n"
        "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
        "2001:DB8:AAAA:BBBB:CCCC:DDDD:EEEE:1\n"
        "                4         1.10      12      14        4    0    0 00:05:01        7\n"
        "2001:DB8::2     4        65002       0       0        1    0    0 never    Idle (Admin)\n")
    found = collectors.get("iosxe", "bgp").read(summary, "").neighbors
    assert {k: (n.remote_as, n.state, n.prefixes_received) for k, n in found.items()} == {
        "default|2001:db8:aaaa:bbbb:cccc:dddd:eeee:1": (65546, "established", 7),
        "default|2001:db8::2": (65002, "idle", None)}

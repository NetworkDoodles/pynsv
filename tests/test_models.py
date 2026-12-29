"""The point of the models: the same network state looks the same on every platform."""
import json
from pathlib import Path

import pytest

from pynsv import collectors
from pynsv.collectors._util import (
    bgp_shut,
    bgp_state,
    canonical_interface,
    load_json_documents,
    normalize_mac,
)
from pynsv.collectors.nxos import rows
from pynsv.models import MODELS, BgpAddressFamily, Interface

GOLDEN = Path(__file__).parent / "golden"


def _basic(platform, feature, case="basic"):
    folder = GOLDEN / platform / feature / case
    context = folder / "context.txt"
    return collectors.get(platform, feature).read(
        (folder / "input.txt").read_text(), context.read_text() if context.exists() else "")


def test_an_error_counter_too_high_to_be_a_count_is_not_reported():
    def in_errors(number):
        port = Interface(name="Ethernet1/2", admin_up=True, oper_up=True, in_errors=number)
        return port.in_errors

    assert [in_errors(n) for n in (0, 17, 2**53 - 1)] == [0, 17, 2**53 - 1]
    assert [in_errors(n) for n in (2**53, 18380396874981511169, -1, None)] == [None] * 4
    # The schema says what it said before: a number, or null.
    assert Interface.model_json_schema()["properties"]["in_errors"]["anyOf"] == [
        {"type": "integer"}, {"type": "null"}]


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_a_connected_route_has_the_same_shape_everywhere(platform):
    case, prefix = {"iosxr": ("xrv9k_7_4_clab_live", "10.1.23.0/30"),
                    "asa": ("asav_9_24_clab_live", "10.5.0.0/24")}.get(
                        platform, ("basic", "10.0.12.0/30"))
    route = _basic(platform, "routes", case).routes[f"default|{prefix}"]
    assert route.protocol == "connected"
    assert (route.preference, route.metric) == (0, 0)
    (hop,) = route.next_hops
    assert hop.address is None and hop.interface


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_ecmp_next_hops_are_sorted(platform):
    case = {"iosxe": "ecmp", "iosxr": "xrv9k_7_4_clab_live",
            "asa": "asav_9_24_clab_live"}.get(platform, "basic")
    text = (GOLDEN / platform / "routes" / case / "input.txt").read_text()
    multi = [r for r in collectors.get(platform, "routes").parse(text).routes.values()
             if len(r.next_hops) > 1]
    assert multi, "fixture has no ECMP route"
    for route in multi:
        addresses = [h.address for h in route.next_hops]
        assert addresses == sorted(addresses)


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_an_established_bgp_peer_reports_prefixes_and_a_down_one_does_not(platform):
    case = {"iosxe": "iol_17_18_vrf_clab_live",
            "iosxr": "xrv9k_7_4_neighbor_shut_clab_live",
            "asa": "asav_9_24_neighbor_shut_clab_live"}.get(platform, "basic")
    peers = _basic(platform, "bgp", case).neighbors.values()
    assert any(p.state == "established" and p.prefixes_received is not None for p in peers)
    assert all(p.prefixes_received is None for p in peers if p.state != "established")


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_mac_addresses_are_normalized(platform):
    case = {"iosxr": "xrv9k_7_4_clab_live", "asa": "asav_9_24_clab_live"}.get(platform, "basic")
    macs = [i.mac_address for i in _basic(platform, "interfaces", case).interfaces.values()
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
                    "show ip ospf neighbor", "show ip ospf neighbor detail", "show vrf"]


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
    # The detail form is asked for as well, and a device without it is no error.
    assert sent == ["show ospfv3 vrf * neighbor", "show ospfv3 neighbor",
                    "show ipv6 ospf neighbor", "show ospfv3 vrf * neighbor detail"]
    assert len(neighbors) == 3 and {n.address_family for n in neighbors.values()} == {"ipv6"}

    def refuse(command):
        raise CommandNotSupported(f"% Invalid input detected at '^' marker. ({command})")

    # A device that knows none of them hasn't got the feature.
    with pytest.raises(CommandNotSupported, match="show ipv6 ospf neighbor"):
        collectors.get("iosxe", "ospfv3").run(refuse)


# --- OSPF area and role from the detail commands

def test_a_role_is_worked_out_from_the_dr_and_bdr():
    from pynsv.collectors._util import elected_role
    assert elected_role("10.1.0.4", "10.1.0.4", "10.1.0.3") == "dr"
    assert elected_role("10.1.0.3", "10.1.0.4", "10.1.0.3") == "bdr"
    assert elected_role("10.1.0.1", "10.1.0.4", "10.1.0.3") == "drother"
    # A point-to-point link has no DR, and nor has a segment still electing one.
    assert elected_role("10.1.14.1", "0.0.0.0", "0.0.0.0") is None
    assert elected_role("10.1.14.1", None, None) is None
    assert elected_role("10.1.14.1", "", "") is None


def test_iosxe_reads_the_area_and_the_vrf_from_one_text():
    """The detail output and the VRF table arrive together; neither is read as the other."""
    from pynsv.collectors.iosxe import _ospf_areas, _vrf_interfaces
    context = (IOSXE / "ospf" / "iosv_15_9_two_areas_p2p_clab_live" / "context.txt").read_text()
    lan, link = "GigabitEthernet0/1", "GigabitEthernet0/2"
    assert _ospf_areas(context) == {
        ("10.255.0.1", lan): "0.0.0.0", ("10.255.0.2", lan): "0.0.0.0",
        ("10.255.0.3", lan): "0.0.0.0", ("10.255.0.3", link): "0.0.0.51"}
    assert _vrf_interfaces(context) == {"GigabitEthernet0/0": "clab-mgmt"}


@pytest.mark.parametrize("platform, case, short", [
    ("nxos", "n9kv_9_3_clab_live", "show ip ospf neighbors vrf all | json"),
    ("junos", "evo_26_2_live", "show ospf neighbor instance all | display json"),
])
@pytest.mark.parametrize("missing", ["refused", "not recorded"])
def test_the_short_ospf_command_still_reads(platform, case, short, missing):
    """A device without the detail form, or a recording from before it was asked for."""
    from pynsv.transport import CommandNotSupported, NotRecorded
    folder = GOLDEN / platform / "ospf" / case
    sent = []

    def send(command):
        sent.append(command)
        if command != short:
            raise (CommandNotSupported if missing == "refused" else NotRecorded)(command)
        return (folder / "input.txt").read_text()

    model = collectors.get(platform, "ospf").run(send)
    assert len(sent) == 2 and sent[-1] == short
    assert model.model_dump(mode="json") == json.loads((folder / "expected.json").read_text())
    assert {n.area for n in model.neighbors.values()} == {None}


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

IPV6_CASES = {"iosxe": "iol_17_18", "eos": "ceos_4_37", "nxos": "n9kv_9_3", "junos": "evo_26_2",
              "iosxr": "xrv9k_7_4", "asa": "asav_9_24"}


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
    prefixes = [key.partition("|")[2] for key in routes if ":" in key]
    assert all(prefix == prefix.lower() for prefix in prefixes)


def test_iosxe_reads_a_bgp_row_that_wraps_and_a_dotted_as_number():
    summary = (
        "For address family: IPv6 Unicast\n"
        "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
        "2001:DB8:AAAA:BBBB:CCCC:DDDD:EEEE:1\n"
        "                4         1.10      12      14        4    0    0 00:05:01        7\n"
        "2001:DB8::2     4        65002       0       0        1    0    0 never    Idle (Admin)\n")
    found = collectors.get("iosxe", "bgp").read(summary, "").neighbors
    assert {k: (n.remote_as, n.state, n.prefixes_received, n.admin_up)
            for k, n in found.items()} == {
        "default|2001:db8:aaaa:bbbb:cccc:dddd:eeee:1": (65546, "established", 7, True),
        "default|2001:db8::2": (65002, "idle", None, False)}


# --- BGP: address families, and neighbours that are shut down

BGP_CASES = {"iosxe": "iol_17_18", "eos": "ceos_4_37", "nxos": "n9kv_9_3", "junos": "evo_26_2",
             "iosxr": "xrv9k_7_4", "asa": "asav_9_24"}


# A session on an ASA carries the family of its address, and there are no VRFs.
@pytest.mark.parametrize("platform", sorted(set(collectors.PLATFORMS) - {"asa"}))
def test_a_bgp_session_that_carries_both_families_has_a_count_for_each(platform):
    peers = _basic(platform, "bgp", f"{BGP_CASES[platform]}_both_families_clab_live").neighbors
    both = [p for p in peers.values() if list(p.address_families) == ["ipv4", "ipv6"]]
    # In the default VRF and in another one.
    assert len({p.vrf for p in both}) == 2 and "default" in {p.vrf for p in both}
    for peer in both:
        counts = [family.prefixes_received for family in peer.address_families.values()]
        assert all(count is not None for count in counts)
        assert peer.prefixes_received == sum(counts)


@pytest.mark.parametrize("platform", collectors.PLATFORMS)
def test_a_neighbour_shut_down_in_the_config_is_idle_and_says_why(platform):
    peers = _basic(platform, "bgp", f"{BGP_CASES[platform]}_neighbor_shut_clab_live").neighbors
    # Exactly one: a neighbour that is down for another reason is not marked.
    (shut,) = [p for p in peers.values() if not p.admin_up]
    assert shut.state == "idle" and shut.prefixes_received is None
    assert all(family.prefixes_received is None for family in shut.address_families.values())
    assert any(p.state == "established" for p in peers.values())


def test_nxos_tells_an_idle_neighbour_from_one_that_is_shut():
    peers = _basic("nxos", "bgp", "n9kv_9_3_neighbor_shut_clab_live").neighbors
    assert {key: p.admin_up for key, p in peers.items() if p.state == "idle"} == {
        "default|10.1.0.1": False, "BLUE|10.9.14.1": True}


@pytest.mark.parametrize("platform", ["iosxe", "eos", "nxos"])
def test_a_family_the_two_ends_did_not_agree_has_no_count(platform):
    case = f"{BGP_CASES[platform]}_family_not_negotiated_clab_live"
    peers = _basic(platform, "bgp", case).neighbors
    (partial,) = [p for p in peers.values() if "ipv6" in p.address_families]
    assert partial.state == "established"
    assert partial.address_families["ipv6"].prefixes_received is None
    assert partial.address_families["ipv4"].prefixes_received == partial.prefixes_received
    assert partial.prefixes_received > 0


def test_a_bgp_snapshot_holds_the_families_and_not_their_total():
    model = _basic("eos", "bgp", "ceos_4_37_both_families_clab_live")
    assert model.neighbors["default|10.2.12.1"].prefixes_received == 4
    saved = model.model_dump(mode="json")["neighbors"]["default|10.2.12.1"]
    assert "prefixes_received" not in saved
    assert saved["address_families"] == {
        "ipv4": {"prefixes_received": 2}, "ipv6": {"prefixes_received": 2}}


def test_iosxe_does_not_take_a_family_that_was_not_agreed_for_a_state():
    """'(NoNeg)' stands where the count or the state would be. The session can be up or down."""
    heading = ("For address family: {} Unicast\n"
               "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  "
               "State/PfxRcd\n")
    unsaid = "10.1.0.2        4        65002       0       0        1    0    0 never    (NoNeg)\n"
    read = collectors.get("iosxe", "bgp").read

    def state(text, context=""):
        (peer,) = read(text, context).neighbors.values()
        assert "ipv6" in peer.address_families and peer.admin_up
        assert peer.address_families["ipv6"].prefixes_received is None
        return peer.state

    ipv6 = heading.format("IPv6") + unsaid
    ipv4 = heading.format("IPv4") + unsaid.replace("(NoNeg)", "7")
    assert state(ipv4 + ipv6) == state(ipv6 + ipv4) == "established"
    assert state(ipv6) == "idle"            # nothing says that it is up
    says = "BGP neighbor is 10.1.0.2,  remote AS 65002\n  BGP state = {}, for a while"
    listing = "For address family: IPv6 Unicast\nBGP neighbor is 10.1.0.2,  remote AS 65002\n"
    assert state(ipv6, listing + says.format("Established")) == "established"
    assert state(ipv6, listing + says.format("Active")) == "active"


def test_iosxe_lists_a_neighbour_that_carries_only_vpn_routes_without_a_family():
    """The VPN sections hold two kinds of neighbour. One outside a VRF has no unicast count."""
    folder = GOLDEN / "iosxe" / "bgp" / "iosv_15_9_both_families_clab_live"
    context = (folder / "context.txt").read_text().replace("10.9.0.2,  vrf RED,", "10.9.0.2,")
    peers = collectors.get("iosxe", "bgp").read((folder / "input.txt").read_text(), context)
    moved = peers.neighbors["default|10.9.0.2"]
    assert (moved.state, moved.address_families, moved.prefixes_received) == (
        "established", {}, None)
    # The neighbour that stayed in its VRF still has both of its families.
    assert list(peers.neighbors["BLUE|10.9.14.2"].address_families) == ["ipv4", "ipv6"]


def _nxos_ipv6_with_a_second_neighbour(prefixes):
    """The capture with one neighbour without IPv6, plus a second one that agreed it."""
    folder = GOLDEN / "nxos" / "bgp" / "n9kv_9_3_family_not_negotiated_clab_live"
    data = json.loads((folder / "input.txt").read_text())
    (saf,) = [saf for vrf in rows(data, "vrf") for af in rows(vrf, "af")
              for saf in rows(af, "saf") if saf["af-name"] == "IPv6 Unicast"]
    (first,) = rows(saf, "neighbor")
    second = {**first, "neighborid": "10.1.0.1", "neighboras": "65001",
              "prefixreceived": str(prefixes)}
    saf["TABLE_neighbor"]["ROW_neighbor"] = [first, second]
    saf["configuredpeers"], saf["capablepeers"] = "2", "1"
    return collectors.get("nxos", "bgp").read(json.dumps(data)).neighbors


def test_nxos_names_the_neighbour_without_a_family_when_only_one_fits():
    peers = _nxos_ipv6_with_a_second_neighbour(prefixes=4)
    assert peers["default|10.1.14.1"].address_families["ipv6"].prefixes_received is None
    assert peers["default|10.1.0.1"].address_families["ipv6"].prefixes_received == 4


def test_nxos_leaves_the_count_at_zero_when_it_cannot_tell_which_neighbour():
    """Two neighbours up with no prefixes, one of them without the family: either fits."""
    peers = _nxos_ipv6_with_a_second_neighbour(prefixes=0)
    assert [peers[key].address_families["ipv6"].prefixes_received
            for key in ("default|10.1.14.1", "default|10.1.0.1")] == [0, 0]


def test_junos_counts_only_the_tables_of_the_neighbours_own_instance():
    folder = GOLDEN / "junos" / "bgp" / "evo_26_2_both_families_clab_live"
    text = (folder / "input.txt").read_text()
    assert '"RED.inet6.0"' in text
    peers = collectors.get("junos", "bgp").read(text.replace('"RED.inet6.0"', '"BLUE.inet6.0"'))
    assert peers.neighbors["RED|10.2.21.2"].address_families == {
        "ipv4": BgpAddressFamily(prefixes_received=1), "ipv6": BgpAddressFamily()}


def test_bgp_states_that_say_a_neighbour_is_shut():
    assert [bgp_state(text) for text in ("Idle (Admin)", "Shut (Admin)", "Idle (PfxCt)")] == [
        "idle", "idle", "idle"]
    assert [bgp_shut(text) for text in ("Idle (Admin)", "Shut (Admin)", "Idle(Admin)",
                                        "Idle (PfxCt)", "Active", "12")] == [
        True, True, True, False, False, False]


# --- BGP: neighbours that carry only other address families

OTHER_FAMILIES = [("iosxe", "iol_17_18_evpn_and_vpn_only_clab_live"),
                  ("iosxe", "iosv_15_9_vpn_only_clab_live"),
                  ("nxos", "n9kv_9_3_evpn_only_clab_live"),
                  ("eos", "ceos_4_37_evpn_only_clab_live")]


@pytest.mark.parametrize(("platform", "case"), OTHER_FAMILIES)
def test_a_neighbour_that_carries_only_another_family_is_listed_without_one(platform, case):
    """EVPN and VPN sessions between loopbacks: their state is read, their routes aren't counted."""
    peers = _basic(platform, "bgp", case).neighbors
    others = {key: peer for key, peer in peers.items() if not peer.address_families}
    assert others and all(key.startswith("default|10.255.0.") for key in others)
    assert any(peer.state == "established" for peer in others.values())
    assert all(peer.prefixes_received is None for peer in others.values())
    # One of them is shut down in the config, and says so.
    assert [key for key, peer in others.items() if not peer.admin_up] == ["default|10.255.0.97"]
    # The neighbours with unicast routes are beside them, read as before.
    assert any(peer.prefixes_received for peer in peers.values())


def _eos_other_families():
    folder = GOLDEN / "eos" / "bgp" / "ceos_4_37_evpn_only_clab_live"
    summary6, neighbor_list = (
        json.dumps(document)
        for document in load_json_documents((folder / "context.txt").read_text(), "context.txt"))
    return (folder / "input.txt").read_text(), summary6, neighbor_list


def test_eos_tells_a_neighbour_that_is_shut_from_one_it_cannot_reach():
    peers = _basic("eos", "bgp", "ceos_4_37_evpn_only_clab_live").neighbors
    assert {key: peer.admin_up for key, peer in peers.items() if peer.state == "idle"} == {
        "default|10.255.0.96": True, "default|10.255.0.97": False}


def test_eos_reads_the_two_summaries_as_before_without_the_neighbour_list():
    """What a recording made by an earlier release holds."""
    summary, summary6, neighbor_list = _eos_other_families()
    read = collectors.get("eos", "bgp").read
    whole = read(summary, summary6 + "\n" + neighbor_list).neighbors
    without = read(summary, summary6).neighbors
    assert set(whole) - set(without) == {"default|10.255.0.2", "default|10.255.0.3",
                                         "default|10.255.0.96", "default|10.255.0.97"}
    assert all(whole[key] == peer for key, peer in without.items())
    # The outputs are told apart by what they hold, not by where they come.
    assert read(summary, neighbor_list + "\n" + summary6).neighbors == whole
    assert read(summary, "").neighbors == without


def test_a_collector_can_send_several_extra_commands():
    from pynsv.transport import CommandNotSupported
    summary, summary6, neighbor_list = _eos_other_families()
    answers = {"show ip bgp summary vrf all | json": summary,
               "show ipv6 bgp summary vrf all | json": summary6,
               "show bgp neighbors vrf all | json": neighbor_list}
    found = collectors.get("eos", "bgp")
    assert found.commands == tuple(answers)
    sent = []

    def send(command):
        sent.append(command)
        return answers[command]

    assert found.run(send) == _basic("eos", "bgp", "ceos_4_37_evpn_only_clab_live")
    assert sent == list(answers)

    def without_the_last(command):
        if command == "show bgp neighbors vrf all | json":
            raise CommandNotSupported("% Invalid input")
        return answers[command]

    # A device that doesn't know one of them is read from the rest.
    assert set(found.run(without_the_last).neighbors) == {
        "default|10.1.0.2", "default|10.1.0.3", "default|10.1.0.99"}


def test_several_json_documents_in_one_text():
    text = 'leaf1#show a | json\n{"a": 1}\n\n{"b": {"c": [1, 2]}}\n'
    assert load_json_documents(text, "show a") == [{"a": 1}, {"b": {"c": [1, 2]}}]
    assert load_json_documents("", "show a") == []
    with pytest.raises(collectors.ParseError, match="'show a' returned JSON that doesn't parse"):
        load_json_documents('{"a": 1}\n{"b": ', "show a")


def test_iosxe_takes_the_vrf_of_a_neighbour_in_any_section_from_the_neighbour_list():
    """No capture of this one: the neighbour list is edited to put the neighbour in a VRF."""
    folder = GOLDEN / "iosxe" / "bgp" / "iol_17_18_evpn_and_vpn_only_clab_live"
    summary = (folder / "input.txt").read_text()
    listed = (folder / "context.txt").read_text()
    edited = listed.replace("is 10.255.0.97,  remote AS", "is 10.255.0.97,  vrf RED,  remote AS")
    assert edited != listed
    peers = collectors.get("iosxe", "bgp").read(summary, edited).neighbors
    assert "default|10.255.0.97" not in peers
    assert (peers["RED|10.255.0.97"].state, peers["RED|10.255.0.97"].address_families) == (
        "idle", {})


def test_junos_lists_a_neighbour_with_no_unicast_family_without_one():
    """Edited from a capture: no Junos device with an EVPN-only neighbour was at hand."""
    folder = GOLDEN / "junos" / "bgp" / "evo_26_2_both_families_clab_live"
    text = (folder / "input.txt").read_text()
    edited = (text.replace("inet-unicast inet6-unicast", "evpn")
              .replace('"RED.inet.0"', '"RED.evpn.0"').replace('"RED.inet6.0"', '"RED.evpn.0"')
              .replace('"inet.0"', '"bgp.evpn.0"').replace('"inet6.0"', '"bgp.evpn.0"'))
    peers = collectors.get("junos", "bgp").read(edited).neighbors
    assert {key: (peer.state, peer.address_families) for key, peer in peers.items()} == {
        "default|10.2.12.2": ("established", {}), "RED|10.2.21.2": ("established", {})}

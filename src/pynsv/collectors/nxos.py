"""Cisco NX-OS collectors, read from ``| json`` output.

NX-OS wraps every table as TABLE_x / ROW_x, and gives a single row as an object
rather than a one-item list. ``rows`` hides that.
"""
from __future__ import annotations

import re
from typing import Any

from ..models import (
    Arp,
    ArpEntry,
    BgpAddressFamily,
    BgpNeighbor,
    BgpNeighbors,
    Gateway,
    Gateways,
    Health,
    HealthReading,
    Interface,
    Interfaces,
    IsisNeighbor,
    IsisNeighbors,
    LldpNeighbor,
    LldpNeighbors,
    NextHop,
    OspfNeighbor,
    OspfNeighbors,
    Ospfv3Neighbor,
    Ospfv3Neighbors,
    PortChannel,
    PortChannels,
    Route,
    Routes,
    SpanningTree,
    StpPort,
    Vlan,
    Vlans,
    Vni,
    Vxlan,
)
from ..models.bgp import BgpFamily
from . import ParseError, collector
from ._util import (
    bgp_shut,
    bgp_state,
    blank_to_none,
    canonical_interface,
    canonical_ip,
    cidr,
    dotted_area,
    elected_role,
    gateway_state,
    health_state,
    isis_level,
    isis_state,
    load_json,
    load_json_documents,
    normalize_mac,
    ospf_role,
    ospf_state,
    readings,
    stp_role,
    stp_state,
    to_int,
)

P = "nxos"


def rows(parent: Any, name: str) -> list[dict[str, Any]]:
    """The rows of TABLE_<name> under ``parent``, always as a list."""
    if not isinstance(parent, dict):
        return []
    found = parent.get(f"TABLE_{name}", {})
    found = found.get(f"ROW_{name}", []) if isinstance(found, dict) else []
    return [found] if isinstance(found, dict) else list(found)


def _first(row: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if row.get(key) not in (None, ""):
            return row[key]
    return None


_NOTHING = re.compile(r"Total entries displayed: 0|ERROR: No neighbour information")


def _tables(output: str, command: str) -> dict[str, Any]:
    """The JSON of a command that lists things. With nothing to list NX-OS prints no JSON but
    nothing at all, or a line that says so."""
    if not output.strip() or _NOTHING.fullmatch(output.strip()):
        return {}
    return load_json(output, command)


@collector(P, "interfaces", "show interface | json")
def interfaces(output: str) -> Interfaces:
    data = load_json(output, "show interface")
    out: dict[str, Interface] = {}
    for row in rows(data, "interface"):
        name = canonical_interface(row["interface"], P)
        # Physical ports and mgmt0 use eth_* keys, SVIs use svi_*.
        admin = _first(row, "admin_state", "svi_admin_state")
        oper = _first(row, "state", "svi_line_proto")
        address = _first(row, "eth_ip_addr", "svi_ip_addr")
        mask = _first(row, "eth_ip_mask", "svi_ip_mask")
        speed = re.search(r"(\d+)\s*([MG])b", str(row.get("eth_speed", "")))
        out[name] = Interface(
            name=name,
            admin_up=str(admin).lower() == "up" if admin is not None else str(oper) == "up",
            oper_up=str(oper).lower() == "up",
            description=blank_to_none(_first(row, "desc", "svi_desc")),
            mtu=to_int(_first(row, "eth_mtu", "svi_mtu")),
            speed_mbps=(int(speed.group(1)) * (1000 if speed.group(2) == "G" else 1)
                        if speed else None),
            mac_address=normalize_mac(_first(row, "eth_hw_addr", "svi_mac")),
            ipv4=[cidr(address, mask)] if address and mask is not None else [],
            in_errors=to_int(row.get("eth_inerr")),
            out_errors=to_int(row.get("eth_outerr")),
        )
    return Interfaces(interfaces=out)


_BGP_FAMILIES: dict[str, BgpFamily] = {"IPv4 Unicast": "ipv4", "IPv6 Unicast": "ipv6"}


def _bgp_without_family(saf: dict[str, Any], peers: list[dict[str, Any]]) -> set[str]:
    """The neighbours that are up, but did not agree this address family with the device.

    The text output marks them "(No Cap)". The JSON only counts them out of the family's
    capable peers, and shows 0 prefixes for them. So they can be named when there are
    exactly as many neighbours up with 0 prefixes as the count says are missing.
    """
    capable = to_int(saf.get("capablepeers"))
    up = [p for p in peers if bgp_state(str(p.get("state", ""))) == "established"]
    if capable is None or capable >= len(up):
        return set()
    empty = {p["neighborid"] for p in up if to_int(p.get("prefixreceived")) == 0}
    return empty if len(empty) == len(up) - capable else set()


# Not "show ip bgp summary": NX-OS 9.3 has no JSON output for that form.
# "all" address families. A neighbour is listed under every family it is configured
# for; the unicast two are counted, and a neighbour in any other is listed without one.
@collector(P, "bgp", "show bgp vrf all all summary | json")
def bgp(output: str) -> BgpNeighbors:
    data = load_json(output, "show bgp vrf all all summary")
    out: dict[str, BgpNeighbor] = {}
    for vrf_row in rows(data, "vrf"):
        vrf = vrf_row.get("vrf-name-out", "default")
        for af in rows(vrf_row, "af"):
            for saf in rows(af, "saf"):
                family = _BGP_FAMILIES.get(saf.get("af-name", "IPv4 Unicast"))
                peers = rows(saf, "neighbor")
                without = _bgp_without_family(saf, peers) if family else set()
                for peer in peers:
                    word = str(peer.get("state", ""))
                    state = bgp_state(word)
                    address = peer["neighborid"]
                    found = out.setdefault(f"{vrf}|{address}", BgpNeighbor(
                        vrf=vrf,
                        address=address,
                        remote_as=int(peer["neighboras"]),
                        state=state,  # type: ignore[arg-type]
                        admin_up=not bgp_shut(word),
                    ))
                    if family is None:
                        continue
                    counted = state == "established" and address not in without
                    found.address_families[family] = BgpAddressFamily(
                        prefixes_received=to_int(peer.get("prefixreceived")) if counted else None)
    return BgpNeighbors(neighbors=out)


# The detail form has the area. It names the segment's DR and BDR where the short
# form, kept for a device or a recording without it, gives the neighbour's role.
@collector(P, "ospf", "show ip ospf neighbors detail vrf all | json",
           fallback="show ip ospf neighbors vrf all | json")
def ospf(output: str) -> OspfNeighbors:
    data = _tables(output, "show ip ospf neighbors detail vrf all")
    out: dict[str, OspfNeighbor] = {}
    for ctx in rows(data, "ctx"):
        vrf = ctx.get("cname", "default")
        for row in rows(ctx, "nbr"):
            interface = canonical_interface(row["intf"], P)
            out[f"{vrf}|{row['rid']}|{interface}"] = OspfNeighbor(
                vrf=vrf,
                neighbor_id=row["rid"],
                address=row["addr"],
                interface=interface,
                state=ospf_state(row["state"]),  # type: ignore[arg-type]
                # The DR and BDR are interface addresses here.
                role=(ospf_role(row["drstate"]) if "drstate" in row  # type: ignore[arg-type]
                      else elected_role(row["addr"], row.get("dr"), row.get("bdr"))),
                area=dotted_area(row.get("area")),
            )
    return OspfNeighbors(neighbors=out)


def _protocol(client: str) -> str:
    name = client.lower().split("-")[0]
    return {
        "direct": "connected", "local": "local", "static": "static", "bgp": "bgp",
        "ospf": "ospf", "isis": "isis", "eigrp": "eigrp", "rip": "rip",
    }.get(name, "other")


# Needs "feature ospfv3"; without it the command is unknown and the feature is reported unsupported.
# NX-OS runs OSPFv3 for IPv6 only, so every neighbour here is in that family.
@collector(P, "ospfv3", "show ospfv3 neighbors detail vrf all | json",
           fallback="show ospfv3 neighbors vrf all | json")
def ospfv3(output: str) -> Ospfv3Neighbors:
    data = _tables(output, "show ospfv3 neighbors detail vrf all")
    out: dict[str, Ospfv3Neighbor] = {}
    for ctx in rows(data, "ctx"):
        vrf = ctx.get("cname", "default")
        for row in rows(ctx, "nbr"):
            interface = canonical_interface(row["intf"], P)
            out[f"{vrf}|ipv6|{row['rid']}|{interface}"] = Ospfv3Neighbor(
                vrf=vrf,
                neighbor_id=row["rid"],
                interface=interface,
                state=ospf_state(row["state"]),  # type: ignore[arg-type]
                # The DR and BDR are router IDs here.
                role=(ospf_role(row["drstate"]) if "drstate" in row  # type: ignore[arg-type]
                      else elected_role(row["rid"], row.get("dr"), row.get("bdr"))),
                area=dotted_area(row.get("area")),
                address=blank_to_none(row.get("addr")),
            )
    return Ospfv3Neighbors(neighbors=out)


@collector(P, "routes", "show ip route vrf all | json",
           context="show ipv6 route vrf all | json")
def routes(output: str, ipv6: str = "") -> Routes:
    out: dict[str, Route] = {}
    for text, command in ((output, "show ip route vrf all"), (ipv6, "show ipv6 route vrf all")):
        if text.strip():
            _read_routes(load_json(text, command), out)
    return Routes(routes=out)


def _read_routes(data: dict[str, Any], out: dict[str, Route]) -> None:
    for vrf_row in rows(data, "vrf"):
        vrf = vrf_row.get("vrf-name-out", "default")
        for addrf in rows(vrf_row, "addrf"):
            for prefix_row in rows(addrf, "prefix"):
                paths = rows(prefix_row, "path")
                best = [p for p in paths if str(p.get("ubest", "true")).lower() == "true"] or paths
                if not best:
                    continue
                protocol = _protocol(str(best[0].get("clientname", "")))
                # For its own subnets NX-OS gives the interface address as the next hop.
                attached = protocol in ("connected", "local")
                hops = sorted(
                    (NextHop(address=None if attached else blank_to_none(p.get("ipnexthop")),
                             interface=(canonical_interface(p["ifname"], P)
                                        if p.get("ifname") else None))
                     for p in best),
                    key=lambda h: (h.address or "", h.interface or ""),
                )
                prefix = prefix_row["ipprefix"]
                out[f"{vrf}|{prefix}"] = Route(
                    vrf=vrf,
                    prefix=prefix,
                    protocol=protocol,  # type: ignore[arg-type]
                    next_hops=hops,
                    preference=to_int(best[0].get("pref")),
                    metric=to_int(best[0].get("metric")),
                )


@collector(P, "lldp", "show lldp neighbors detail | json")
def lldp(output: str) -> LldpNeighbors:
    data = _tables(output, "show lldp neighbors detail")
    out: dict[str, LldpNeighbor] = {}
    for row in rows(data, "nbor_detail"):
        local = canonical_interface(row["l_port_id"], P)
        chassis = normalize_mac(row.get("chassis_id")) or blank_to_none(row.get("chassis_id"))
        name = blank_to_none(row.get("sys_name"))
        mgmt = blank_to_none(row.get("mgmt_addr"))
        out[f"{local}|{chassis or name}"] = LldpNeighbor(
            local_interface=local,
            remote_system_name=name,
            remote_port_id=blank_to_none(row.get("port_id")),
            remote_port_description=blank_to_none(row.get("port_desc")),
            remote_chassis_id=chassis,
            # NX-OS prints the chassis MAC here when the neighbour advertises no address.
            management_address=None if mgmt and normalize_mac(mgmt) else mgmt,
        )
    return LldpNeighbors(neighbors=out)


@collector(P, "vlans", "show vlan brief | json")
def vlans(output: str) -> Vlans:
    out = {}
    for row in rows(_tables(output, "show vlan brief"), "vlanbriefxbrief"):
        number = int(row["vlanshowbr-vlanid"])
        out[str(number)] = Vlan(
            vlan_id=number, name=blank_to_none(row.get("vlanshowbr-vlanname")),
            active=(row.get("vlanshowbr-vlanstate"), row.get("vlanshowbr-shutstate"))
            == ("active", "noshutdown"))
    return Vlans(vlans=out)


@collector(P, "port_channels", "show port-channel summary | json")
def port_channels(output: str) -> PortChannels:
    out = {}
    for row in rows(_tables(output, "show port-channel summary"), "channel"):
        name = canonical_interface(row["port-channel"], P)
        ports = {canonical_interface(port["port"], P): port.get("port-status")
                 for port in rows(row, "member")}
        protocol = str(row.get("prtcl", "")).lower()
        if protocol == "none":      # also what it says of one without any ports
            protocol = "static" if ports else ""
        out[name] = PortChannel(
            name=name, protocol=protocol or None,  # type: ignore[arg-type]
            bundled=sorted(port for port, status in ports.items() if status == "P"),
            unbundled=sorted(port for port, status in ports.items() if status != "P"))
    return PortChannels(port_channels=out)


@collector(P, "spanning_tree", "show spanning-tree | json")
def spanning_tree(output: str) -> SpanningTree:
    out = {}
    for tree in rows(_tables(output, "show spanning-tree"), "tree"):
        kind = "VLAN" if tree.get("tree_tree_type") == "vlan" else "MST"
        instance = f"{kind}{int(tree['tree_id'])}"
        for row in rows(tree, "port"):
            interface = canonical_interface(row["if_index"], P)
            out[f"{instance}|{interface}"] = StpPort(
                instance=instance, interface=interface,
                role=stp_role(row["role"]),  # type: ignore[arg-type]
                state=stp_state(row["state"]))  # type: ignore[arg-type]
    return SpanningTree(ports=out)


@collector(P, "arp", "show ip arp vrf all | json", context="show vrf interface | json")
def arp(output: str, vrf_table: str = "") -> Arp:
    """The table for all VRFs doesn't say which one an entry is in. Its interface does."""
    vrfs = {canonical_interface(row["if_name"], P): row["vrf_name"]
            for row in rows(_tables(vrf_table, "show vrf interface"), "if")}
    out = {}
    for table in rows(_tables(output, "show ip arp vrf all"), "vrf"):
        for row in rows(table, "adj"):
            interface = canonical_interface(row["intf-out"], P)
            mac = normalize_mac(row.get("mac"))
            if mac is None:         # asked for, and nobody answered
                continue
            if interface not in vrfs:
                raise ParseError(f"'show vrf interface' doesn't say which VRF {interface} is in")
            vrf, address = vrfs[interface], row["ip-addr-out"]
            out[f"{vrf}|{address}|{interface}"] = ArpEntry(
                vrf=vrf, address=address, interface=interface, mac_address=mac)
    return Arp(entries=out)


# NX-OS doesn't know the command of a feature that is off, so either can be missing.
@collector(P, "gateways", "show hsrp all | json", fallback="show vrrp detail | json",
           context="show vrrp detail | json")
def gateways(output: str, vrrp: str = "") -> Gateways:
    out = {}
    for data in load_json_documents(f"{output}\n{vrrp}", "show hsrp all"):
        for protocol, table, group in (("hsrp", "grp_detail", "sh_group_num"),
                                       ("vrrp", "vrrp_group", "sh_group_id")):
            for row in rows(data, table):
                interface = canonical_interface(row["sh_if_index"], P)
                family = "ipv6" if "6" in str(row.get("sh_group_type")) else "ipv4"
                out[f"{interface}|{protocol}|{row[group]}|{family}"] = Gateway(
                    interface=interface, protocol=protocol,  # type: ignore[arg-type]
                    group=int(row[group]), address_family=family,
                    virtual_address=blank_to_none(_first(row, "sh_vip", "sh_vip_addr")),
                    state=gateway_state(row["sh_group_state"]),  # type: ignore[arg-type]
                    priority=to_int(_first(row, "sh_prio", "sh_priority")))
    return Gateways(gateways=out)


@collector(P, "isis", "show isis adjacency vrf all | json")
def isis(output: str) -> IsisNeighbors:
    out = {}
    for process in rows(_tables(output, "show isis adjacency vrf all"), "process_tag"):
        for table in rows(process, "vrf"):
            vrf = table["vrf-name-out"]
            for row in rows(table, "process_adj"):
                neighbor = row["adj-sys-name-out"]
                interface = canonical_interface(row["adj-intf-name-out"], P)
                level = isis_level(row["adj-level-out"])
                out[f"{vrf}|{neighbor}|{interface}|{level}"] = IsisNeighbor(
                    vrf=vrf, neighbor=neighbor, interface=interface,
                    level=level,  # type: ignore[arg-type]
                    state=isis_state(row["adj-state-out"]))  # type: ignore[arg-type]
    return IsisNeighbors(neighbors=out)


# "L2 [10]" for a VLAN and "L3 [RED]" for a VRF.
_VNI_FOR = re.compile(r"^(L[23]) \[(.+)\]$")


@collector(P, "vxlan", "show nve vni | json", context="show nve vni ingress-replication | json")
def vxlan(output: str, replication: str = "") -> Vxlan:
    """A VNI that floods to a multicast group has no list of switches."""
    floods: dict[str, set[str]] = {}
    for document in load_json_documents(replication, "show nve vni ingress-replication"):
        for row in rows(document, "nve_vni_ingr_repl"):
            said = row.get("repl-ip") or []     # one address, or a list of several
            for address in [said] if isinstance(said, str) else said:
                floods.setdefault(row["vni"], set()).add(canonical_ip(address))
    out = {}
    for row in rows(_tables(output, "show nve vni"), "nve_vni"):
        number, m = row["vni"], _VNI_FOR.match(row["type"])
        if m is None:
            raise ParseError(f"can't tell what VNI {number} is for: '{row['type']}'")
        layer, name = m.groups()
        out[number] = Vni(
            vni=int(number), vlan=to_int(name) if layer == "L2" else None,
            vrf=name if layer == "L3" else None, remote_vteps=sorted(floods.get(number, ())))
    return Vxlan(vnis=out)


@collector(P, "health", "show system resources | json")
def health(output: str) -> Health:
    said = load_json(output, "show system resources")
    return readings([
        HealthReading(kind="cpu", name="CPU",
                      percent=round(100 - float(said["cpu_state_idle"]))),
        HealthReading(kind="memory", name="Memory",
                      percent=round(100 * int(said["memory_usage_used"])
                                    / int(said["memory_usage_total"])),
                      state=health_state(said["current_memory_status"]))])  # type: ignore[arg-type]

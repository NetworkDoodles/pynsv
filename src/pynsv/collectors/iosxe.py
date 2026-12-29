"""Cisco IOS-XE collectors. Text output, parsed with ntc-templates.

IOS-XE has no "vrf all" for BGP or OSPF, and their tables don't name the VRF a
neighbour is in. So those two collectors send a second command and join the two.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from ntc_templates.parse import parse_output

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
)
from ..models.bgp import BgpFamily
from . import Each, ParseError, collector
from ._util import (
    attached_default,
    bgp_shut,
    bgp_state,
    blank_to_none,
    canonical_interface,
    canonical_ip,
    cidr,
    dotted_area,
    gateway_state,
    health_state,
    isis_level,
    isis_state,
    normalize_mac,
    ospf_role,
    ospf_state,
    readings,
    stp_role,
    stp_state,
    to_int,
)

P = "iosxe"


_NOT_RUNNING = re.compile(r"not (active|enabled|running)", re.IGNORECASE)


def _nothing_to_read(command: str, output: str) -> bool:
    text = output.strip()
    if not text:
        return True
    if text.startswith("%"):
        # "% BGP not active", "% LLDP is not enabled": the feature is off, so there is
        # nothing to list. Any other % line is the device refusing the command.
        if _NOT_RUNNING.search(text.splitlines()[0]):
            return True
        raise ParseError(f"'{command}' was refused: {text.splitlines()[0]}")
    return False


def _table(command: str, output: str) -> list[dict[str, Any]]:
    if _nothing_to_read(command, output):
        return []
    try:
        parsed = parse_output(platform="cisco_ios", command=command, data=output)
    except Exception as exc:    # textfsm raises several unrelated types
        raise ParseError(f"'{command}' output didn't match the template: {exc}") from exc
    return [row for row in parsed if isinstance(row, dict)]


def _speed_mbps(text: str) -> int | None:
    m = re.search(r"(\d+)\s*([MG])b", text or "")
    if not m:
        return None
    return int(m.group(1)) * (1000 if m.group(2) == "G" else 1)


_OUTPUT_ERRORS = re.compile(r"^\s+(\d+) output errors", re.MULTILINE)


def _output_errors_by_interface(output: str) -> dict[str, int]:
    """The template misses the counter on SVIs, whose line has no collisions field."""
    found: dict[str, int] = {}
    for block in re.split(r"\n(?=\S)", output):
        match = _OUTPUT_ERRORS.search(block)
        if match:
            found[block.split(None, 1)[0]] = int(match.group(1))
    return found


@collector(P, "interfaces", "show interfaces")
def interfaces(output: str) -> Interfaces:
    out: dict[str, Interface] = {}
    fallback = _output_errors_by_interface(output)
    for row in _table("show interfaces", output):
        name = row["interface"]
        out_errors = to_int(row.get("output_errors"))
        address, length = row.get("ip_address"), row.get("prefix_length")
        out[name] = Interface(
            name=name,
            admin_up="administratively" not in row.get("link_status", ""),
            oper_up=row.get("protocol_status", "").startswith("up"),
            description=blank_to_none(row.get("description")),
            mtu=to_int(row.get("mtu")),
            speed_mbps=_speed_mbps(row.get("speed", "")),
            mac_address=normalize_mac(row.get("mac_address")),
            ipv4=[cidr(address, length)] if address and length else [],
            in_errors=to_int(row.get("input_errors")),
            out_errors=out_errors if out_errors is not None else fallback.get(name),
        )
    return Interfaces(interfaces=out)


_BGP_NEIGHBOR = re.compile(r"^BGP neighbor is (\S+?),\s+(?:vrf (\S+?),\s+)?remote AS")
_BGP_FAMILY = re.compile(r"^For address family: (.+?)\s*$")
_BGP_STATE = re.compile(r"^  BGP state = (\w+)")
# The summary's sections whose prefix counts are kept, and the family each one counts
# for. The two VPN sections hold a VRF's own neighbours; no heading at all is IPv4.
# A neighbour in any other section (EVPN, multicast) is listed without a family.
_BGP_FAMILIES: dict[str, BgpFamily] = {
    "": "ipv4", "IPv4 Unicast": "ipv4", "IPv6 Unicast": "ipv6",
    "VPNv4 Unicast": "ipv4", "VPNv6 Unicast": "ipv6",
}
# Neighbor  V  AS  MsgRcvd  MsgSent  TblVer  InQ  OutQ  Up/Down  State/PfxRcd
# A long IPv6 address pushes the rest of its row onto the next line. The last column
# is a prefix count, a state that can be two words ("Idle (Admin)"), or "(NoNeg)".
_BGP_ROW = re.compile(
    r"^(?P<address>\*?[0-9A-Fa-f.:]+)?\s+4\s+(?P<asn>\d+(?:\.\d+)?)"
    r"(?:\s+\d+){5}\s+\S+\s+(?P<last>\S.*?)\s*$")
# In place of a count: the two ends did not agree this family. The session may be up in another
# one, or down, so the state has to come from somewhere else.
_BGP_NOT_NEGOTIATED = "(NoNeg)"
_BGP_ADDRESS_ONLY = re.compile(r"^\*?[0-9A-Fa-f.:]+$")


def _asn(text: str) -> int:
    """65001, or the dotted form of a four-byte number: 1.10."""
    high, _, low = text.rpartition(".")
    return int(high) * 65536 + int(low) if high else int(low)


def _bgp_rows(output: str) -> list[tuple[str, str, int, str]]:
    """(family, address, remote AS, last column) for every neighbour row in the summary."""
    if _nothing_to_read("show ip bgp all summary", output):
        return []
    found = []
    family, carried = "", None
    for line in output.splitlines():
        if m := _BGP_FAMILY.match(line):
            family, carried = m.group(1), None
        elif _BGP_ADDRESS_ONLY.match(line.strip()) and not line[:1].isspace():
            carried = line.strip()
        elif m := _BGP_ROW.match(line):
            address = m.group("address") or carried
            carried = None
            if address:
                found.append((family, canonical_ip(address.lstrip("*")),
                              _asn(m.group("asn")), m.group("last")))
    return found


def _bgp_vrfs(neighbors: str) -> dict[str, list[tuple[str, str]]]:
    """(address, vrf) in device order, per address family."""
    found: dict[str, list[tuple[str, str]]] = {}
    family = ""
    lines = neighbors.splitlines()
    for line, below in zip(lines, [*lines[1:], ""], strict=False):
        if m := _BGP_FAMILY.match(line):
            family = m.group(1)
        elif _BGP_STATE.match(below):       # the other list
            continue
        elif m := _BGP_NEIGHBOR.match(line):
            found.setdefault(family, []).append(
                (canonical_ip(m.group(1)), m.group(2) or "default"))
    return found


def _bgp_states(neighbors: str) -> dict[tuple[str, str], str]:
    """(address, vrf) -> state, from the list that has each neighbour's state below it."""
    found = {}
    who = None
    for line in neighbors.splitlines():
        if m := _BGP_NEIGHBOR.match(line):
            who = canonical_ip(m.group(1)), m.group(2) or "default"
        elif who and (m := _BGP_STATE.match(line)):
            found[who] = bgp_state(m.group(1))
    return found


@collector(P, "bgp", "show ip bgp all summary",
           context=("show ip bgp all neighbors | include ^BGP neighbor is|^For address family",
                    "show ip bgp all neighbors | include ^BGP neighbor is|BGP state ="))
def bgp(output: str, neighbors: str = "") -> BgpNeighbors:
    """The summary has state and prefix counts; only the neighbour list names the VRF.

    A neighbour has a row in the section of every family it is configured for.
    """
    out: dict[str, BgpNeighbor] = {}
    vrfs, states = _bgp_vrfs(neighbors), _bgp_states(neighbors)
    for family, address, remote_as, last in _bgp_rows(output):
        # One address can be a neighbour in two VRFs; both commands list them in
        # the same order, so take them off the front as they come.
        listed = vrfs.get(family, [])
        match = next((pair for pair in listed if pair[0] == address), None)
        if match is not None:
            listed.remove(match)
        elif family.startswith("VPN"):
            raise ParseError(f"can't tell which VRF BGP neighbour {address} is in")
        vrf = match[1] if match else "default"
        received = to_int(last)
        unsaid = last == _BGP_NOT_NEGOTIATED
        state = (states.get((address, vrf), "idle") if unsaid else
                 "established" if received is not None else bgp_state(last))
        peer = out.setdefault(f"{vrf}|{address}", BgpNeighbor(
            vrf=vrf,
            address=address,
            remote_as=remote_as,
            state=state,  # type: ignore[arg-type]
            admin_up=not bgp_shut(last),
        ))
        if not unsaid:                      # it may have been "(NoNeg)" in the section before
            peer.state = state  # type: ignore[assignment]
        counted = _BGP_FAMILIES.get(family)
        if counted is None or (family.startswith("VPN") and vrf == "default"):
            # A section this model has no family for. The VPN sections are among them
            # for the neighbours that carry the VPN routes themselves.
            continue
        peer.address_families[counted] = BgpAddressFamily(prefixes_received=received)
    return BgpNeighbors(neighbors=out)


def _vrf_interfaces(output: str) -> dict[str, str]:
    """Interface -> VRF, from ``show vrf``. Interfaces not listed are in the default VRF."""
    found: dict[str, str] = {}
    column = None
    vrf = None
    for line in output.splitlines():
        if column is None:
            column = line.find("Interfaces")
            column = column if column >= 0 and line.lstrip().startswith("Name") else None
            continue
        left = line[:column].split()
        if left:
            vrf = left[0]
        if vrf:
            for name in line[column:].split():
                found[canonical_interface(name, P)] = vrf
    return found


# The detail form of both neighbour commands: " Neighbor 10.255.0.1, interface address
# 10.1.0.1" (no address in the IPv6 family), then "In the area 0 via interface Ethernet0/1".
_OSPF_DETAIL_NEIGHBOR = re.compile(r"^\s*Neighbor (\d+\.\d+\.\d+\.\d+)(?:,|\s*$)")
_OSPF_DETAIL_AREA = re.compile(r"^\s+In the area (\S+) via interface (\S+)")
_OSPF_DETAIL_LINK_LOCAL = re.compile(r"^\s+Neighbor: interface-id \d+, link-local address (\S+)")


def _ospf_areas(detail: str) -> dict[tuple[str, str], str | None]:
    """(Neighbour ID, interface) -> area, from ``show ip ospf neighbor detail``."""
    found: dict[tuple[str, str], str | None] = {}
    neighbor = None
    for line in detail.splitlines():
        if m := _OSPF_DETAIL_NEIGHBOR.match(line):
            neighbor = m.group(1)
        elif neighbor and (m := _OSPF_DETAIL_AREA.match(line)):
            found[(neighbor, canonical_interface(m.group(2), P))] = dotted_area(m.group(1))
    return found


# The detail output is asked for first: the VRF table is read from its heading to the end.
@collector(P, "ospf", "show ip ospf neighbor",
           context=("show ip ospf neighbor detail", "show vrf"))
def ospf(output: str, context: str = "") -> OspfNeighbors:
    """The table covers every process, but has neither its VRF nor the area.

    The interface gives the VRF, and the detail form of the command gives the area.
    """
    out: dict[str, OspfNeighbor] = {}
    areas = _ospf_areas(context)
    vrfs = _vrf_interfaces(context)
    for row in _table("show ip ospf neighbor", output):
        state, _, role = row["state"].partition("/")
        interface = canonical_interface(row["interface"], P)
        vrf = vrfs.get(interface, "default")
        out[f"{vrf}|{row['neighbor_id']}|{interface}"] = OspfNeighbor(
            vrf=vrf,
            neighbor_id=row["neighbor_id"],
            address=row["ip_address"],
            interface=interface,
            state=ospf_state(state),  # type: ignore[arg-type]
            role=ospf_role(role),  # type: ignore[arg-type]
            area=areas.get((row["neighbor_id"], interface)),
        )
    return OspfNeighbors(neighbors=out)


# "OSPFv3 1 address-family ipv4 vrf RED (router-id 10.1.0.2)", or on the oldest command
# "OSPFv3 Router with ID (10.1.0.2) (Process ID 1)", which is always IPv6.
_V3_HEADER = re.compile(r"^\s*OSPFv3 (?:\d+ address-family (\S+)(?: vrf (\S+))?|Router with ID)")
# Neighbor ID  Pri  State  Dead Time  Interface ID  Interface
_V3_ROW = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(\S+?)(?:/\s*(\S+))?\s+\S+\s+\d+\s+(\S+)\s*$")


def _ospfv3_details(detail: str) -> dict[tuple[str, str, str, str], tuple[str | None, str | None]]:
    """(VRF, family, neighbour ID, interface) -> (area, link-local address)."""
    found: dict[tuple[str, str, str, str], tuple[str | None, str | None]] = {}
    family, vrf = "ipv6", "default"
    neighbor = key = None
    for line in detail.splitlines():
        if m := _V3_HEADER.match(line):
            family, vrf = m.group(1) or "ipv6", m.group(2) or "default"
            neighbor = key = None
        elif m := _OSPF_DETAIL_NEIGHBOR.match(line):
            neighbor, key = m.group(1), None
        elif neighbor and (m := _OSPF_DETAIL_AREA.match(line)):
            key = (vrf, family, neighbor, canonical_interface(m.group(2), P))
            found[key] = (dotted_area(m.group(1)), None)
        elif key and (m := _OSPF_DETAIL_LINK_LOCAL.match(line)):
            found[key] = (found[key][0], canonical_ip(m.group(1)))
    return found


# Without "vrf *" only the default VRF is listed. The two older forms are for images
# with no VRFs and for images from before OSPFv3 had address families.
@collector(P, "ospfv3", "show ospfv3 vrf * neighbor",
           fallback=("show ospfv3 neighbor", "show ipv6 ospf neighbor"),
           context="show ospfv3 vrf * neighbor detail")
def ospfv3(output: str, detail: str = "") -> Ospfv3Neighbors:
    """A section per address family and VRF.

    The table has neither the area nor the neighbour's address. The detail form has both.
    """
    out: dict[str, Ospfv3Neighbor] = {}
    if _nothing_to_read("show ospfv3 neighbor", output):
        return Ospfv3Neighbors(neighbors=out)
    details = _ospfv3_details(detail)
    family, vrf = "ipv6", "default"
    for line in output.splitlines():
        if m := _V3_HEADER.match(line):
            family, vrf = m.group(1) or "ipv6", m.group(2) or "default"
        elif family in ("ipv4", "ipv6") and (m := _V3_ROW.match(line)):
            interface = canonical_interface(m.group(4), P)
            area, address = details.get((vrf, family, m.group(1), interface), (None, None))
            out[f"{vrf}|{family}|{m.group(1)}|{interface}"] = Ospfv3Neighbor(
                vrf=vrf,
                address_family=family,  # type: ignore[arg-type]
                neighbor_id=m.group(1),
                interface=interface,
                state=ospf_state(m.group(2)),  # type: ignore[arg-type]
                role=ospf_role(m.group(3)),  # type: ignore[arg-type]
                area=area,
                address=address,
            )
    return Ospfv3Neighbors(neighbors=out)


_CODES = {
    "C": "connected", "L": "local", "S": "static", "B": "bgp", "O": "ospf", "D": "eigrp",
    "i": "isis", "R": "rip",
}


_V6_TABLE = re.compile(r"^IPv6 Routing Table - (\S+) - ")
_V6_ROUTE = re.compile(r"^(\S+)\s+(\S+/\d+) \[(\d+)/(\d+)\]")
_V6_VIA = re.compile(r"^\s+via ([^\s,]+)(?:,\s*(\S+))?")


def _v6_protocol(code: str) -> str:
    if code == "LC":            # the router's own address on a connected /128
        return "local"
    if code[0] == "I":
        return "isis"
    if code in ("D", "EX"):
        return "eigrp"
    return {"C": "connected", "L": "local", "S": "static", "B": "bgp", "O": "ospf",
            "R": "rip"}.get(code[0], "other")


def _ipv6_routes(output: str) -> dict[str, Route]:
    """``show ipv6 route``: a line for the prefix, then one line per next hop."""
    out: dict[str, Route] = {}
    # The default table's output comes first, then one table per VRF. Only the
    # first can be a refusal or "not enabled"; a VRF with no table adds nothing.
    first = output.split("IPv6 Routing Table", 1)[0]
    if first.strip():
        _nothing_to_read("show ipv6 route", first)
    vrf, current = "default", None
    for line in output.splitlines():
        if m := _V6_TABLE.match(line):
            vrf, current = m.group(1), None
        elif m := _V6_ROUTE.match(line):
            protocol = _v6_protocol(m.group(1))
            prefix = canonical_ip(m.group(2))
            current = out[f"{vrf}|{prefix}"] = Route(
                vrf=vrf,
                prefix=prefix,
                protocol=protocol,  # type: ignore[arg-type]
                next_hops=[],
                preference=attached_default(protocol, int(m.group(3))),
                metric=attached_default(protocol, int(m.group(4))),
            )
        elif current is not None and (m := _V6_VIA.match(line)):
            first, second = m.group(1), m.group(2)
            if ":" in first:        # an address, perhaps with the interface after it
                hop = NextHop(address=canonical_ip(first),
                              interface=canonical_interface(second, P) if second else None)
            else:                   # "via Ethernet0/1, directly connected"
                hop = NextHop(interface=canonical_interface(first, P))
            current.next_hops.append(hop)
    return out


_VRF_PROTOCOLS = re.compile(r"^(?:ipv4|ipv6)(?:,(?:ipv4|ipv6))*$")


def _ipv6_vrfs(output: str) -> list[str]:
    """The VRFs in ``show vrf`` that have an IPv6 address family."""
    names = []
    for line in output.splitlines():
        words = line.split()
        if len(words) > 1 and any(
                _VRF_PROTOCOLS.match(w) and "ipv6" in w for w in words[1:]):
            names.append(words[0])
    return names


# There is no "vrf *" for IPv6, so each VRF's IPv6 table is asked for by name.
@collector(P, "routes", "show ip route vrf *", fallback="show ip route",
           context="show ipv6 route",
           each=Each("show vrf", "show ipv6 route vrf {name}", _ipv6_vrfs))
def routes(output: str, ipv6: str = "") -> Routes:
    out: dict[str, Route] = _ipv6_routes(ipv6)
    for row in _table("show ip route", output):
        vrf = row.get("vrf") or "default"
        prefix = f"{row['network']}/{row['prefix_length']}"
        key = f"{vrf}|{prefix}"
        interface = blank_to_none(row.get("nexthop_if"))
        hop = NextHop(
            address=blank_to_none(row.get("nexthop_ip")),
            interface=canonical_interface(interface, P) if interface else None,
        )
        if key in out:      # ECMP: one row per next hop
            out[key].next_hops.append(hop)
            continue
        protocol = _CODES.get(row.get("protocol", ""), "other")
        out[key] = Route(
            vrf=vrf,
            prefix=prefix,
            protocol=protocol,  # type: ignore[arg-type]
            next_hops=[hop],
            preference=attached_default(protocol, to_int(row.get("distance"))),
            metric=attached_default(protocol, to_int(row.get("metric"))),
        )
    for route in out.values():
        route.next_hops.sort(key=lambda h: (h.address or "", h.interface or ""))
    return Routes(routes=out)


@collector(P, "lldp", "show lldp neighbors detail")
def lldp(output: str) -> LldpNeighbors:
    out: dict[str, LldpNeighbor] = {}
    for row in _table("show lldp neighbors detail", output):
        local = canonical_interface(row["local_interface"], P)
        raw_chassis = blank_to_none(row.get("chassis_id"))
        chassis = normalize_mac(raw_chassis) or raw_chassis
        name = blank_to_none(row.get("neighbor_name"))
        out[f"{local}|{chassis or name}"] = LldpNeighbor(
            local_interface=local,
            remote_system_name=name,
            remote_port_id=blank_to_none(row.get("neighbor_port_id")),
            remote_port_description=blank_to_none(row.get("neighbor_interface")),
            remote_chassis_id=chassis,
            management_address=blank_to_none(row.get("mgmt_address")),
        )
    return LldpNeighbors(neighbors=out)


_VLAN = re.compile(r"^(\d+)\s+(\S.*?)\s+(active|suspended|act/\S+|sus/\S+)(?:\s|$)")


@collector(P, "vlans", "show vlan brief")
def vlans(output: str) -> Vlans:
    if _nothing_to_read("show vlan brief", output):
        return Vlans()
    out = {}
    for line in output.splitlines():
        # act/unsup: 1002 to 1005, for media nobody has, on every switch
        if (m := _VLAN.match(line)) and not m[3].endswith("/unsup"):
            out[m[1]] = Vlan(vlan_id=int(m[1]), name=m[2], active=m[3] == "active")
    if not out:
        raise ParseError("'show vlan brief' has no VLAN in it")
    return Vlans(vlans=out)


_GROUP = re.compile(r"^\d+\s+(Po\S+?)\(\w+\)\s+(\S+)(.*)")
_MEMBER = re.compile(r"([A-Za-z]+[\d/.]+)\((\w+)\)")


@collector(P, "port_channels", "show etherchannel summary")
def port_channels(output: str) -> PortChannels:
    found: dict[str, tuple[str, dict[str, str]]] = {}
    ports: dict[str, str] | None = None
    if not _nothing_to_read("show etherchannel summary", output):
        for line in output.splitlines():
            if m := _GROUP.match(line):
                ports = {}
                found[canonical_interface(m[1], P)] = (m[2].lower(), ports)
                line = m[3]
            elif not line.startswith(" "):      # a long list of ports goes on, indented
                ports = None
            if ports is not None:
                ports.update((canonical_interface(name, P), flag)
                             for name, flag in _MEMBER.findall(line))
    out = {}
    for name, (protocol, members) in found.items():
        if protocol == "-":
            protocol = "static" if members else ""
        out[name] = PortChannel(
            name=name, protocol=protocol or None,  # type: ignore[arg-type]
            bundled=sorted(port for port, flag in members.items() if flag == "P"),
            unbundled=sorted(port for port, flag in members.items() if flag != "P"))
    return PortChannels(port_channels=out)


_STP_INSTANCE = re.compile(r"^(VLAN|MST)(\d+)\s*$")
_STP_PORT = re.compile(r"^([A-Za-z]+[\d/.]+)\s+([A-Z][a-z]{3})\s+([A-Z]{3})\b")


@collector(P, "spanning_tree", "show spanning-tree")
def spanning_tree(output: str) -> SpanningTree:
    out = {}
    instance = None
    for line in output.splitlines():
        if m := _STP_INSTANCE.match(line):
            instance = f"{m[1]}{int(m[2])}"
        elif instance and (m := _STP_PORT.match(line)):
            interface = canonical_interface(m[1], P)
            out[f"{instance}|{interface}"] = StpPort(
                instance=instance, interface=interface,
                role=stp_role(m[2]),  # type: ignore[arg-type]
                state=stp_state(m[3]))  # type: ignore[arg-type]
    if instance is None and "no spanning tree instance" not in output.lower():
        _nothing_to_read("show spanning-tree", output)
        if output.strip():
            raise ParseError("'show spanning-tree' has no instance in it")
    return SpanningTree(ports=out)


_ARP = re.compile(r"^Internet\s+(\S+)\s+(\S+)\s+([0-9a-f.]{14})\s+\S+\s+(\S+)", re.MULTILINE)
_VRF = re.compile(r"^ {2}(\S+)\s+(?:<not set>|\S+:\S+)", re.MULTILINE)


def _vrf_names(output: str) -> list[str]:
    return _VRF.findall(output)


# "show ip arp" is the default VRF only, and there is no "vrf *". No table says which VRF it
# is of, so that comes from the interface.
@collector(P, "arp", "show ip arp", context="show vrf",
           each=Each("show vrf", "show ip arp vrf {name}", _vrf_names))
def arp(output: str, context: str = "") -> Arp:
    vrf_table, heading, others = context.partition("Protocol  Address")
    vrfs = _vrf_interfaces(vrf_table)
    out = {}
    for address, age, mac, interface in _ARP.findall(f"{output}\n{heading}{others}"):
        if age == "-":              # its own address
            continue
        interface = canonical_interface(interface, P)
        vrf = vrfs.get(interface, "default")
        out[f"{vrf}|{address}|{interface}"] = ArpEntry(
            vrf=vrf, address=address, interface=interface,
            mac_address=normalize_mac(mac) or mac)
    return Arp(entries=out)


_GATEWAY = re.compile(r"^(\S+) - Group (\d+)(.*)")


# The two tables look alike, and one with a master in it is VRRP's.
@collector(P, "gateways", "show standby", fallback="show vrrp", context="show vrrp")
def gateways(output: str, vrrp: str = "") -> Gateways:
    out = {}
    for block in re.split(r"\n(?=\S+ - Group \d)", f"\n{output}\n{vrrp}"):
        head = _GATEWAY.match(block)
        if not head:
            continue
        said = {name: m[1] for name, pattern in (
            ("state", r"^\s+State is (\S+)"),
            ("address", r"^\s+(?:Link-Local )?Virtual (?:IP|IPv6) address is (\S+)"),
            ("priority", r"^\s+Priority (?:is )?(\d+)"),
        ) if (m := re.search(pattern, block, re.MULTILINE))}
        if "state" not in said:
            raise ParseError(f"no state for group {head[2]} on {head[1]}")
        protocol = "vrrp" if re.search(r"^\s+Master ", block, re.MULTILINE) else "hsrp"
        address = said.get("address")
        address = canonical_ip(address) if address and address[0].isalnum() \
            and address != "unknown" else None
        family = "ipv6" if "IPv6" in head[3] or ":" in (address or "") else "ipv4"
        interface = canonical_interface(head[1], P)
        out[f"{interface}|{protocol}|{head[2]}|{family}"] = Gateway(
            interface=interface, protocol=protocol, group=int(head[2]), address_family=family,
            virtual_address=address,
            state=gateway_state(said["state"]),  # type: ignore[arg-type]
            priority=to_int(said.get("priority")))
    return Gateways(gateways=out)


_ISIS = re.compile(r"^(\S+)\s+(L1L2|L1|L2)\s+(\S+)\s+(?:[\d.]+\s+)?(UP|INIT|DOWN)\b")


@collector(P, "isis", "show isis neighbors", context="show vrf")
def isis(output: str, vrf_table: str = "") -> IsisNeighbors:
    out = {}
    vrfs = _vrf_interfaces(vrf_table)
    for line in output.splitlines():
        if m := _ISIS.match(line):
            interface, level = canonical_interface(m[3], P), isis_level(m[2])
            vrf = vrfs.get(interface, "default")
            out[f"{vrf}|{m[1]}|{interface}|{level}"] = IsisNeighbor(
                vrf=vrf, neighbor=m[1], interface=interface,
                level=level,  # type: ignore[arg-type]
                state=isis_state(m[4]))  # type: ignore[arg-type]
    return IsisNeighbors(neighbors=out)


# " Control Processor       2.50%    100%  90%  95%  H", below "RP0 (ok, active)  H" where
# there is more than one card.
_CARD = re.compile(r"^(\S+) \([^)]*\)\s+[HWC]\s*$")
_RESOURCE = re.compile(r"^\s+(Control Processor|DRAM)\s+(?:\d+MB\()?(\d+(?:\.\d+)?)%"
                       r".*\s([HWC])\s*$")
_LETTERS = {"H": "ok", "W": "warning", "C": "critical"}
_IOS_CPU = re.compile(r"^CPU utilization for .*five minutes: (\d+)%", re.MULTILINE)
_IOS_MEMORY = re.compile(r"^Processor\s+[0-9A-F]+\s+(\d+)\s+(\d+)\s", re.MULTILINE)
# " SYSTEM INLET    1    GREEN    25 Celsius   0 - 56"
_SENSOR = re.compile(r"^ (\S.*?) {2,}(\S+) +(\S.*?) {2,}(\d+) (Celsius|rpm)\b", re.MULTILINE)
_FAN = re.compile(r"^\s+(\d+)\s+(\d+)\s+\d+\s+(\S.*?)\s{2,}", re.MULTILINE)
_SUPPLIES = re.compile(r"^SW  PID .*Status +Sys Pwr.*\n--.*\n((?: ?\w+ .*\n?)+)", re.MULTILINE)


# Classic IOS doesn't know "show platform resources", and a virtual router has no sensors.
@collector(P, "health", "show platform resources", fallback="show processes cpu",
           context=("show memory statistics", "show env all"))
def health(output: str, more: str = "") -> Health:
    found = [*_ios_cards(output)]
    if not found:
        cpu, memory = _IOS_CPU.search(output), _IOS_MEMORY.search(more)
        if not cpu:
            raise ParseError("no CPU in 'show platform resources' or 'show processes cpu'")
        found.append(HealthReading(kind="cpu", name="CPU", percent=int(cpu[1])))
        if memory:
            found.append(HealthReading(kind="memory", name="Processor",
                                       percent=round(100 * int(memory[2]) / int(memory[1]))))
    return readings([*found, *_ios_hardware(more)])


def _ios_cards(output: str) -> Iterator[HealthReading]:
    card = ""
    for line in output.splitlines():
        if m := _CARD.match(line):
            card = f"{m[1]} "
        elif m := _RESOURCE.match(line):
            yield HealthReading(
                kind="cpu" if m[1] == "Control Processor" else "memory", name=card + m[1],
                state=_LETTERS[m[3]], percent=round(float(m[2])))  # type: ignore[arg-type]


def _ios_hardware(said: str) -> Iterator[HealthReading]:
    for name, where, state, number, unit in _SENSOR.findall(said):
        hot = unit == "Celsius"
        yield HealthReading(kind="temperature" if hot else "fan", name=f"{name} {where}",
                            state=health_state(state),  # type: ignore[arg-type]
                            celsius=int(number) if hot else None)
    for switch, fan, state in _FAN.findall(said.partition("Airflow direction")[2]):
        yield HealthReading(kind="fan", name=f"FAN {switch}/{fan}",
                            state=health_state(state))  # type: ignore[arg-type]
    if m := re.search(r"^FAN is (.+?)\s*$", said, re.MULTILINE):      # Catalyst 2960X
        yield HealthReading(kind="fan", name="FAN",
                            state=health_state(m[1]))  # type: ignore[arg-type]
    if m := re.search(r"^System Temperature Value: (\d+).*\nSystem Temperature State: (\S+)",
                      said, re.MULTILINE):
        yield HealthReading(kind="temperature", name="SYSTEM", celsius=int(m[1]),
                            state=health_state(m[2]))  # type: ignore[arg-type]
    for table in _SUPPLIES.findall(said):
        for line in table.splitlines():
            # A supply that is built in has no status, only "Good" under Sys Pwr.
            status = line[36:53].strip() or line[53:62].strip()
            if status.lower() != "not present":
                yield HealthReading(kind="power", name=line[:4].strip(),
                                    state=health_state(status))  # type: ignore[arg-type]

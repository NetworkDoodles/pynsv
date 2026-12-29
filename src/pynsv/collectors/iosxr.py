"""Cisco IOS-XR.

Everything is read from text: IOS-XR has no JSON for its show commands. "vrf all" leaves
the default VRF out, so most features take one command for that and one for the others.
"""
from __future__ import annotations

import re
from collections.abc import Iterator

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
)
from ..models.bgp import BgpFamily
from . import ParseError, collector
from ._util import (
    attached_default,
    bgp_shut,
    bgp_state,
    blank_to_none,
    canonical_interface,
    canonical_ip,
    dotted_area,
    elected_role,
    gateway_state,
    isis_level,
    isis_state,
    normalize_mac,
    ospf_state,
    readings,
    to_int,
)

P = "iosxr"

# What a command says when its feature is off, or has nothing to list.
_NOTHING = re.compile(r"not (?:active|running|configured|enabled|found)|No matching|No data",
                      re.IGNORECASE)


def _checked(command: str, output: str) -> str:
    """The output, unless the device refused the command. Being off is not a refusal."""
    for line in output.splitlines():
        if line.startswith("%") and not _NOTHING.search(line):
            raise ParseError(f"'{command}' was refused: {line.strip()}")
    return output


def _blocks(output: str, start: re.Pattern[str]) -> Iterator[tuple[re.Match[str], str]]:
    """Each line that fits ``start``, with the text from there to the next one."""
    found = list(start.finditer(output))
    ends = [match.start() for match in found[1:]] + [len(output)]
    for match, end in zip(found, ends, strict=False):
        yield match, output[match.start():end]


def _find(pattern: str, text: str) -> str | None:
    m = re.search(pattern, text, re.MULTILINE)
    return m[1] if m else None


# "GigabitEthernet0/0/0/0 is up, line protocol is up", and "is administratively down, ..."
_INTERFACE = re.compile(r"^(\S+) is ([a-z ]+), line protocol is ([a-z ]+?)\s*$", re.MULTILINE)
# "GigabitEthernet0/0/0/0 is Up, ipv4 protocol is Up", in the tables that have the addresses
_ADDRESSES_OF = re.compile(r"^(\S+) is [A-Z][a-z]+, +ipv([46]) protocol is ", re.MULTILINE)
_V4_ADDRESS = re.compile(r"^\s+(?:Internet|Secondary) address (?:is )?([\d.]+/\d+)", re.MULTILINE)
_V6_LINK_LOCAL = re.compile(r"link-local address is (\S+)")
_V6_ADDRESS = re.compile(r"^\s+(\S+:\S*), subnet is \S+/(\d+)", re.MULTILINE)
_SPEED = re.compile(r"\b(\d+)([MGT])b/s")


@collector(P, "interfaces", "show interfaces",
           context=("show ipv4 vrf all interface", "show ipv6 vrf all interface"))
def interfaces(output: str, addresses: str = "") -> Interfaces:
    v4: dict[str, list[str]] = {}
    v6: dict[str, list[str]] = {}
    for head, text in _blocks(addresses, _ADDRESSES_OF):
        if head[2] == "4":
            v4[head[1]] = _V4_ADDRESS.findall(text)
        else:
            v6[head[1]] = [f"{canonical_ip(address)}/{length}"
                           for address, length in _V6_ADDRESS.findall(text)]
            v6[head[1]] += [f"{canonical_ip(m[1])}/64" for m in _V6_LINK_LOCAL.finditer(text)]
    out = {}
    for head, text in _blocks(_checked("show interfaces", output), _INTERFACE):
        name = head[1]
        speed = _SPEED.search(text)
        shown = _find(r"^\s+Internet address is ([\d.]+/\d+)", text)
        out[name] = Interface(
            name=name,
            admin_up="administratively" not in head[2],
            oper_up=head[3] == "up",
            description=blank_to_none(_find(r"^  Description: (.*)$", text)),
            mtu=to_int(_find(r"^  MTU (\d+) bytes", text)),
            speed_mbps=(int(speed[1]) * {"M": 1, "G": 1000, "T": 1_000_000}[speed[2]]
                        if speed else None),
            mac_address=normalize_mac(_find(r", address is ([0-9a-f.]{14})", text)),
            ipv4=v4.get(name) or ([shown] if shown else []),
            ipv6=sorted(v6.get(name, [])) if v6 else None,
            in_errors=to_int(_find(r"^\s+(\d+) input errors", text)),
            out_errors=to_int(_find(r"^\s+(\d+) output errors", text)),
        )
    if not out:
        raise ParseError("'show interfaces' has no interface in it")
    return Interfaces(interfaces=out)


_BGP_SECTION = re.compile(r"^(?:Address Family: (.+?)|VRF: (\S+))\s*$")
# Neighbor  Spk  AS  MsgRcvd  MsgSent  TblVer  InQ  OutQ  Up/Down  St/PfxRcd
# A long IPv6 address has a line to itself. A "!" after the last column says that the
# neighbour has no route policy.
_BGP_ROW = re.compile(r"^([0-9a-fA-F.:]+)?\s+\d+\s+(\d+(?:\.\d+)?)(?:\s+\d+){5}\s+\S+"
                      r"\s+(\S.*?)!?\s*$")
_BGP_ADDRESS_ONLY = re.compile(r"^[0-9a-fA-F]*[.:][0-9a-fA-F.:]+\s*$")
_BGP_FAMILIES: dict[str, BgpFamily] = {"IPv4 Unicast": "ipv4", "IPv6 Unicast": "ipv6"}


def _asn(text: str) -> int:
    high, _, low = text.rpartition(".")
    return int(high) * 65536 + int(low) if high else int(low)


# 0xe0000003 is the IPv4 table of a VRF, and 0xe0800003 its IPv6 table.
_BGP_TABLE = re.compile(r"^Table ID: 0x([0-9a-fA-F]+)")
_IPV6_TABLE = 0x00800000


# The heading of a VRF doesn't say which address family it is about. The table's number does.
@collector(P, "bgp", "show bgp all all summary",
           context=("show bgp vrf all ipv4 unicast summary",
                    "show bgp vrf all ipv6 unicast summary"))
def bgp(output: str, vrf_tables: str = "") -> BgpNeighbors:
    """A neighbour has a row in the section of every family it is configured for."""
    _checked("show bgp all all summary", output)
    out: dict[str, BgpNeighbor] = {}
    vrf = "default"
    family: BgpFamily | None = None
    carried = None
    for line in f"{output}\n{vrf_tables}".splitlines():
        if m := _BGP_SECTION.match(line):
            carried = None
            vrf, family = m[2] or "default", _BGP_FAMILIES.get(m[1] or "")
        elif (m := _BGP_TABLE.match(line)) and vrf != "default":
            family = "ipv6" if int(m[1], 16) & _IPV6_TABLE else "ipv4"
        elif _BGP_ADDRESS_ONLY.match(line):
            carried = line.strip()
        elif (m := _BGP_ROW.match(line)) and (address := m[1] or carried):
            carried = None
            address, last = canonical_ip(address), m[3]
            up = last.isdigit()
            peer = out.setdefault(f"{vrf}|{address}", BgpNeighbor(
                vrf=vrf, address=address, remote_as=_asn(m[2]),
                state="established" if up else bgp_state(last),  # type: ignore[arg-type]
                admin_up=not bgp_shut(last)))
            if family:
                peer.address_families[family] = BgpAddressFamily(
                    prefixes_received=int(last) if up else None)
    return BgpNeighbors(neighbors=out)


# "Neighbors for OSPF 1" and "Neighbors for OSPFv3 1, VRF RED"
_OSPF_PROCESS = re.compile(r"^Neighbors for OSPF(?:v3)? [^\s,]+(?:, VRF (\S+))?", re.MULTILINE)
_OSPF_NEIGHBOR = re.compile(r"^ Neighbor (\d+\.\d+\.\d+\.\d+)(?:, interface address (\S+))?",
                            re.MULTILINE)


def _ospf_neighbors(output: str) -> Iterator[tuple[str, re.Match[str], str, str]]:
    """(VRF, the neighbour's first line, its interface, all of its text)"""
    for process, text in _blocks(output, _OSPF_PROCESS):
        for head, said in _blocks(text, _OSPF_NEIGHBOR):
            interface = _find(r"^\s+In the area \S+ via interface (\S+)", said)
            if interface is None:
                raise ParseError(f"no interface for OSPF neighbour {head[1]}")
            yield process[1] or "default", head, interface.rstrip(","), said


def _ospf_facts(said: str, who: str | None) -> dict[str, str | None]:
    return {
        "state": ospf_state(_find(r"State is ([^,\s]+)", said) or ""),
        "role": elected_role(who, _find(r"\bDR is ([\d.]+)", said),
                             _find(r"\bBDR is ([\d.]+)", said)),
        "area": dotted_area(_find(r"^\s+In the area (\S+)", said)),
    }


@collector(P, "ospf", "show ospf neighbor detail", context="show ospf vrf all neighbor detail")
def ospf(output: str, others: str = "") -> OspfNeighbors:
    out = {}
    text = _checked("show ospf neighbor detail", f"{output}\n{others}")
    for vrf, head, interface, said in _ospf_neighbors(text):
        out[f"{vrf}|{head[1]}|{interface}"] = OspfNeighbor(
            vrf=vrf, neighbor_id=head[1], address=head[2], interface=interface,
            **_ospf_facts(said, head[2]))  # type: ignore[arg-type]
    return OspfNeighbors(neighbors=out)


@collector(P, "ospfv3", "show ospfv3 neighbor detail",
           context="show ospfv3 vrf all neighbor detail")
def ospfv3(output: str, others: str = "") -> Ospfv3Neighbors:
    out = {}
    text = _checked("show ospfv3 neighbor detail", f"{output}\n{others}")
    for vrf, head, interface, said in _ospf_neighbors(text):
        out[f"{vrf}|ipv6|{head[1]}|{interface}"] = Ospfv3Neighbor(
            vrf=vrf, neighbor_id=head[1], interface=interface,
            address=canonical_ip(_find(r"link-local address (\S+)", said) or "") or None,
            **_ospf_facts(said, head[1]))  # type: ignore[arg-type]
    return Ospfv3Neighbors(neighbors=out)


_CODES = {
    "C": "connected", "L": "local", "S": "static", "B": "bgp", "O": "ospf", "D": "eigrp",
    "i": "isis", "R": "rip",
}
_VRF_HEADING = re.compile(r"^VRF: (\S+)\s*$")
# "O    10.1.12.0/30 [110/11] via ...". What follows an IPv6 prefix is on the next line.
_ROUTE = re.compile(r"^([A-Za-z])\S*(?: [A-Z][A-Z0-9])?\s+([0-9a-fA-F.:]+/\d+)(.*)$")
_COST = re.compile(r"\[(\d+)/(\d+)\]")
_VIA = re.compile(r"\bvia ([0-9a-fA-F.:]+)")
_LEAVES_BY = re.compile(r"\b(?:\d+:\d+:\d+|\d+[ywdh]\w*), ([A-Z][A-Za-z-]*\d\S*)")


@collector(P, "routes", "show route ipv4 unicast",
           context=("show route ipv6 unicast", "show route vrf all ipv4 unicast",
                    "show route vrf all ipv6 unicast"))
def routes(output: str, others: str = "") -> Routes:
    out: dict[str, Route] = {}
    vrf, current = "default", None
    for line in _checked("show route", f"{output}\n{others}").splitlines():
        if m := _VRF_HEADING.match(line):
            vrf, current = m[1], None
            continue
        if m := _ROUTE.match(line):
            protocol = _CODES.get(m[1], "other")
            prefix = canonical_ip(m[2])
            current = out[f"{vrf}|{prefix}"] = Route(
                vrf=vrf, prefix=prefix, protocol=protocol,  # type: ignore[arg-type]
                preference=attached_default(protocol, None),
                metric=attached_default(protocol, None))
            line = m[3]
        elif not line.startswith(" "):
            current = None
        if current is None or "(!)" in line:        # a backup path carries nothing
            continue
        if m := _COST.search(line):
            current.preference, current.metric = int(m[1]), int(m[2])
        address, interface = _VIA.search(line), _LEAVES_BY.search(line)
        if address or interface:
            current.next_hops.append(NextHop(
                address=canonical_ip(address[1]) if address else None,
                interface=interface[1] if interface else None))
    for route in out.values():
        route.next_hops.sort(key=lambda hop: (hop.address or "", hop.interface or ""))
    return Routes(routes=out)


_LLDP_NEIGHBOR = re.compile(r"^Local Interface: (\S+)", re.MULTILINE)


def _advertised(text: str, name: str) -> str | None:
    said = blank_to_none(_find(rf"^{name}(?: -|:)[ \t]*(.*)$", text))
    return None if said == "not advertised" else said


@collector(P, "lldp", "show lldp neighbors detail")
def lldp(output: str) -> LldpNeighbors:
    out = {}
    for head, text in _blocks(_checked("show lldp neighbors detail", output), _LLDP_NEIGHBOR):
        local = canonical_interface(head[1], P)
        chassis = _advertised(text, "Chassis id")
        chassis = normalize_mac(chassis) or chassis
        name = _advertised(text, "System Name")
        out[f"{local}|{chassis or name}"] = LldpNeighbor(
            local_interface=local, remote_system_name=name, remote_chassis_id=chassis,
            remote_port_id=_advertised(text, "Port id"),
            remote_port_description=_advertised(text, "Port Description"),
            management_address=_find(r"^\s+IPv[46] address: (\S+)", text))
    return LldpNeighbors(neighbors=out)


# A port-channel is called a bundle: "Gi0/0/0/0  Local  Active  0x8000, 0x0001  1000000"
_BUNDLE = re.compile(r"^(Bundle-\S+)\s*$", re.MULTILINE)
_MEMBER = re.compile(r"^  ([A-Z][A-Za-z]*\d\S*)\s+Local\s+(\S+)", re.MULTILINE)


@collector(P, "port_channels", "show bundle")
def port_channels(output: str) -> PortChannels:
    out = {}
    for head, text in _blocks(_checked("show bundle", output), _BUNDLE):
        ports = {canonical_interface(name, P): state for name, state in _MEMBER.findall(text)}
        lacp = "not operational" not in (_find(r"^  LACP: +(.*)$", text) or "").lower()
        out[head[1]] = PortChannel(
            name=head[1], protocol=("lacp" if lacp else "static") if ports else None,
            bundled=sorted(name for name, state in ports.items() if state == "Active"),
            unbundled=sorted(name for name, state in ports.items() if state != "Active"))
    return PortChannels(port_channels=out)


_ARP = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9a-f.]{14})\s+(\S+)\s+\S+\s+(\S+)",
                  re.MULTILINE)
_VRF_OF = re.compile(r"^(\S+)\s+\S+\s+\S+\s+\S+\s+(\S+)\s*$", re.MULTILINE)
_OWN = ("Interface", "Standby")     # its own addresses, and those of its HSRP and VRRP groups


@collector(P, "arp", "show arp", context=("show arp vrf all", "show ipv4 vrf all interface brief"))
def arp(output: str, others: str = "") -> Arp:
    """The table doesn't say which VRF an entry is in. Its interface does."""
    entries, heading, brief = others.partition("Interface                      IP-Address")
    vrfs = {name: vrf for name, vrf in _VRF_OF.findall(brief) if name != "Interface"}
    out = {}
    for address, mac, state, interface in _ARP.findall(
            _checked("show arp", f"{output}\n{entries}")):
        if state in _OWN:
            continue
        if interface not in vrfs:
            raise ParseError("'show ipv4 vrf all interface brief' doesn't say which VRF "
                             f"{interface} is in")
        vrf = vrfs[interface]
        out[f"{vrf}|{address}|{interface}"] = ArpEntry(
            vrf=vrf, address=address, interface=interface, mac_address=normalize_mac(mac) or mac)
    return Arp(entries=out)


# "Gi0/0/0/0.200 - IPv4 Group 30 (version 1)" is HSRP, and "... - IPv4 vrID 20" is VRRP
_GROUP = re.compile(r"^(\S+) - IPv([46]) (Group|vrID) (\d+)", re.MULTILINE)


@collector(P, "gateways", "show hsrp detail", fallback="show vrrp detail",
           context="show vrrp detail")
def gateways(output: str, vrrp: str = "") -> Gateways:
    out = {}
    for head, text in _blocks(_checked("show hsrp detail", f"{output}\n{vrrp}"), _GROUP):
        interface = canonical_interface(head[1], P)
        protocol = "hsrp" if head[3] == "Group" else "vrrp"
        family = f"ipv{head[2]}"
        state = _find(r"^\s+(?:Local state|State) is ([A-Za-z]+)", text)
        if state is None:
            raise ParseError(f"no state for group {head[4]} on {interface}")
        address = _find(r"^\s+(?:Hot standby|Virtual) IP address is ([0-9a-fA-F.:]+)", text)
        out[f"{interface}|{protocol}|{head[4]}|{family}"] = Gateway(
            interface=interface, protocol=protocol, group=int(head[4]),
            address_family=family,  # type: ignore[arg-type]
            virtual_address=canonical_ip(address) if address else None,
            state=gateway_state(state),  # type: ignore[arg-type]
            priority=to_int(_find(r"^\s+(?:Local state is .*|Current )priority (\d+)", text)))
    return Gateways(gateways=out)


# "ceos2  Gi0/0/0/0  *PtoP*  Up  27  L2  Capable"
_ISIS = re.compile(r"^(\S+)\s+(\S+\d)\s+\S+\s+(Up|Init|Down)\s+\d+\s+(L1L2|L1|L2)\b",
                   re.MULTILINE)


# IS-IS on IOS-XR runs in the default VRF only.
@collector(P, "isis", "show isis neighbors")
def isis(output: str) -> IsisNeighbors:
    out = {}
    for name, port, state, level in _ISIS.findall(_checked("show isis neighbors", output)):
        interface, level = canonical_interface(port, P), isis_level(level)
        out[f"default|{name}|{interface}|{level}"] = IsisNeighbor(
            neighbor=name, interface=interface,
            level=level,  # type: ignore[arg-type]
            state=isis_state(state))  # type: ignore[arg-type]
    return IsisNeighbors(neighbors=out)


# "---- node0_RP0_CPU0 ----" for the CPU, and "node:      node0_RP0_CPU0" for the memory
_NODE = re.compile(r"^(?:-+ |node: +)node(\w+)", re.MULTILINE)


@collector(P, "health", "show processes cpu", context="show memory summary")
def health(output: str, memory: str = "") -> Health:
    found = []
    for head, text in _blocks(_checked("show processes cpu", output), _NODE):
        if percent := _find(r"^CPU utilization for .*five minutes: (\d+)%", text):
            found.append(HealthReading(kind="cpu", name=head[1].replace("_", "/"),
                                       percent=int(percent)))
    if not found:
        raise ParseError("'show processes cpu' has no CPU in it")
    for head, text in _blocks(memory, _NODE):
        if m := re.search(r"Physical Memory: (\d+)M total \((\d+)M available\)", text):
            found.append(HealthReading(kind="memory", name=head[1].replace("_", "/"),
                                       percent=round(100 - 100 * int(m[2]) / int(m[1]))))
    return readings(found)

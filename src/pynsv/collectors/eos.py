"""Arista EOS collectors. Everything is read from the device's own JSON output."""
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
from . import collector
from ._util import (
    bgp_state,
    blank_to_none,
    canonical_interface,
    cidr,
    dotted_area,
    elected_role,
    gateway_state,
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

P = "eos"


def _ipv6_addresses(found: dict[str, Any]) -> list[str]:
    listed = [*found.get("globalUnicastIp6s", []), found.get("linkLocalIp6") or {}]
    return [cidr(ip["address"], ip["subnet"].partition("/")[2]) for ip in listed
            if ip.get("address")]


@collector(P, "interfaces", "show interfaces | json")
def interfaces(output: str) -> Interfaces:
    data = load_json(output, "show interfaces")
    out: dict[str, Interface] = {}
    for name, row in data.get("interfaces", {}).items():
        ipv4: list[str] = []
        for entry in row.get("interfaceAddress", []):
            for ip in [entry.get("primaryIp", {}), *entry.get("secondaryIpsOrderedList", [])]:
                if ip.get("address") and ip["address"] != "0.0.0.0":
                    ipv4.append(cidr(ip["address"], ip.get("maskLen", 32)))
        counters = row.get("interfaceCounters", {})
        bandwidth = to_int(row.get("bandwidth"))
        out[name] = Interface(
            name=name,
            admin_up=row.get("interfaceStatus") != "disabled",
            oper_up=row.get("lineProtocolStatus") == "up",
            description=blank_to_none(row.get("description")),
            mtu=to_int(row.get("mtu")),
            speed_mbps=bandwidth // 1_000_000 if bandwidth else None,
            mac_address=normalize_mac(row.get("physicalAddress")),
            ipv4=ipv4,
            ipv6=_ipv6_addresses(row.get("interfaceAddressIp6") or {}),
            in_errors=to_int(counters.get("totalInErrors")),
            out_errors=to_int(counters.get("totalOutErrors")),
        )
    return Interfaces(interfaces=out)


# What the neighbour list gives as the reason a neighbour shut down in the config is idle.
_BGP_SHUT = "Administratively shut down"


# The two address families have a summary each, in the same shape. A neighbour is in
# the summary of every family it is configured for, and in neither when it carries only
# another family: an EVPN overlay session, for one. The neighbour list has those as well.
@collector(P, "bgp", "show ip bgp summary vrf all | json",
           context=("show ipv6 bgp summary vrf all | json", "show bgp neighbors vrf all | json"))
def bgp(output: str, others: str = "") -> BgpNeighbors:
    out: dict[str, BgpNeighbor] = {}
    summaries: list[tuple[BgpFamily, dict[str, Any]]] = []
    if output.strip():
        summaries.append(("ipv4", load_json(output, "show ip bgp summary vrf all")))
    lists: list[dict[str, Any]] = []
    for document in load_json_documents(others, "show ipv6 bgp summary vrf all"):
        # The neighbour list keeps its neighbours in "peerList"; a summary in "peers".
        if any("peerList" in body for body in document.get("vrfs", {}).values()):
            lists.append(document)
        else:
            summaries.append(("ipv6", document))
    for family, summary in summaries:
        for vrf, body in summary.get("vrfs", {}).items():
            for address, peer in body.get("peers", {}).items():
                word = peer.get("peerState", "")
                # The session is up, but the two ends did not agree this family.
                negotiated = word != "NotNegotiated"
                state = bgp_state(word) if negotiated else "established"
                found = out.setdefault(f"{vrf}|{address}", BgpNeighbor(
                    vrf=vrf,
                    address=address,
                    remote_as=int(peer["asn"]),
                    state=state,  # type: ignore[arg-type]
                    admin_up=peer.get("peerStateIdleReason") != "Admin",
                ))
                counted = negotiated and state == "established"
                found.address_families[family] = BgpAddressFamily(
                    prefixes_received=to_int(peer.get("prefixReceived")) if counted else None)
    for document in lists:
        for vrf, body in document.get("vrfs", {}).items():
            for peer in body.get("peerList", []):
                address = peer["peerAddress"]
                # Already read from a summary, or one that carries only other families.
                out.setdefault(f"{vrf}|{address}", BgpNeighbor(
                    vrf=vrf,
                    address=address,
                    remote_as=int(peer["asn"]),
                    state=bgp_state(peer.get("state", "")),  # type: ignore[arg-type]
                    admin_up=peer.get("idleReason") != _BGP_SHUT,
                ))
    return BgpNeighbors(neighbors=out)


@collector(P, "ospf", "show ip ospf neighbor vrf all | json")
def ospf(output: str) -> OspfNeighbors:
    data = load_json(output, "show ip ospf neighbor vrf all")
    out: dict[str, OspfNeighbor] = {}
    for vrf, body in data.get("vrfs", {}).items():
        for instance in body.get("instList", {}).values():
            for row in instance.get("ospfNeighborEntries", []):
                interface = canonical_interface(row["interfaceName"], P)
                out[f"{vrf}|{row['routerId']}|{interface}"] = OspfNeighbor(
                    vrf=vrf,
                    neighbor_id=row["routerId"],
                    address=row["interfaceAddress"],
                    interface=interface,
                    state=ospf_state(row["adjacencyState"]),  # type: ignore[arg-type]
                    role=ospf_role(row.get("drState")),  # type: ignore[arg-type]
                    area=dotted_area(row.get("details", {}).get("areaId")),
                )
    return OspfNeighbors(neighbors=out)


@collector(P, "ospfv3", "show ospfv3 neighbor | json")
def ospfv3(output: str) -> Ospfv3Neighbors:
    data = load_json(output, "show ospfv3 neighbor")
    out: dict[str, Ospfv3Neighbor] = {}
    for vrf, body in data.get("vrfs", {}).items():
        for family in ("ipv4", "ipv6"):
            entries = body.get("addressFamily", {}).get(family, {})
            for row in entries.get("ospf3NeighborEntries", []):
                neighbor_id = row["routerId"]
                interface = canonical_interface(row["interfaceName"], P)
                # No role column: the neighbour is the DR or BDR if the segment says so.
                role = elected_role(neighbor_id, row.get("designatedRouter"),
                                    row.get("backupDesignatedRouter"))
                out[f"{vrf}|{family}|{neighbor_id}|{interface}"] = Ospfv3Neighbor(
                    vrf=vrf,
                    address_family=family,  # type: ignore[arg-type]
                    neighbor_id=neighbor_id,
                    interface=interface,
                    state=ospf_state(row["adjacencyState"]),  # type: ignore[arg-type]
                    role=role,  # type: ignore[arg-type]
                    area=dotted_area(row.get("areaId")),
                )
    return Ospfv3Neighbors(neighbors=out)


_ROUTE_TYPES = {
    "connected": "connected", "static": "static", "ebgp": "bgp", "ibgp": "bgp",
    "isislevel1": "isis", "isislevel2": "isis", "rip": "rip",
}


def _protocol(route_type: str) -> str:
    key = route_type.replace(" ", "").lower()
    if key in _ROUTE_TYPES:
        return _ROUTE_TYPES[key]
    if key.startswith("ospf"):
        return "ospf"
    return "other"


@collector(P, "routes", "show ip route vrf all | json",
           context="show ipv6 route vrf all | json")
def routes(output: str, ipv6: str = "") -> Routes:
    out: dict[str, Route] = {}
    for text, command in ((output, "show ip route vrf all"), (ipv6, "show ipv6 route vrf all")):
        if not text.strip():
            continue
        for vrf, body in load_json(text, command).get("vrfs", {}).items():
            for prefix, row in body.get("routes", {}).items():
                hops = sorted(
                    (NextHop(address=blank_to_none(via.get("nexthopAddr")),
                             interface=blank_to_none(via.get("interface")))
                     for via in row.get("vias", [])),
                    key=lambda h: (h.address or "", h.interface or ""),
                )
                out[f"{vrf}|{prefix}"] = Route(
                    vrf=vrf,
                    prefix=prefix,
                    protocol=_protocol(row.get("routeType", "")),  # type: ignore[arg-type]
                    next_hops=hops,
                    preference=to_int(row.get("preference")),
                    metric=to_int(row.get("metric")),
                )
    return Routes(routes=out)


@collector(P, "lldp", "show lldp neighbors detail | json")
def lldp(output: str) -> LldpNeighbors:
    data = load_json(output, "show lldp neighbors detail")
    out: dict[str, LldpNeighbor] = {}
    for local, body in data.get("lldpNeighbors", {}).items():
        for row in body.get("lldpNeighborInfo", []):
            port = row.get("neighborInterfaceInfo", {})
            mgmt = next((m.get("address") for m in row.get("managementAddresses", [])), None)
            chassis = normalize_mac(row.get("chassisId")) or blank_to_none(row.get("chassisId"))
            name = blank_to_none(row.get("systemName"))
            out[f"{local}|{chassis or name}"] = LldpNeighbor(
                local_interface=local,
                remote_system_name=name,
                # EOS wraps an interface-name port id in literal double quotes.
                remote_port_id=blank_to_none(str(port.get("interfaceId", "")).strip('"')),
                remote_port_description=blank_to_none(port.get("interfaceDescription")),
                remote_chassis_id=chassis,
                management_address=blank_to_none(mgmt),
            )
    return LldpNeighbors(neighbors=out)


@collector(P, "vlans", "show vlan | json")
def vlans(output: str) -> Vlans:
    return Vlans(vlans={number: Vlan(
        vlan_id=int(number), name=blank_to_none(row.get("name")),
        active=row.get("status") == "active")
        for number, row in load_json(output, "show vlan").get("vlans", {}).items()})


@collector(P, "port_channels", "show port-channel detailed | json")
def port_channels(output: str) -> PortChannels:
    out = {}
    data = load_json(output, "show port-channel detailed")
    for name, row in data.get("portChannels", {}).items():
        bundled = row.get("activePorts", {})
        others = {**row.get("rxPorts", {}), **row.get("inactivePorts", {})}
        protocols = {port["protocol"] for port in [*bundled.values(), *others.values()]
                     if port.get("protocol")}
        out[name] = PortChannel(
            name=name, protocol=protocols.pop() if len(protocols) == 1 else None,
            bundled=sorted(bundled), unbundled=sorted(others))
    return PortChannels(port_channels=out)


@collector(P, "spanning_tree", "show spanning-tree | json")
def spanning_tree(output: str) -> SpanningTree:
    out = {}
    data = load_json(output, "show spanning-tree")
    for name, instance in data.get("spanningTreeInstances", {}).items():
        name = re.sub(r"^VL(?=\d)", "VLAN", name)
        for interface, row in instance.get("interfaces", {}).items():
            out[f"{name}|{interface}"] = StpPort(
                instance=name, interface=interface,
                role=stp_role(row["role"]),  # type: ignore[arg-type]
                state=stp_state(row["state"]))  # type: ignore[arg-type]
    return SpanningTree(ports=out)


@collector(P, "arp", "show ip arp vrf all | json")
def arp(output: str) -> Arp:
    out = {}
    for vrf, table in load_json(output, "show ip arp vrf all").get("vrfs", {}).items():
        for row in table.get("ipV4Neighbors", []):
            # An SVI's entry names the port as well: "Vlan10, Ethernet1"
            interface = row["interface"].partition(",")[0].strip()
            if mac := normalize_mac(row.get("hwAddress")):
                out[f"{vrf}|{row['address']}|{interface}"] = ArpEntry(
                    vrf=vrf, address=row["address"], interface=interface, mac_address=mac)
    return Arp(entries=out)


@collector(P, "gateways", "show vrrp all | json")
def gateways(output: str) -> Gateways:
    out = {}
    for row in load_json(output, "show vrrp all").get("virtualRouters", []):
        address = blank_to_none(row.get("virtualIp"))
        family = "ipv6" if ":" in (address or "") else "ipv4"
        out[f"{row['interface']}|vrrp|{row['groupId']}|{family}"] = Gateway(
            interface=row["interface"], protocol="vrrp", group=row["groupId"],
            address_family=family, virtual_address=address,
            state=gateway_state(row["state"]),  # type: ignore[arg-type]
            priority=to_int(row.get("priority")))
    return Gateways(gateways=out)


@collector(P, "isis", "show isis neighbors | json")
def isis(output: str) -> IsisNeighbors:
    out = {}
    for vrf, table in load_json(output, "show isis neighbors").get("vrfs", {}).items():
        for instance in table.get("isisInstances", {}).values():
            for system, found in instance.get("neighbors", {}).items():
                for row in found.get("adjacencies", []):
                    neighbor = blank_to_none(row.get("hostname")) or system
                    interface, level = row["interfaceName"], isis_level(row["level"])
                    out[f"{vrf}|{neighbor}|{interface}|{level}"] = IsisNeighbor(
                        vrf=vrf, neighbor=neighbor, interface=interface,
                        level=level,  # type: ignore[arg-type]
                        state=isis_state(row["state"]))  # type: ignore[arg-type]
    return IsisNeighbors(neighbors=out)


@collector(P, "vxlan", "show vxlan vni | json", context="show vxlan flood vtep | json")
def vxlan(output: str, flooding: str = "") -> Vxlan:
    floods: dict[str, list[str]] = {}
    for document in load_json_documents(flooding, "show vxlan flood vtep"):
        for vlan, row in document.get("floodMap", {}).items():
            floods[vlan] = sorted(row.get("vteps", []))
    out = {}
    for interface in load_json(output, "show vxlan vni").get("vxlanIntfs", {}).values():
        for number, row in interface.get("vniBindings", {}).items():
            out[number] = Vni(vni=int(number), vlan=row["vlan"],
                              remote_vteps=floods.get(str(row["vlan"]), []))
        for number, row in interface.get("vniBindingsToVrf", {}).items():
            out[number] = Vni(vni=int(number), vrf=row["vrfName"])
    return Vxlan(vnis=out)


@collector(P, "health", "show processes top once | json", context="show version | json")
def health(output: str, version: str = "") -> Health:
    cpu = load_json(output, "show processes top once")["cpuInfo"]["%Cpu(s)"]
    found = [HealthReading(kind="cpu", name="CPU", percent=round(100 - cpu["idle"]))]
    for said in load_json_documents(version, "show version"):
        found.append(HealthReading(kind="memory", name="Memory",
                                   percent=round(100 - 100 * said["memFree"] / said["memTotal"])))
    return readings(found)

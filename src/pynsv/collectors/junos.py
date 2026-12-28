"""Juniper Junos collectors, read from ``| display json`` output.

Junos wraps every value as a one-item list holding ``{"data": ...}``. ``val``
and ``children`` hide that.
"""
from __future__ import annotations

import re
from typing import Any

from ..models import (
    BgpAddressFamily,
    BgpNeighbor,
    BgpNeighbors,
    Interface,
    Interfaces,
    LldpNeighbor,
    LldpNeighbors,
    NextHop,
    OspfNeighbor,
    OspfNeighbors,
    Ospfv3Neighbor,
    Ospfv3Neighbors,
    Route,
    Routes,
)
from ..models.bgp import BgpFamily
from . import collector
from ._util import (
    attached_default,
    bgp_state,
    blank_to_none,
    dotted_area,
    elected_role,
    load_json,
    normalize_mac,
    ospf_state,
    to_int,
)

P = "junos"


def children(node: Any, key: str) -> list[dict[str, Any]]:
    found = node.get(key, []) if isinstance(node, dict) else []
    return [c for c in found if isinstance(c, dict)]


def val(node: Any, key: str) -> str | None:
    for child in children(node, key):
        if "data" in child:
            return blank_to_none(child["data"])
    return None


def _vrf(table: str | None) -> str | None:
    """'inet.0' and 'inet6.0' -> default, 'CUST.inet.0' -> CUST, not a unicast table -> None."""
    for unicast in ("inet.0", "inet6.0"):
        if table == unicast:
            return "default"
        if table and table.endswith("." + unicast):
            return table[: -len(unicast) - 1]
    return None


def _speed_mbps(text: str | None) -> int | None:
    m = re.fullmatch(r"(\d+)\s*([mg])bps", (text or "").strip().lower())
    if not m:
        return None
    return int(m.group(1)) * (1000 if m.group(2) == "g" else 1)


def _addresses(logical: dict[str, Any], name: str, longest: int) -> list[str]:
    out: list[str] = []
    for family in children(logical, "address-family"):
        if val(family, "address-family-name") != name:
            continue
        for address in children(family, "interface-address"):
            local = val(address, "ifa-local")
            dest = val(address, "ifa-destination") or ""
            if local:
                out.append(f"{local}/{dest.rsplit('/', 1)[1] if '/' in dest else longest}")
    return out


# "extensive" because the plain form leaves out the error counters.
@collector(P, "interfaces", "show interfaces extensive | display json")
def interfaces(output: str) -> Interfaces:
    data = load_json(output, "show interfaces extensive")
    out: dict[str, Interface] = {}
    for info in children(data, "interface-information"):
        for phys in children(info, "physical-interface"):
            name = val(phys, "name")
            if not name:
                continue
            admin_up = val(phys, "admin-status") == "up"
            oper_up = val(phys, "oper-status") == "up"
            errors_in = next(iter(children(phys, "input-error-list")), {})
            errors_out = next(iter(children(phys, "output-error-list")), {})
            out[name] = Interface(
                name=name,
                admin_up=admin_up,
                oper_up=oper_up,
                description=val(phys, "description"),
                mtu=to_int(val(phys, "mtu")),
                speed_mbps=_speed_mbps(val(phys, "speed")),
                mac_address=normalize_mac(val(phys, "current-physical-address")),
                ipv6=[],
                in_errors=to_int(val(errors_in, "input-errors")),
                out_errors=to_int(val(errors_out, "output-errors")),
            )
            # Units are interfaces in their own right: addresses live on them.
            for logical in children(phys, "logical-interface"):
                unit = val(logical, "name")
                if not unit:
                    continue
                out[unit] = Interface(
                    name=unit,
                    admin_up=admin_up,
                    oper_up=oper_up,
                    description=val(logical, "description"),
                    ipv4=_addresses(logical, "inet", 32),
                    ipv6=_addresses(logical, "inet6", 128),
                )
    return Interfaces(interfaces=out)


# What a neighbour's options call the two unicast families.
_BGP_FAMILIES: dict[str, BgpFamily] = {"inet-unicast": "ipv4", "inet6-unicast": "ipv6"}
_BGP_UNICAST: tuple[BgpFamily, ...] = ("ipv4", "ipv6")


def _bgp_configured(options: dict[str, Any]) -> list[BgpFamily]:
    """The unicast families set for a neighbour. With no family set, Junos uses IPv4."""
    listed = val(options, "address-families")
    if listed is None:
        return ["ipv4"]
    return [_BGP_FAMILIES[name] for name in listed.split() if name in _BGP_FAMILIES]


def _bgp_shut(options: dict[str, Any]) -> bool:
    """A neighbour shut down in the config has Shutdown among its options."""
    words = " ".join(val(options, key) or ""
                     for key in ("bgp-options", "bgp-options2", "bgp-options-extended"))
    return "Shutdown" in words.split()


# "neighbor", not "summary": the summary names a peer's routing instance only through
# its tables, so a peer that is down in an instance looks like it is in the default one.
@collector(P, "bgp", "show bgp neighbor | display json")
def bgp(output: str) -> BgpNeighbors:
    data = load_json(output, "show bgp neighbor")
    out: dict[str, BgpNeighbor] = {}
    for info in children(data, "bgp-information"):
        for peer in children(info, "bgp-peer"):
            # The address carries the port once a session is up: 10.0.0.2+179.
            address = (val(peer, "peer-address") or "").split("+")[0]
            state = bgp_state(val(peer, "peer-state") or "")
            instance = val(peer, "peer-cfg-rti")
            vrf = None if instance is None else "default" if instance == "master" else instance
            options = next(iter(children(peer, "bgp-option-information")), {})
            received: dict[BgpFamily, int | None] = {}
            for rib in children(peer, "bgp-rib"):
                table = val(rib, "name") or ""
                rib_vrf = _vrf(table)
                if rib_vrf is None:
                    continue
                vrf = vrf or rib_vrf
                # Only the tables of the neighbour's own instance are its unicast
                # families; it can list other instances' tables that its routes reach.
                if rib_vrf == vrf:
                    family: BgpFamily = "ipv6" if table.endswith("inet6.0") else "ipv4"
                    received[family] = to_int(val(rib, "received-prefix-count"))
            vrf = vrf or "default"
            up = state == "established"
            configured = _bgp_configured(options)
            out[f"{vrf}|{address}"] = BgpNeighbor(
                vrf=vrf,
                address=address,
                remote_as=int(val(peer, "peer-as") or 0),
                state=state,  # type: ignore[arg-type]
                admin_up=not _bgp_shut(options),
                address_families={
                    family: BgpAddressFamily(prefixes_received=received.get(family) if up else None)
                    for family in _BGP_UNICAST
                    if family in configured or (up and family in received)
                },
            )
    return BgpNeighbors(neighbors=out)


# Neither form has a role column. The detail form has the area and names the segment's
# DR and BDR; the short one is kept for a device or a recording without it.
@collector(P, "ospf", "show ospf neighbor detail instance all | display json",
           fallback="show ospf neighbor instance all | display json")
def ospf(output: str) -> OspfNeighbors:
    data = load_json(output, "show ospf neighbor detail instance all")
    out: dict[str, OspfNeighbor] = {}
    # "instance all" wraps the neighbours in one group per instance; the plain form doesn't.
    infos = (children(data, "ospf-neighbor-information-all")
             or children(data, "ospf-neighbor-information"))
    for info in infos:
        groups = [(val(g, "ospf-instance-name") or "master", g)
                  for g in children(info, "ospf-instance-neighbor")] or [("master", info)]
        for instance, group in groups:
            vrf = "default" if instance == "master" else instance
            for row in children(group, "ospf-neighbor"):
                neighbor_id = val(row, "neighbor-id") or ""
                interface = val(row, "interface-name") or ""
                address = val(row, "neighbor-address") or ""
                out[f"{vrf}|{neighbor_id}|{interface}"] = OspfNeighbor(
                    vrf=vrf,
                    neighbor_id=neighbor_id,
                    address=address,
                    interface=interface,
                    state=ospf_state(val(row, "ospf-neighbor-state") or ""),  # type: ignore[arg-type]
                    # The DR and BDR are interface addresses here.
                    role=elected_role(address, val(row, "dr-address"),  # type: ignore[arg-type]
                                      val(row, "bdr-address")),
                    area=dotted_area(val(row, "ospf-area")),
                )
    return OspfNeighbors(neighbors=out)


_REALMS = {"ipv6-unicast": "ipv6", "ipv4-unicast": "ipv4"}


@collector(P, "ospfv3", "show ospf3 neighbor detail instance all | display json",
           fallback="show ospf3 neighbor instance all | display json")
def ospfv3(output: str) -> Ospfv3Neighbors:
    data = load_json(output, "show ospf3 neighbor detail instance all")
    out: dict[str, Ospfv3Neighbor] = {}
    infos = (children(data, "ospf3-neighbor-information-all")
             or children(data, "ospf3-neighbor-information"))
    for info in infos:
        groups = [(val(g, "ospf-instance-name") or "master", g)
                  for g in children(info, "ospf3-instance-neighbor")] or [("master", info)]
        for instance, group in groups:
            vrf = "default" if instance == "master" else instance
            # A realm per address family; neighbours sit directly in the group when
            # there is only IPv6. The multicast realms are left out.
            realms = [(_REALMS.get(val(r, "ospf3-realm-name") or "ipv6-unicast"), r)
                      for r in children(group, "ospf3-realm-neighbor")]
            for family, holder in realms or [("ipv6", group)]:
                if family is None:
                    continue
                for row in children(holder, "ospf3-neighbor"):
                    neighbor_id = val(row, "neighbor-id") or ""
                    interface = val(row, "interface-name") or ""
                    out[f"{vrf}|{family}|{neighbor_id}|{interface}"] = Ospfv3Neighbor(
                        vrf=vrf,
                        address_family=family,  # type: ignore[arg-type]
                        neighbor_id=neighbor_id,
                        interface=interface,
                        state=ospf_state(val(row, "ospf-neighbor-state") or ""),  # type: ignore[arg-type]
                        # The DR and BDR are router IDs here.
                        role=elected_role(neighbor_id, val(row, "dr-id"),  # type: ignore[arg-type]
                                          val(row, "bdr-id")),
                        area=dotted_area(val(row, "ospf-area")),
                        address=val(row, "neighbor-address"),
                    )
    return Ospfv3Neighbors(neighbors=out)


_PROTOCOLS = {
    "direct": "connected", "local": "local", "static": "static", "bgp": "bgp", "ospf": "ospf",
    "is-is": "isis", "rip": "rip",
}


@collector(P, "routes", "show route | display json")
def routes(output: str) -> Routes:
    data = load_json(output, "show route")
    out: dict[str, Route] = {}
    for info in children(data, "route-information"):
        for table in children(info, "route-table"):
            vrf = _vrf(val(table, "table-name"))
            if vrf is None:
                continue
            for rt in children(table, "rt"):
                prefix = val(rt, "rt-destination")
                entries = children(rt, "rt-entry")
                active = [e for e in entries if val(e, "active-tag") == "*"] or entries
                if not prefix or not active:
                    continue
                entry = active[0]
                hops = sorted(
                    (NextHop(address=val(nh, "to"),
                             interface=val(nh, "via") or val(nh, "nh-local-interface"))
                     for nh in children(entry, "nh")),
                    key=lambda h: (h.address or "", h.interface or ""),
                )
                protocol = _PROTOCOLS.get((val(entry, "protocol-name") or "").lower(), "other")
                out[f"{vrf}|{prefix}"] = Route(
                    vrf=vrf,
                    prefix=prefix,
                    protocol=protocol,  # type: ignore[arg-type]
                    next_hops=hops,
                    preference=attached_default(protocol, to_int(val(entry, "preference"))),
                    metric=attached_default(protocol, to_int(val(entry, "metric"))),
                )
    return Routes(routes=out)


# "detail" because the brief form has no remote port ID or management address.
@collector(P, "lldp", "show lldp neighbors detail | display json")
def lldp(output: str) -> LldpNeighbors:
    data = load_json(output, "show lldp neighbors detail")
    out: dict[str, LldpNeighbor] = {}
    for info in children(data, "lldp-neighbors-information"):
        for row in children(info, "lldp-neighbor-information"):
            # In the detail form lldp-local-port-id is an SNMP index, not a name.
            local = val(row, "lldp-local-interface") or val(row, "lldp-local-port-id") or ""
            mgmt = next(iter(children(row, "lldp-remote-management-address-info")), {})
            raw_chassis = val(row, "lldp-remote-chassis-id")
            chassis = normalize_mac(raw_chassis) or raw_chassis
            name = val(row, "lldp-remote-system-name")
            out[f"{local}|{chassis or name}"] = LldpNeighbor(
                local_interface=local,
                remote_system_name=name,
                remote_port_id=val(row, "lldp-remote-port-id"),
                remote_port_description=val(row, "lldp-remote-port-description"),
                remote_chassis_id=chassis,
                management_address=val(mgmt, "lldp-remote-management-address"),
            )
    return LldpNeighbors(neighbors=out)

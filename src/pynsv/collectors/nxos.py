"""Cisco NX-OS collectors, read from ``| json`` output.

NX-OS wraps every table as TABLE_x / ROW_x, and gives a single row as an object
rather than a one-item list. ``rows`` hides that.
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
    bgp_shut,
    bgp_state,
    blank_to_none,
    canonical_interface,
    cidr,
    dotted_area,
    elected_role,
    load_json,
    normalize_mac,
    ospf_role,
    ospf_state,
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
    data = load_json(output, "show ip ospf neighbors detail vrf all")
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
    data = load_json(output, "show ospfv3 neighbors detail vrf all")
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
    data = load_json(output, "show lldp neighbors detail")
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

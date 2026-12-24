"""Cisco IOS-XE collectors. Text output, parsed with ntc-templates.

IOS-XE has no "vrf all" for BGP or OSPF, and their tables don't name the VRF a
neighbour is in. So those two collectors send a second command and join the two.
"""
from __future__ import annotations

import re
from typing import Any

from ntc_templates.parse import parse_output

from ..models import (
    BgpNeighbor,
    BgpNeighbors,
    Interface,
    Interfaces,
    LldpNeighbor,
    LldpNeighbors,
    NextHop,
    OspfNeighbor,
    OspfNeighbors,
    Route,
    Routes,
)
from . import ParseError, collector
from ._util import (
    attached_default,
    bgp_state,
    blank_to_none,
    canonical_interface,
    cidr,
    normalize_mac,
    ospf_role,
    ospf_state,
    to_int,
)

P = "iosxe"


_NOT_RUNNING = re.compile(r"not (active|enabled|running)", re.IGNORECASE)


def _table(command: str, output: str) -> list[dict[str, Any]]:
    text = output.strip()
    if not text:
        return []
    if text.startswith("%"):
        # "% BGP not active", "% LLDP is not enabled": the feature is off, so there is
        # nothing to list. Any other % line is the device refusing the command.
        if _NOT_RUNNING.search(text.splitlines()[0]):
            return []
        raise ParseError(f"'{command}' was refused: {text.splitlines()[0]}")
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
# The families whose neighbours this model lists. A neighbour in several is read once.
_BGP_FAMILIES = ("", "IPv4 Unicast", "VPNv4 Unicast")


def _bgp_vrfs(neighbors: str) -> dict[str, list[tuple[str, str]]]:
    """(address, vrf) in device order, per address family."""
    found: dict[str, list[tuple[str, str]]] = {}
    family = ""
    for line in neighbors.splitlines():
        if m := _BGP_FAMILY.match(line):
            family = m.group(1)
        elif m := _BGP_NEIGHBOR.match(line):
            found.setdefault(family, []).append((m.group(1), m.group(2) or "default"))
    return found


@collector(P, "bgp", "show ip bgp all summary",
           context="show ip bgp all neighbors | include ^BGP neighbor is|^For address family")
def bgp(output: str, neighbors: str = "") -> BgpNeighbors:
    """The summary has state and prefix counts; only the neighbour list names the VRF."""
    out: dict[str, BgpNeighbor] = {}
    vrfs = _bgp_vrfs(neighbors)
    for row in _table("show ip bgp summary", output):
        family = row.get("address_family", "")
        if family not in _BGP_FAMILIES:
            continue
        address = row["bgp_neighbor"]
        vrf = "default"
        if family == "VPNv4 Unicast":
            # One address can be a neighbour in two VRFs; both commands list them in
            # the same order, so take them off the front as they come.
            listed = vrfs.get(family, [])
            match = next((pair for pair in listed if pair[0] == address), None)
            if match is None:
                raise ParseError(f"can't tell which VRF BGP neighbour {address} is in")
            listed.remove(match)
            vrf = match[1]
        key = f"{vrf}|{address}"
        if key in out:
            continue
        last = row.get("state_or_prefixes_received", "")
        received = to_int(last)
        out[key] = BgpNeighbor(
            vrf=vrf,
            address=address,
            remote_as=int(row["neighbor_as"]),
            state="established" if received is not None else bgp_state(last),  # type: ignore[arg-type]
            prefixes_received=received,
        )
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


@collector(P, "ospf", "show ip ospf neighbor", context="show vrf")
def ospf(output: str, vrf_table: str = "") -> OspfNeighbors:
    """The neighbour table covers every process but not its VRF; the interface gives it."""
    out: dict[str, OspfNeighbor] = {}
    vrfs = _vrf_interfaces(vrf_table)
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
        )
    return OspfNeighbors(neighbors=out)


_CODES = {
    "C": "connected", "L": "local", "S": "static", "B": "bgp", "O": "ospf", "D": "eigrp",
    "i": "isis", "R": "rip",
}


@collector(P, "routes", "show ip route vrf *", fallback="show ip route")
def routes(output: str) -> Routes:
    out: dict[str, Route] = {}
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

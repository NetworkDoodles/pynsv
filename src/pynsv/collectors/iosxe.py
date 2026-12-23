"""Cisco IOS-XE collectors. Text output, parsed with ntc-templates.

These read the default VRF only: the plain ``show`` commands don't include the
others, and the per-VRF forms need the VRF names first.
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


@collector(P, "bgp", "show ip bgp summary")
def bgp(output: str) -> BgpNeighbors:
    out: dict[str, BgpNeighbor] = {}
    for row in _table("show ip bgp summary", output):
        last = row.get("state_or_prefixes_received", "")
        received = to_int(last)
        address = row["bgp_neighbor"]
        out[f"default|{address}"] = BgpNeighbor(
            address=address,
            remote_as=int(row["neighbor_as"]),
            state="established" if received is not None else bgp_state(last),  # type: ignore[arg-type]
            prefixes_received=received,
        )
    return BgpNeighbors(neighbors=out)


@collector(P, "ospf", "show ip ospf neighbor")
def ospf(output: str) -> OspfNeighbors:
    out: dict[str, OspfNeighbor] = {}
    for row in _table("show ip ospf neighbor", output):
        state, _, role = row["state"].partition("/")
        interface = canonical_interface(row["interface"], P)
        out[f"default|{row['neighbor_id']}|{interface}"] = OspfNeighbor(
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


@collector(P, "routes", "show ip route")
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

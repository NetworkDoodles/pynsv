"""Small networks, written the way one would sketch them.

    r1
      Ethernet1 10.0.12.1/30                        a port with its address
      Vlan10    10.0.10.1/24 vrf RED down           in a VRF, and down
      Vlan11    10.0.11.1/24 apart                  up, but no routing table has its network
      10.0.20.0/24 ospf 10.0.12.2 Ethernet1, 10.0.13.2 Ethernet2
      0.0.0.0/0 static 10.0.12.2                    a next hop without an interface
      lldp Ethernet1 r2 Ethernet7
      ospf Ethernet1 10.255.0.2                     a neighbour, by its router ID
      port Ethernet7                                one without an address
      mac  Ethernet1 00:00:5e:00:53:01
      no routes: it timed out                       they couldn't be read
      no answer: it timed out                       nothing could

A port that is up gets its connected route. ``ipv6`` is None on one that isn't given an IPv6
address, as on IOS-XE: nobody has read what it has.
"""
from __future__ import annotations

import re
import textwrap
from typing import Any

from pynsv.models import MODELS
from pynsv.paths import Known, Network, trace
from pynsv.paths.network import Node, address_of, prefix_of, show
from pynsv.paths.trace import Trace
from pynsv.snapshot import DeviceSnapshot, Snapshot


def drawn(text: str) -> Snapshot:
    devices: dict[str, DeviceSnapshot] = {}
    unread: dict[str, str] = {}
    for line in filter(None, textwrap.dedent(text).strip().splitlines()):
        if not line.startswith(" "):
            name = line.strip()
            devices[name] = DeviceSnapshot(platform="eos", features={
                "routes": {"routes": {}}, "interfaces": {"interfaces": {}},
                "lldp": {"neighbors": {}}, "ospf": {"neighbors": {}}})
        elif line.strip().startswith("no answer"):
            devices[name].features.clear()
            devices[name].errors["connect"] = line.partition(": ")[2]
        elif line.strip().startswith("no routes"):
            unread[name] = line.partition(": ")[2]
        else:
            _add(devices[name], line.strip())
    for name, reason in unread.items():
        del devices[name].features["routes"]
        devices[name].errors |= {"routes": reason} if reason else {}
    return Snapshot(devices=devices, models={name: m.schema_version for name, m in MODELS.items()})


def _add(device: DeviceSnapshot, line: str) -> None:
    line, _, vrf = re.sub(r"\s+", " ", line).partition(" vrf ")
    vrf, _, down = vrf.partition(" ")
    first, _, rest = line.partition(" ")
    ports = device.features["interfaces"]["interfaces"]
    if first == "lldp":
        port, there, *remote = rest.split()
        device.features["lldp"]["neighbors"][line] = {
            "local_interface": port, "remote_system_name": None if there == "-" else there,
            "remote_port_id": remote[0] if remote else None}
    elif first == "ospf":
        port, neighbor = rest.split()
        device.features["ospf"]["neighbors"][line] = {"interface": port, "neighbor_id": neighbor}
    elif first == "port":
        _port(ports, rest)
    elif first == "mac":
        port, mac = rest.split()
        _port(ports, port)["mac_address"] = mac
    elif "/" in first and first[0] in "0123456789abcdef:" and "." in first + rest or "::" in first:
        protocol, _, hops = rest.partition(" ")
        _route(device, vrf or "default", first, protocol, hops)
    else:
        address, *more = rest.split()
        port = _port(ports, first)
        if ":" in address:
            port["ipv6"] = [*(port["ipv6"] or ()), address]
        else:
            port["ipv4"].append(address)
        port["oper_up"] = "down" not in (*more, down)
        if port["oper_up"] and "apart" not in more:
            _route(device, vrf or "default", show(prefix_of(address)), "connected", first)


def _port(ports: dict[str, Any], name: str) -> dict[str, Any]:
    return ports.setdefault(name, {"name": name, "admin_up": True, "oper_up": True,
                                   "mac_address": None, "ipv4": [], "ipv6": None})


def _route(device: DeviceSnapshot, vrf: str, prefix: str, protocol: str, hops: str) -> None:
    found = []
    for hop in filter(None, hops.split(", ")):
        address, _, interface = hop.partition(" ")
        if not re.match(r"[\d.]+$|[\da-f:]*:", address):
            address, interface = "", address
        found.append({"address": address or None,
                      "interface": None if interface in ("", "-") else interface})
    device.features["routes"]["routes"][f"{vrf}|{prefix}"] = {
        "vrf": vrf, "prefix": prefix, "protocol": protocol, "next_hops": found}


def follow(text: str | Snapshot, start: str, address: str, before: str = "") -> Trace:
    snapshot = drawn(text) if isinstance(text, str) else text
    device, _, vrf = start.partition(" ")
    network = Network(Known(snapshot), Known(drawn(before)) if before else None)
    return trace(network, (device, vrf or "default"), address_of(address))


def ways(text: str | Snapshot, start: str, address: str, before: str = "") -> list[str]:
    """Every way in full: 'r1 > r2 > r3 lan Vlan10'. A loop ends with the device that is
    reached again and '...'."""
    found = follow(text, start, address, before)
    legs = {hop.node: hop.legs for hop in found.hops}

    def on(node: Node, been: tuple[Node, ...]) -> list[str]:
        name = " ".join(node).removesuffix(" default")
        if node in been:
            return [f"{name} ..."]
        lines = []
        for leg in legs[node]:
            if leg.to:
                lines += [f"{name} > {rest}" for rest in on(leg.to, (*been, node))]
            else:
                where = [leg.end or "", leg.interface, show(leg.address) if leg.address else "",
                         "|".join(leg.among)]
                lines.append(" ".join(filter(None, [name, *where])))
        return lines

    lines = on(found.start, ())
    looping = any(line.endswith("...") for line in lines)
    assert found.fate.ways == (0 if looping else len(lines))
    assert any(end.kind == "loop" for end in found.fate.ends) == looping
    return lines

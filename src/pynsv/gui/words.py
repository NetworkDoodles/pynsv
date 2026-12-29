"""What changed, the way one would say it: 'Session to 10.0.12.2, established before, idle
now: down'. The names of the fields stay next to it, for a check or a test to use."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from ..models import MODELS
from ..report import place, sides
from ..report._words import shown
from ..snapshot import Change

Look = Literal["red", "amber", "green", "cyan"]
_ORDER: dict[Look, int] = {"red": 0, "amber": 1, "green": 2, "cyan": 3}
PLATFORMS = {"iosxe": "Cisco IOS-XE", "nxos": "Cisco NX-OS", "eos": "Arista EOS",
             "junos": "Juniper Junos", "iosxr": "Cisco IOS-XR", "asa": "Cisco ASA"}
FEATURES = {"interfaces": "Interfaces", "bgp": "BGP", "ospf": "OSPF", "ospfv3": "OSPFv3",
            "routes": "Routes", "lldp": "LLDP", "vlans": "VLANs",
            "port_channels": "Port-channels", "spanning_tree": "Spanning tree", "arp": "ARP",
            "gateways": "HSRP and VRRP", "isis": "IS-IS", "vxlan": "VXLAN",
            "health": "Health", "failover": "Failover", "vpn": "VPN"}
# How a field is called where only taking out the underscores won't do.
_FIELDS = {
    "vrf": "VRF", "mtu": "MTU", "ipv4": "IPv4", "ipv6": "IPv6", "mac_address": "MAC address",
    "admin_up": "Switched on", "oper_up": "Link", "speed_mbps": "Speed (Mbit/s)",
    "in_errors": "Input errors", "out_errors": "Output errors", "remote_as": "AS",
    "address_families": "Prefixes received", "neighbor_id": "Neighbour",
    "address_family": "Family", "next_hops": "Next hops", "local_interface": "Interface",
    "remote_system_name": "Neighbour", "remote_port_id": "Its port",
    "percent": "In use (%)", "celsius": "°C",
    "vlan_id": "VLAN", "vni": "VNI", "remote_vteps": "Remote VTEPs", "ike": "IKE",
    "remote_port_description": "Port description", "remote_chassis_id": "Chassis ID"}


def field(name: str) -> str:
    return _FIELDS.get(name) or name.replace("_", " ").capitalize()


def value(name: str, it: Any) -> str:
    """What a field holds, for a table. Empty if there is nothing."""
    if it is None or it == [] or it == {}:
        return ""
    if name == "next_hops":
        return ", ".join(_hop(hop) for hop in it)
    if name == "address_families":
        return ", ".join(f"{family.replace('ipv', 'IPv')} {_number(of['prefixes_received'])}"
                         for family, of in it.items())
    if name == "oper_up":
        return "up" if it else "down"
    if isinstance(it, bool):
        return "yes" if it else "no"
    if isinstance(it, list) and all(isinstance(one, str) for one in it):
        return ", ".join(it)
    return f"{it:,}" if isinstance(it, int) and name.endswith("errors") else shown(it)


def _hop(hop: dict[str, Any]) -> str:
    """'10.0.254.4 on Ethernet49'"""
    address, interface = hop.get("address"), hop.get("interface")
    return " on ".join(filter(None, (address, interface))) or "none"


def _number(it: int | None) -> str:
    return "none" if it is None else f"{it:,}"


@dataclass(frozen=True)
class Said:
    """A change in words, and how bad it looks."""

    change: Change
    what: str           # 'Ethernet1 link'
    fields: str         # 'oper_up', as the model has it. Empty for a whole record
    before: str
    after: str
    result: str         # 'Down'
    look: Look

    @property
    def rank(self) -> int:
        return _ORDER[self.look]


def _up(value: Any) -> str:
    return "up" if value else "down"


def said(change: Change) -> Said:
    record, name = place(change)
    before, after = sides(change)
    if change.kind in ("added", "removed") and not name:
        gone = change.kind == "removed"
        what = _record(change)
        return Said(change, what, "", "there" if gone else "not there",
                    "gone" if gone else "there", "Gone" if gone else "New",
                    "red" if gone else "green")
    tell = _TELL.get((change.feature, change.path[2] if len(change.path) > 2 else ""))
    if tell:
        return tell(change, record, name)
    if change.kind == "rose":
        return Said(change, f"{record} {field(name).lower()}", name, before, after, "Errors up",
                    "amber")
    what = (f"{_record(change)}, {field(name.partition('.')[0]).lower()}"
            if change.feature in MODELS else " / ".join(filter(None, (record, name))))
    return Said(change, what, name, before, after, _KINDS[change.kind], "cyan")


_KINDS = {"added": "New", "removed": "Gone", "changed": "Changed", "rose": "Went up"}


def _record(change: Change) -> str:
    """A whole row of a table: 'Route to 10.0.20.0/24', 'Neighbour spine2 on Ethernet50'"""
    key = change.path[1] if len(change.path) > 1 else ""
    row = change.before if isinstance(change.before, dict) else change.after
    row = row if isinstance(row, dict) else {}
    vrf, _, rest = key.partition("|")
    inside = "" if vrf == "default" or not rest else f" in VRF {vrf}"
    parts = key.split("|")
    if change.feature == "interfaces":
        return key
    if change.feature == "bgp":
        return f"Session to {rest}{inside}"
    if change.feature == "routes":
        return f"Route to {rest}{inside}"
    if change.feature in ("ospf", "ospfv3"):
        on = row.get("interface") or parts[-1]
        who = row.get("neighbor_id") or (parts[-2] if len(parts) > 1 else key)
        return f"{FEATURES[change.feature]} neighbour {who} on {on}{inside}"
    if change.feature == "lldp":
        return f"Neighbour {row.get('remote_system_name') or parts[-1]} on {parts[0]}"
    if change.feature == "vlans":
        return f"VLAN {key}"
    if change.feature == "vxlan":
        return f"VNI {key}"
    if change.feature == "failover":
        return f"{key.capitalize()} unit"
    if change.feature == "vpn" and len(parts) > 2:
        return f"VPN tunnel to {parts[0]} for {parts[2]}"
    if change.feature == "health":
        return f"{parts[0].upper() if parts[0] == 'cpu' else parts[0].capitalize()} {rest}"
    if change.feature == "port_channels":
        return key
    if change.feature == "spanning_tree":
        return f"{parts[-1]} in {parts[0]}"
    if change.feature == "arp":
        return f"ARP entry {rest.partition('|')[0]} on {parts[-1]}{inside}"
    if change.feature == "gateways" and len(parts) > 2:
        return f"{parts[1].upper()} group {parts[2]} on {parts[0]}"
    if change.feature == "isis" and len(parts) > 3:
        return f"IS-IS neighbour {parts[1]} on {parts[2]}, level {parts[3]}{inside}"
    return " / ".join(change.path)


def _link(change: Change, record: str, name: str) -> Said:
    up = bool(change.after)
    return Said(change, f"{record} link", name, _up(change.before), _up(change.after),
                "Up" if up else "Down", "green" if up else "red")


def _switched(change: Change, record: str, name: str) -> Said:
    on = bool(change.after)
    return Said(change, record, name, "switched on" if change.before else "shut down",
                "switched on" if on else "shut down", "Switched on" if on else "Shut down",
                "green" if on else "amber")


def _state(good: str) -> Callable[[Change, str, str], Said]:
    def tell(change: Change, record: str, name: str) -> Said:
        before, after = sides(change)
        if after == good:
            result, look = "Up", "green"
        elif before == good and after != "2way":        # how two OSPF routers may well stay
            result, look = "Down", "red"
        else:
            result, look = "Changed", "amber"
        return Said(change, _record(change), name, before, after, result, look)
    return tell


def _unit(change: Change, record: str, name: str) -> Said:
    """Either unit may be the active one, so a switch from one to the other is no failure."""
    before, after = sides(change)
    if after in ("failed", "absent"):
        result, look = "Down", "red"
    elif before in ("failed", "absent"):
        result, look = "Up", "green"
    else:
        result, look = "Changed", "amber"
    return Said(change, _record(change), name, before, after, result, look)


def _next_hops(change: Change, record: str, name: str) -> Said:
    before, after = change.before or [], change.after or []
    result, look = (("Fewer", "amber") if len(after) < len(before) else
                    ("More", "cyan") if len(after) > len(before) else ("Changed", "cyan"))
    return Said(change, f"Next hops of {record.partition('|')[2]}", name,
                value(name, before) or "none", value(name, after) or "none", result, look)


def _prefixes(change: Change, record: str, name: str) -> Said:
    """The prefixes of one address family of a session."""
    def number(it: Any) -> Any:
        return it.get("prefixes_received") if isinstance(it, dict) else it
    family = change.path[3] if len(change.path) > 3 else ""
    before, after = number(change.before), number(change.after)
    if isinstance(before, int) and isinstance(after, int):
        result, look = ("Fewer", "amber") if after < before else ("More", "cyan")
    elif change.kind == "removed" or after is None:
        result, look = "Gone", "red"
    else:
        result, look = "New", "green"
    called = family.replace("ipv", "IPv")
    return Said(change, f"{called} prefixes from {record.partition('|')[2]}", name,
                _number(before), _number(after), result, look)


_TELL: dict[tuple[str, str], Callable[[Change, str, str], Said]] = {
    ("interfaces", "oper_up"): _link,
    ("interfaces", "admin_up"): _switched,
    ("bgp", "state"): _state("established"),
    ("bgp", "address_families"): _prefixes,
    ("ospf", "state"): _state("full"),
    ("ospfv3", "state"): _state("full"),
    ("routes", "next_hops"): _next_hops,
    ("isis", "state"): _state("up"),
    ("spanning_tree", "state"): _state("forwarding"),
    ("vpn", "state"): _state("up"),
    ("failover", "state"): _unit,
}

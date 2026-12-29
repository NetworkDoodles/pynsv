"""What can be checked: each feature's table, what a person calls a row of it, and its fields.

The fields come from the models, so a new one can be checked as soon as it exists.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import partial
from types import NoneType, UnionType
from typing import Any, Literal, Union, get_args, get_origin, get_type_hints

from .._words import either, suggest
from ..models import (
    MODELS,
    ArpEntry,
    BgpNeighbor,
    FailoverUnit,
    Gateway,
    Interface,
    IsisNeighbor,
    LldpNeighbor,
    NextHop,
    OspfNeighbor,
    Ospfv3Neighbor,
    PortChannel,
    Record,
    Route,
    StpPort,
    Vni,
    VpnTunnel,
)
from ._yaml import Keys, Mistake, Node, Text
from .values import (
    ADDRESS,
    AREA,
    AS_NUMBER,
    CHASSIS,
    HOP,
    INTERFACE,
    MAC,
    NUMBER,
    ON_INTERFACE,
    PORT,
    PREFIX,
    TEXT,
    YES_NO,
    Kind,
    Want,
    choice,
    next_hop,
    one_value,
    plain_value,
    several_values,
)

Field = Callable[[str, Node], Want]             # reads what a check says of one field
Expect = tuple[tuple[str, Want], ...] | None    # what a row must be. None: not there at all


def listed(fields: tuple[tuple[str, Want], ...]) -> str:
    """'state established and remote_as 65001'"""
    return either((want.of(name) for name, want in fields), "and")


# The fields that hold more than their type says.
_KINDS: dict[type[Record], dict[str, Kind]] = {
    Interface: {"name": INTERFACE, "mac_address": MAC, "ipv4": ON_INTERFACE,
                "ipv6": ON_INTERFACE},
    BgpNeighbor: {"address": ADDRESS, "remote_as": AS_NUMBER},
    OspfNeighbor: {"neighbor_id": ADDRESS, "address": ADDRESS, "interface": INTERFACE,
                   "area": AREA},
    Ospfv3Neighbor: {"neighbor_id": ADDRESS, "address": ADDRESS, "interface": INTERFACE,
                     "area": AREA},
    Route: {"prefix": PREFIX},
    PortChannel: {"name": INTERFACE, "bundled": INTERFACE, "unbundled": INTERFACE},
    StpPort: {"interface": INTERFACE},
    ArpEntry: {"address": ADDRESS, "interface": INTERFACE, "mac_address": MAC},
    Gateway: {"interface": INTERFACE, "virtual_address": ADDRESS},
    IsisNeighbor: {"interface": INTERFACE},
    Vni: {"remote_vteps": ADDRESS},
    FailoverUnit: {"failed_interfaces": INTERFACE},
    VpnTunnel: {"peer": ADDRESS, "interface": INTERFACE},
    LldpNeighbor: {"local_interface": INTERFACE, "remote_port_id": PORT,
                   "remote_chassis_id": CHASSIS, "management_address": CHASSIS},
}


@dataclass(frozen=True)
class Inside(Want):
    """Rows inside a row, by their name: the address families of a BGP neighbour."""

    rows: tuple[tuple[str, Expect], ...]

    def holds(self, value: Any) -> bool:
        return not self.wrong("", value)

    def of(self, name: str) -> str:
        said = [f"no {key}" if expect is None else key + (f" ({listed(expect)})" if expect else "")
                for key, expect in self.rows]
        return f"{name} {either(said, 'and')}"

    def wrong(self, name: str, value: Any) -> list[str]:
        said = []
        for key, expect in self.rows:
            if expect is None and key in value:
                said.append(f"{name} has {key}, and must not")
            elif expect is not None and key not in value:
                said.append(f"{name} has no {key}")
            for field, want in expect or () if key in value else ():
                said += want.wrong(f"{field} of {key}", getattr(value[key], field))
        return said


def _rows_inside(known: tuple[str, ...], fields: Mapping[str, Field]) -> Field:
    def read(name: str, node: Node) -> Want:
        if not isinstance(node, Keys) or not any(key.value in known for key, _ in node.pairs):
            return several_values(partial(plain_value, choice(known)), name, node)
        for key, _ in node.pairs:
            if key.value not in known:
                raise Mistake(key.line, f"{name} takes {either(known)} here, not '{key.value}'")
        example = f"{{{next(iter(fields))}: {{at_least: 1}}}}"
        return Inside(tuple((key.value, read_row(value, fields, key.value, example))
                            for key, value in node.pairs))
    return read


def _field(annotation: Any, kind: Kind | None = None) -> Field:
    if get_origin(annotation) in (Union, UnionType):
        (annotation,) = [one for one in get_args(annotation) if one is not NoneType]
    origin, inner = get_origin(annotation), get_args(annotation)
    if origin is Literal:
        return partial(one_value, choice(inner))
    if origin is list and inner[0] is NextHop:
        return partial(several_values, next_hop, parts=tuple(HOP))
    if origin is list:
        return partial(several_values, partial(plain_value, kind or TEXT))
    if origin is dict:
        return _rows_inside(get_args(inner[0]), fields_of(inner[1]))
    return partial(one_value, kind or {bool: YES_NO, int: NUMBER, str: TEXT}[annotation])


def fields_of(record: type[Record]) -> dict[str, Field]:
    """Every field of a row, the ones a model works out by itself included."""
    kinds = _KINDS.get(record, {})
    found = {name: _field(field.annotation, kinds.get(name))
             for name, field in record.model_fields.items()}
    for name, value in vars(record).items():
        if isinstance(value, property) and value.fget:
            found[name] = _field(get_type_hints(value.fget)["return"])
    return found


def read_fields(node: Keys, fields: Mapping[str, Field],
                whose: str) -> tuple[tuple[str, Want], ...]:
    """{state: established, remote_as: 65001}"""
    wants: list[tuple[str, Want]] = []
    mistakes: list[Mistake] = []
    for name, value in node.pairs:
        try:
            if name.value not in fields:
                hint = suggest(name.value, fields) or f". It has {either(fields, 'and')}"
                raise Mistake(name.line, f"{whose} has no '{name.value}'{hint}")
            wants.append((name.value, fields[name.value](name.value, value)))
        except Mistake as exc:
            mistakes.append(exc)
    if mistakes:
        mistakes[0].others += mistakes[1:]
        raise mistakes[0]
    return tuple(wants)


def read_row(node: Node, fields: Mapping[str, Field], whose: str, example: str) -> Expect:
    """present, absent, or what its fields must be."""
    if isinstance(node, Keys) and node.pairs:
        return read_fields(node, fields, whose)
    if isinstance(node, Text) and node.value in ("present", "absent"):
        return () if node.value == "present" else None
    said = f", not '{node.value}'" if isinstance(node, Text) and node.value else ""
    raise Mistake(node.line, f"{whose} takes present, absent or fields such as {example} "
                             f"here{said}")


@dataclass(frozen=True)
class Table:
    """One feature. ``names`` are the fields a row goes by, the first that fits what was typed."""

    noun: str
    names: tuple[tuple[str, Kind], ...]
    called: str
    example: str

    def count(self, number: int) -> str:
        return f"{number:,} {self.noun}{'' if number == 1 else 's'}" if number else (
            f"no {self.noun}s")

    @property
    def one(self) -> str:
        """'a route', 'an LLDP neighbour'"""
        return f"{'an' if self.noun[0] in 'aeiouLO' else 'a'} {self.noun}"


TABLES: dict[str, Table] = {
    "interfaces": Table("interface", (("name", INTERFACE),), "{0.name}", "{oper_up: true}"),
    "bgp": Table("BGP neighbour", (("address", ADDRESS),), "{0.address}",
                 "{state: established}"),
    "ospf": Table("OSPF neighbour", (("neighbor_id", ADDRESS), ("interface", INTERFACE)),
                  "{0.neighbor_id} on {0.interface}", "{state: full}"),
    "ospfv3": Table("OSPFv3 neighbour", (("neighbor_id", ADDRESS), ("interface", INTERFACE)),
                    "{0.neighbor_id} on {0.interface} ({0.address_family})", "{state: full}"),
    "routes": Table("route", (("prefix", PREFIX),), "{0.prefix}", "{protocol: ospf}"),
    "lldp": Table("LLDP neighbour", (("local_interface", INTERFACE),), "on {0.local_interface}",
                  "{remote_system_name: spine1}"),
    "vlans": Table("VLAN", (("vlan_id", NUMBER),), "{0.vlan_id}", "{active: true}"),
    "port_channels": Table("port-channel", (("name", INTERFACE),), "{0.name}",
                           "{bundled: [Ethernet1, Ethernet2]}"),
    "spanning_tree": Table("spanning tree port", (("interface", INTERFACE),),
                           "{0.interface} in {0.instance}", "{state: forwarding}"),
    "arp": Table("ARP entry", (("address", ADDRESS),), "{0.address} on {0.interface}",
                 "{interface: Vlan10}"),
    "gateways": Table("gateway group", (("virtual_address", ADDRESS), ("interface", INTERFACE)),
                      "{0.protocol} {0.group} on {0.interface}", "{state: active}"),
    "isis": Table("IS-IS neighbour", (("neighbor", TEXT),),
                  "{0.neighbor} on {0.interface} (level {0.level})", "{state: up}"),
    "vxlan": Table("VNI", (("vni", NUMBER),), "{0.vni}", "{remote_vteps: [10.0.0.1]}"),
    "health": Table("health reading", (("name", TEXT),), "{0.kind} {0.name}", "{state: ok}"),
    "failover": Table("failover unit", (("unit", TEXT),), "{0.unit}", "{state: active}"),
    "vpn": Table("VPN tunnel", (("peer", ADDRESS), ("remote", PREFIX)),
                 "to {0.peer} for {0.remote}", "{state: up}"),
}


def rows_of(feature: str) -> tuple[str, type[Record]]:
    """The name of a model's table, and what a row of it is."""
    ((name, field),) = MODELS[feature].model_fields.items()
    return name, get_args(field.annotation)[1]


FIELDS: dict[str, dict[str, Field]] = {name: fields_of(rows_of(name)[1]) for name in MODELS}


def in_a_vrf(row: Any) -> bool:
    """A route is in a VRF. A VNI only names the one it routes for, if any."""
    field = type(row).model_fields.get("vrf")
    return field is not None and field.default == "default"


def called(feature: str, row: Any) -> str:
    """'BGP neighbour 10.0.0.1 in VRF blue'"""
    table = TABLES[feature]
    vrf = row.vrf if in_a_vrf(row) else "default"
    return (f"{table.noun} {table.called.format(row)}"
            + (f" in VRF {vrf}" if vrf != "default" else ""))

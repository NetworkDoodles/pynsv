"""Where each device sends a packet, from the routing tables the devices really had.

Nothing is worked out from a config. What no routing table says is which device has the address
of a next hop. That comes from the addresses on the interfaces, and where one address could be
in two places, from who sees whom over LLDP and OSPF. If that doesn't settle it either, the
path ends there as "unsure". A guess would look just like an answer.
"""
from __future__ import annotations

import contextlib
import ipaddress
import re
import socket
from collections import defaultdict
from collections.abc import Iterable, Iterator
from functools import cached_property
from typing import Any, Literal, NamedTuple

from ..collectors._util import any_interface
from ..compare import status
from ..models import MODELS
from ..snapshot import DeviceSnapshot, Snapshot

Address = tuple[int, int]       # 4 or 6, and the address as a number
Prefix = tuple[int, int, int]   # 4 or 6, the network as a number, and the length
Node = tuple[str, str]          # a device, and one of its VRFs
Port = tuple[str, str]          # a device, and one of its interfaces
BITS = {4: 32, 6: 128}

End = Literal[
    "own",          # at the device that has the address
    "lan",          # on a network the device is on
    "out",          # at a next hop that isn't in the snapshot
    "vpn",          # in a VPN or another VRF, where it can't be followed
    "none",         # no route
    "dropped",      # a route to nowhere, such as Null0
    "unresolved",   # the device doesn't know the way to its own next hop
    "down",         # at an address that a device has on a port that is down
    "gone",         # at an address that a device had at another moment, and hasn't here
    "unsure",       # it can't be told which device has the next hop
    "unread",       # at a device whose routes aren't known
    "loop",
]


class Leg(NamedTuple):
    """One way out of a device: to the next one, or to where the path ends."""

    interface: str = ""
    address: Address | None = None      # of the next hop
    to: Node | None = None
    end: End | None = None
    among: tuple[str, ...] = ()         # the devices it could be, or the ones that have or had it


Action = tuple[Leg, ...]        # what a device does with a packet. More legs, more ways
OWN: Action = (Leg(end="own"),)
NO_ROUTE: Action = (Leg(end="none"),)
UNREAD: Action = (Leg(end="unread"),)


class Route(NamedTuple):
    protocol: str
    hops: tuple[tuple[Address | None, str], ...]        # address and interface, or one of them

    @property
    def attached(self) -> bool:
        return self.protocol in ("connected", "local")


class Place(NamedTuple):
    """Where an address is."""

    node: Node
    interface: str

    @property
    def port(self) -> Port:
        return self.node[0], self.interface


def address_of(text: str) -> Address:
    text = text.partition("%")[0]
    family, version = (socket.AF_INET6, 6) if ":" in text else (socket.AF_INET, 4)
    try:
        return version, int.from_bytes(socket.inet_pton(family, text))
    except OSError:
        raise ValueError(f"'{text}' is not an address") from None


def prefix_of(text: str) -> Prefix:
    address, _, length = text.partition("/")
    (version, number), size = address_of(address), int(length) if length.isdecimal() else -1
    host = BITS[version] - size
    if not 0 <= host <= BITS[version]:
        raise ValueError(f"'{text}' is not a prefix")
    return version, number >> host << host, size


def _natural(name: str) -> list[str | int]:
    """To sort by: leaf2 comes before leaf10."""
    return [int(part) if part.isdecimal() else part for part in re.split(r"(\d+)", name)]


def in_order(node: Node) -> tuple[list[str | int], str]:
    return _natural(node[0]), node[1]


def names(some: Iterable[str]) -> tuple[str, ...]:
    """Each name once, in order."""
    return tuple(sorted(set(some), key=_natural))


def show(what: Address | Prefix) -> str:
    kind = ipaddress.IPv4Address if what[0] == 4 else ipaddress.IPv6Address
    return f"{kind(what[1])}" + (f"/{what[2]}" if len(what) == 3 else "")


def holds(prefix: Prefix, other: Address | Prefix) -> bool:
    """Whether an address, or all of a prefix, is in a prefix."""
    version, network, length = prefix
    host = BITS[version] - length
    return (version == other[0] and network >> host == other[1] >> host
            and (len(other) == 2 or other[2] >= length))


_LINK_LOCAL = prefix_of("fe80::/10")
_MULTICAST = {4: prefix_of("224.0.0.0/4"), 6: prefix_of("ff00::/8")}
# Interfaces that are made of ports. Those see the neighbours, and these don't.
_OF_PORTS = ("vlan", "port-channel", "bdi", "bvi", "irb", "ae", "reth")


class Table:
    """The routes of one VRF."""

    def __init__(self) -> None:
        self.routes: dict[Prefix, Route] = {}

    @cached_property
    def lengths(self) -> dict[int, list[int]]:
        """The prefix lengths there are, the longest first."""
        found: defaultdict[int, set[int]] = defaultdict(set)
        for version, _, length in self.routes:
            found[version].add(length)
        return {version: sorted(some, reverse=True) for version, some in found.items()}

    def match(self, address: Address) -> tuple[Prefix, Route] | None:
        """The longest prefix the address is in, and its route."""
        version, number = address
        for length in self.lengths.get(version, ()):
            host = BITS[version] - length
            prefix = version, number >> host << host, length
            if (route := self.routes.get(prefix)) is not None:
                return prefix, route
        return None


class Known:
    """What one snapshot says: the tables, who has which address, and who sees whom."""

    def __init__(self, snapshot: Snapshot, name: str = "the snapshot"):
        self.name, self.devices = name, snapshot.devices
        version, needed = snapshot.models.get("routes", 1), MODELS["routes"].schema_version
        if version != needed:
            raise ValueError(f"{name} holds version {version} of the routes model, and paths need "
                             f"version {needed}: take a new one")
        self.tables: dict[Node, Table] = {}
        self.unread: dict[str, str] = {}        # the devices whose routes aren't here, and why
        self.vrfs: dict[Port, str] = {}
        self.networks: defaultdict[Port, set[Prefix]] = defaultdict(set)
        self.ports: defaultdict[Prefix, set[Port]] = defaultdict(set)       # the same, turned over
        self.owners: defaultdict[Address, list[Place]] = defaultdict(list)
        self.owned: defaultdict[Port, list[Address]] = defaultdict(list)    # and this one too
        # Addresses that nobody gets to: the port is down, or its network is in no table that
        # was read. An IOS without "show ip route vrf *" doesn't tell what is in a VRF.
        self.down: defaultdict[Address, list[Place]] = defaultdict(list)
        self.apart: defaultdict[Address, list[Place]] = defaultdict(list)
        self.would_be: dict[Port, set[Prefix]] = {}     # the networks of a port that is down
        self.lists: set[str] = set()    # the devices that say which link-local addresses they have
        for device, entry in snapshot.devices.items():
            with self._reading(device, "routes"):
                self._read_routes(device, entry)
        for device, entry in snapshot.devices.items():
            with self._reading(device, "interfaces"):
                self._read_addresses(device, entry)
        if not self.tables:
            why = "".join(f"\n{device}: {said}" for device, said in self.unread.items())
            raise ValueError(f"{name} holds no routing tables, and paths come from those{why}")

    @contextlib.contextmanager
    def _reading(self, device: str, feature: str) -> Iterator[None]:
        """Name the part that is damaged. pynsv doesn't write one like that, but a snapshot is
        a file, and somebody can edit it."""
        try:
            yield
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            why = f"{exc} is missing" if isinstance(exc, KeyError) else exc
            raise ValueError(f"the {feature} of {device} in {self.name} can't be read: {why}"
                             ) from exc

    def _rows(self, entry: DeviceSnapshot, feature: str) -> Iterator[dict[str, Any]]:
        ((table, _),) = MODELS[feature].model_fields.items()
        if feature in entry.features:
            yield from entry.features[feature][table].values()

    def _read_routes(self, device: str, entry: DeviceSnapshot) -> None:
        state, detail = status(entry, "routes")
        if state != "read":
            if state != "not_supported":        # a switch that doesn't route isn't missed
                self.unread[device] = " ".join(detail.split()).removeprefix(f"{device}: ") or (
                    "its routes are not in the snapshot")
            return
        self.tables[device, "default"] = Table()
        addresses: dict[str | None, Address | None] = {None: None}
        same: dict[Route, Route] = {}           # a table has few different sets of next hops
        for row in self._rows(entry, "routes"):
            node, prefix = (device, row["vrf"]), prefix_of(row["prefix"])
            for hop in row["next_hops"]:
                if hop["address"] not in addresses:
                    addresses[hop["address"]] = address_of(hop["address"])
            route = Route(row["protocol"], tuple(dict.fromkeys(
                (addresses[hop["address"]], hop["interface"] or "") for hop in row["next_hops"])))
            if route.attached:
                self._attached(node, prefix, route)
            if holds(_MULTICAST[prefix[0]], prefix) or holds(_LINK_LOCAL, prefix):
                continue        # nothing is sent there by looking it up
            if prefix[2] == BITS[prefix[0]] and any(at == prefix[:2] for at, _ in route.hops):
                # A host on one of the device's networks, or an address it shares by HSRP.
                route = Route("connected", route.hops)
            table = self.tables.get(node) or self.tables.setdefault(node, Table())
            table.routes[prefix] = same.setdefault(route, route)

    @cached_property
    def silent(self) -> set[str]:
        """The devices that gave no routes and no interfaces. They could have any address."""
        return {device for device, entry in self.devices.items()
                if (device, "default") not in self.tables and "interfaces" not in entry.features}

    def _attached(self, node: Node, prefix: Prefix, route: Route) -> None:
        """A route to a network the device is on says which VRF an interface is in."""
        for _, interface in route.hops:
            if _nowhere(interface):
                continue
            port = node[0], interface
            self.vrfs[port] = node[1]
            # Junos lists fe80::/64 on every port. That is no network they share.
            if route.protocol == "connected" and not holds(_LINK_LOCAL, prefix):
                self._on(port, prefix)
            if prefix[2] == BITS[prefix[0]] and (route.protocol == "local"
                                                 or interface.lower().startswith("lo")):
                self._own(prefix[:2], Place(node, interface))

    def _on(self, port: Port, network: Prefix) -> None:
        self.networks[port].add(network)
        self.ports[network].add(port)

    def _read_addresses(self, device: str, entry: DeviceSnapshot) -> None:
        for row in self._rows(entry, "interfaces"):
            port, up = (device, row["name"]), row["oper_up"]
            addresses, networks = list[Address](), set[Prefix]()
            for text in (*row["ipv4"], *(row.get("ipv6") or ())):
                addresses.append(address_of(text.partition("/")[0]))
                if not is_link_local(addresses[-1]):
                    networks.add(prefix_of(text))
            if row.get("ipv6") is not None:
                self.lists.add(device)
            elif row["mac_address"]:
                addresses.append(_made_from(row["mac_address"]))
            if not up:
                self.would_be[port] = networks
            elif (device, "default") not in self.tables:    # its own word has to do
                for network in networks:
                    self._on(port, network)
            for address in addresses:
                place = Place((device, self.vrfs.get(port, "default")), row["name"])
                # An address counts while its network is in the table.
                if up and is_link_local(address) or any(
                        holds(network, address) for network in self.networks.get(port, ())):
                    self._own(address, place)
                else:
                    (self.apart if up else self.down)[address].append(place)

    def _own(self, address: Address, place: Place) -> None:
        if place not in self.owners[address]:
            self.owners[address].append(place)
            self.owned[place.port].append(address)

    def places(self, address: Address, port: Port, networks: set[Prefix]) -> list[Place]:
        """Where an address is that is reached over a port, which is on some networks. That a
        device has it isn't enough: another site can use the same addresses, and every link the
        same link-local ones. The device has to be on one of the networks or to be seen from the
        port, unless there is nothing to go by and no other can have the address."""
        places = self.owners.get(address, [])
        alone = _is_from_a_mac(address) if is_link_local(address) else not networks
        return ([place for place in places if networks & self.networks.get(place.port, set())]
                or self.near(port, places) or (places if alone else []))

    @cached_property
    def _named(self) -> dict[str, str | None]:
        """Devices by the name they give themselves, with a domain or without. None: two of them."""
        found: dict[str, str | None] = {}
        for device in self.devices:
            for name in {device.casefold(), device.casefold().partition(".")[0]}:
                found[name] = None if name in found else device
        return {**found, **{device.casefold(): device for device in self.devices}}

    @cached_property
    def _seen(self) -> dict[Port, set[str]]:
        """The devices at the other end of a port, from LLDP and OSPF, as either end says."""
        found: defaultdict[Port, set[str]] = defaultdict(set)
        for device, entry in self.devices.items():
            with self._reading(device, "lldp"):
                for row in self._rows(entry, "lldp"):
                    name = (row["remote_system_name"] or "").casefold()
                    other = self._named.get(name) or self._named.get(name.partition(".")[0])
                    if other:
                        found[device, _port(row["local_interface"])].add(other)
                        if row["remote_port_id"]:
                            found[other, _port(row["remote_port_id"])].add(device)
            for feature in ("ospf", "ospfv3"):
                with self._reading(device, feature):
                    for row in self._rows(entry, feature):
                        them = {place.node[0] for place in
                                self.owners.get(address_of(row["neighbor_id"]), ())} - {device}
                        if len(them) == 1:
                            found[device, _port(row["interface"])] |= them
        return found

    @cached_property
    def _behind(self) -> dict[str, set[str]]:
        """The devices seen on the ports that are part of a VLAN or a port channel: the ones
        that have no address of their own."""
        found: defaultdict[str, set[str]] = defaultdict(set)
        routed = {(device, _port(interface)) for device, interface in self.networks}
        for device, entry in self.devices.items():
            for row in self._rows(entry, "interfaces"):
                port = device, _port(row["name"])
                if port not in routed and not row["ipv4"] and not row.get("ipv6"):
                    found[device] |= self._seen.get(port, set())
        return found

    def seen(self, port: Port) -> Iterator[set[str]]:
        """The devices at the other end of a port, the surest first."""
        name = _port(port[1])
        yield self._seen.get((port[0], name), set())
        if name.startswith(_OF_PORTS):
            yield self._behind.get(port[0], set())

    def near(self, port: Port, places: list[Place]) -> list[Place]:
        """The places on devices that are seen from a port."""
        for seen in self.seen(port):
            if found := [place for place in places if place.node[0] in seen]:
                return found
        return []


def _port(interface: str) -> str:
    """The port an interface is on: ethernet0/1 for Et0/1.100, et-0/0/0 for et-0/0/0.0."""
    return any_interface(interface).partition(".")[0]


def is_link_local(address: Address) -> bool:
    return holds(_LINK_LOCAL, address)


def _made_from(mac: str) -> Address:
    """The link-local address of a port that nobody gave another one."""
    mine = bytes.fromhex(mac.replace(":", ""))
    end = bytes([mine[0] ^ 2]) + mine[1:3] + b"\xff\xfe" + mine[3:]
    return 6, (0xfe80 << 112) + int.from_bytes(end)


def _is_from_a_mac(address: Address) -> bool:
    return address[1] >> 24 & 0xffff == 0xfffe


def _nowhere(interface: str) -> bool:
    return interface.lower().startswith("null")


class Network:
    """The devices of a snapshot, with every next hop put on the device that has its address.

    With ``other``, a snapshot from another moment, a next hop that nobody has can be told from
    one that is outside: some device had it then.
    """

    def __init__(self, known: Known, other: Known | None = None):
        self.known, self.other = known, other
        both = [known, other] if other else [known]
        self.silent = {device for one in both for device in one.silent} - {
            device for one in both for device in one.devices if device not in one.silent}
        self._actions: dict[tuple[Node, Route], Action] = {}

    def without_route(self, node: Node) -> Action:
        """What a device does with a packet that nothing in its table is for."""
        device = node[0]
        return UNREAD if device in self.known.unread or device not in self.known.devices else (
            NO_ROUTE)

    def look_up(self, node: Node, address: Address) -> tuple[Prefix | None, Route | None, Action]:
        """What a device does with a packet, and the route that decides it."""
        if any(place.node == node for place in self.known.owners.get(address, ())):
            return None, None, OWN
        table = self.known.tables.get(node)
        if table is None or (found := table.match(address)) is None:
            return None, None, self.without_route(node)
        return *found, self.to_host(node, self.action(node, found[1]), address)

    def action(self, node: Node, route: Route) -> Action:
        """What a route does, without looking at who is on the network it may end at."""
        if (node, route) not in self._actions:
            self._actions[node, route] = tuple(dict.fromkeys(self._legs(node, route, ())))
        return self._actions[node, route]

    def to_host(self, node: Node, action: Action, address: Address) -> Action:
        """The same for one address: on a network, it goes on to the device that has it."""
        if all(leg.end != "lan" for leg in action):
            return action
        # Without a device that has the address, it is a host that isn't in the snapshot. Unless
        # it was a device's at the other moment, and nobody knows if it still is.
        known: set[End | None] = {None, "down", "gone"}
        if self.other and address in self.other.owners:
            known.add("unsure")
        legs: list[Leg] = []
        for leg in action:
            there = self._across(node, leg.interface, address) if leg.end == "lan" else ()
            legs += [one for one in there if one.end in known] or [leg]
        return tuple(dict.fromkeys(legs))

    def _legs(self, node: Node, route: Route, through: tuple[Route, ...]) -> Iterable[Leg]:
        if not route.hops:          # a discard or reject route on Junos
            yield Leg(end="dropped")
        for address, interface in route.hops:
            if _nowhere(interface):
                yield Leg(end="dropped")
            elif route.attached:
                yield Leg(interface, end="lan")
            elif interface:
                yield from self._over(node, interface, address)
            elif address:
                yield from self._by_way_of(node, address, (*through, route))
            else:                   # another table, or a tunnel that has no name
                yield Leg(end="vpn")

    def _by_way_of(self, node: Node, address: Address,
                   through: tuple[Route, ...]) -> Iterable[Leg]:
        """A next hop without an interface. The device looks its address up too."""
        found = self.known.tables[node].match(address)
        if found and found[1].attached:
            for _, interface in found[1].hops:
                yield from self._over(node, interface, address)
            return
        # In a VPN, the far end's address is in the main table. All that this VRF has for it is
        # its default route, if that.
        better = self.known.tables[node[0], "default"].match(address)
        if better and (found is None or better[0][2] > found[0][2]):
            yield Leg(address=address, end="vpn")
        elif found is None or found[1] in through:
            yield Leg(address=address, end="unresolved")
        else:
            yield from self._legs(node, found[1], through)

    def _over(self, node: Node, interface: str, address: Address | None) -> Iterable[Leg]:
        """Over an interface: to an address on it, or to whatever is at the other end."""
        vrf = self.known.vrfs.get((node[0], interface), node[1])
        # A VRF that sends over an interface of the main table puts a label or a VXLAN header
        # on the packet, and the devices on the way don't look at the address inside.
        if interface.lower().startswith("vxlan") or vrf == "default" != node[1]:
            return [Leg(interface, address, end="vpn")]
        node = node[0], vrf
        return (self._across(node, interface, address) if address
                else self._other_end(node, interface))

    def _across(self, node: Node, interface: str, address: Address) -> list[Leg]:
        """To the device that has an address, over an interface that it is reached by."""
        known, port = self.known, (node[0], interface)
        places = [place for place in known.places(address, port, known.networks.get(port, set()))
                  if place.node != node]
        if not places:
            return [self._nobody(port, address)]
        # Two sites can use the same addresses. If somebody else has this device's own address
        # on the interface, its network is one of those, and an address isn't enough.
        twice = not is_link_local(address) and any(
            len(known.owners[mine]) > 1 for mine in known.owned.get(port, ())
            if not is_link_local(mine))
        if twice or len({place.node for place in places}) > 1:
            near = known.near(port, places)
            near = [place for place in near if place.node[1] == node[1]] or near
            if not near:
                them = names(place.node[0] for place in places)
                return [Leg(interface, address, end="unsure", among=them)]
            places = near
        return [Leg(interface, address, to)
                for to in sorted({place.node for place in places}, key=in_order)]

    def _nobody(self, port: Port, address: Address) -> Leg:
        """No device has the address where this port leads. Is it on a port that is down, did a
        device have it at another moment, or could one have it?"""
        known, networks = self.known, self.known.networks.get(port, set())
        local = is_link_local(address)
        if down := [place for place in known.down.get(address, ())
                    if networks & known.would_be[place.port] or not networks and not local]:
            them = names(" ".join(place.port) for place in down)
            return Leg(port[1], address, end="down", among=them)
        had = self.other.places(address, port, networks) if self.other else []
        # Who has the address on another network may have it here after all. A link-local one is
        # on other links too, so that has to be the port that had it when it was here, or there
        # are no networks that say it is another link.
        could = self._could_have(port, address) | {
            place.node[0] for has in (known.owners, known.apart, known.down)
            for place in has.get(address, ())
            if not local or not networks or place.port in {one.port for one in had}
            or not (known.networks.get(place.port) or known.would_be.get(place.port))}
        gone = sorted({place.node for place in had if place.node[0] not in could}, key=in_order)
        for node in gone:
            if node[0] in known.unread or node[0] not in known.devices:
                return Leg(port[1], address, node)
        if gone:
            return Leg(port[1], address, end="gone", among=names(device for device, _ in gone))
        them = names(could - {port[0]}) or self._anyone(port)
        return Leg(port[1], address, end="unsure" if them else "out", among=them)

    def _anyone(self, port: Port) -> tuple[str, ...]:
        """The devices that said nothing and could be where a port leads: the ones that are seen
        there, or else all of them."""
        seen = set[str]().union(*self.known.seen(port))
        return names(self.silent & seen or self.silent)

    def _could_have(self, port: Port, address: Address) -> set[str]:
        """The devices at the other end that could have an address without saying so."""
        known, networks = self.known, self.known.networks.get(port, set())
        if is_link_local(address):
            here = {device for network in networks for device, _ in known.ports[network]}
            return here.union(*known.seen(port)) - known.lists
        return {other[0] for network in networks if holds(network, address)
                for other in known.ports[network]
                if not any(holds(network, theirs) for theirs in known.owned.get(other, ()))}

    def _other_end(self, node: Node, interface: str) -> list[Leg]:
        """To the one other device on a link between two. On a network with more, whoever answers
        for the address gets it."""
        port = node[0], interface
        them: dict[Node, bool] = {}
        for network in self.known.networks.get(port, ()):
            for other in self.known.ports[network] - {port}:
                there = other[0], self.known.vrfs.get(other, "default")
                them[there] = them.get(there, False) or BITS[network[0]] - network[2] in (1, 2)
        ends = [there for there, link in them.items() if link]
        if len(ends) == 1:
            return [Leg(interface, to=ends[0])]
        among = names(device for device, _ in them) or self._anyone(port)
        return [Leg(interface, end="unsure" if among else "out", among=among)]

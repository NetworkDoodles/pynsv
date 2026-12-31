"""A made-up network for ``pynsv gui --demo``: two edge routers, two spines and three leaves.

It is worked out here, from the links and what each device announces, so what the pages show
of it hangs together: the routes are the ones BGP would choose.
"""
from __future__ import annotations

import itertools
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .. import __version__
from ..inventory import Testbed
from ..models import MODELS
from ..models.bgp import BgpAddressFamily, BgpNeighbor, BgpNeighbors
from ..models.interfaces import Interface, Interfaces
from ..models.lldp import LldpNeighbor, LldpNeighbors
from ..models.routes import NextHop, Route, Routes
from ..snapshot import DeviceSnapshot, Snapshot
from .folder import BASELINE, FIREWALLS, SNAPSHOTS
from .jobs import Job

READ = ("interfaces", "bgp", "routes", "lldp")


@dataclass(frozen=True)
class _Box:
    number: int                         # of its loopback and its management address
    platform: str
    asn: int
    loopback: str
    ports: dict[str, str]               # to which device, on which port
    vlans: tuple[int, ...] = ()         # networks for servers
    upstream: str = ""                  # its address on the way out to the internet


_BOXES = {
    "edge1": _Box(1, "iosxe", 65000, "Loopback0", {
        "spine1": "GigabitEthernet0/0/1", "spine2": "GigabitEthernet0/0/2"},
        upstream="203.0.113.2"),
    "edge2": _Box(2, "iosxe", 65000, "Loopback0", {
        "spine1": "GigabitEthernet0/0/1", "spine2": "GigabitEthernet0/0/2"},
        upstream="198.51.100.2"),
    "spine1": _Box(11, "eos", 65010, "Loopback0", {
        "edge1": "Ethernet1", "edge2": "Ethernet2", "leaf1": "Ethernet3", "leaf2": "Ethernet4",
        "leaf3": "Ethernet5"}),
    "spine2": _Box(12, "eos", 65010, "Loopback0", {
        "edge1": "Ethernet1", "edge2": "Ethernet2", "leaf1": "Ethernet3", "leaf2": "Ethernet4",
        "leaf3": "Ethernet5"}),
    "leaf1": _Box(21, "eos", 65021, "Loopback0", {
        "spine1": "Ethernet49", "spine2": "Ethernet50"}, (10,)),
    "leaf2": _Box(22, "nxos", 65022, "loopback0", {
        "spine1": "Ethernet1/49", "spine2": "Ethernet1/50"}, (20, 21)),
    "leaf3": _Box(23, "junos", 65023, "lo0", {
        "spine1": "et-0/0/48", "spine2": "et-0/0/49"}, (30,)),
}
_LINKS = [(a, b) for a in _BOXES for b in _BOXES[a].ports if list(_BOXES).index(a)
          < list(_BOXES).index(b)]
_DISTANCE = {"iosxe": 20, "eos": 200, "nxos": 20, "junos": 170}     # of a BGP route
_SPEED = {"iosxe": 1000, "eos": 100000, "nxos": 100000, "junos": 100000}
_MTU = {"iosxe": 1500, "eos": 9214, "nxos": 9216, "junos": 9192}


@dataclass(frozen=True)
class State:
    """What is different from the way the network should be."""

    cut: frozenset[tuple[str, str]] = frozenset()       # links without light
    lost: frozenset[tuple[str, int]] = frozenset()      # VLAN interfaces that are gone
    errors: dict[str, int] = field(default_factory=dict)    # on the first port of a device


GOOD = State()
# leaf2 has been upgraded. One of its uplinks stays dark and a VLAN didn't come back.
BAD = State(frozenset({("spine2", "leaf2")}), frozenset({("leaf2", 21)}), {"edge1": 41})


def snapshot(state: State, at: datetime) -> Snapshot:
    ways, counts = _announce(state)
    return Snapshot(created=at.isoformat(timespec="seconds"), pynsv_version=__version__,
                    models={name: MODELS[name].schema_version for name in READ},
                    devices={name: _device(name, state, ways[name], counts) for name in _BOXES})


def fill(folder: Path, now: datetime | None = None) -> None:
    """A folder as it is some minutes after a change that didn't go well."""
    now = now or datetime.now(UTC)
    (folder / SNAPSHOTS).mkdir()
    (folder / "testbed.yaml").write_text("devices:\n" + "".join(
        f"  {name}:\n    host: 192.0.2.{box.number}\n    platform: {box.platform}\n"
        for name, box in _BOXES.items()), encoding="utf-8")
    (folder / "checks.yaml").write_text(CHECKS, encoding="utf-8")
    (folder / FIREWALLS).mkdir()
    (folder / FIREWALLS / "fw1.cfg").write_text(FIREWALL, encoding="utf-8")
    (folder / FIREWALLS / "fw1.proposed.cfg").write_text(
        FIREWALL.replace(PROPOSED[0], PROPOSED[1]), encoding="utf-8")
    snapshot(GOOD, now - timedelta(days=1)).save(folder / BASELINE)
    after = now - timedelta(minutes=12)
    snapshot(BAD, after).save(
        folder / SNAPSHOTS / f"{after.astimezone():%Y-%m-%d-%H%M%S}.json")


class Reader:
    """Stands in for the devices. The first time all is well again, then it isn't, and so on."""

    def __init__(self, pause: float = 0.45):
        self.pause = pause
        self._states: Iterator[State] = itertools.cycle((GOOD, BAD))

    def __call__(self, testbed: Testbed, job: Job) -> Snapshot:
        whole = snapshot(next(self._states), datetime.now(UTC))
        wanted = {name: entry for name, entry in whole.devices.items() if name in testbed.devices}
        for name, entry in wanted.items():
            job.reading(name)
            time.sleep(self.pause)
            job.done(name, entry)
        return whole.model_copy(update={"devices": wanted})


CHECKS = """\
checks:
  - name: Every BGP session is up
    bgp:
      every: {state: established}

  - name: Ports that are switched on have a link
    interfaces:
      where: {admin_up: true}
      every: {oper_up: true}

  - name: Next to no errors on the edge routers
    devices: edge*
    interfaces:
      every: {in_errors: {at_most: 10}, out_errors: {at_most: 10}}

  - name: The edge routers reach every server network
    devices: edge*
    paths:
      10.0.10.5: {arrives: leaf1}
      10.0.20.5: {arrives: leaf2}
      10.0.21.5: {arrives: leaf2}
      10.0.30.5: {arrives: leaf3}

  - name: Each leaf has two ways to the internet
    devices: leaf*
    paths:
      9.9.9.9: {leaves: edge*, ways: {at_least: 2}}

  - name: Traffic between the leaves stays off the edge routers
    devices: leaf*
    paths:
      10.0.10.5: {over: {not: edge*}}
      10.0.30.5: {over: {not: edge*}}
"""


# The firewall in front of the servers. The proposal is meant to let the web server make its
# backup, and lets everything in the DMZ do that.
FIREWALL = """\
hostname fw1
!
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.10 255.255.255.0
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.20.254 255.255.255.0
!
interface GigabitEthernet0/2
 nameif dmz
 security-level 50
 ip address 10.0.5.1 255.255.255.0
!
object network WEB
 host 10.0.5.10
object network WEB_PUBLIC
 host 203.0.113.20
object network BACKUP
 host 10.0.20.30
object-group network INTERNAL
 network-object 10.0.0.0 255.0.0.0
object-group service WEB_PORTS tcp
 port-object eq www
 port-object eq https
!
access-list OUTSIDE_IN extended permit tcp any object WEB object-group WEB_PORTS
access-list OUTSIDE_IN extended deny ip any any
access-list DMZ_IN extended deny ip any object-group INTERNAL
access-list DMZ_IN extended permit tcp object WEB object BACKUP eq 445
access-list DMZ_IN extended permit tcp any any object-group WEB_PORTS
access-list DMZ_IN extended permit tcp any any eq https
!
object network WEB
 nat (dmz,outside) static WEB_PUBLIC
!
access-group OUTSIDE_IN in interface outside
access-group DMZ_IN in interface dmz
route outside 0.0.0.0 0.0.0.0 203.0.113.1 1
"""
PROPOSED = ("access-list DMZ_IN extended deny ip any object-group INTERNAL\n",
            "access-list DMZ_IN extended permit tcp any object BACKUP\n"
            "access-list DMZ_IN extended deny ip any object-group INTERNAL\n")


# Working it out


def _up(state: State, a: str, b: str) -> bool:
    return (a, b) not in state.cut and (b, a) not in state.cut


def _own(name: str, state: State) -> list[str]:
    """What a device announces."""
    box = _BOXES[name]
    return [f"10.0.255.{box.number}/32",
            *(f"10.0.{vlan}.0/24" for vlan in box.vlans if (name, vlan) not in state.lost),
            *(["0.0.0.0/0"] if box.upstream else [])]


_Ways = dict[str, dict[str, list[str]]]     # by device and prefix: through which neighbours


def _announce(state: State) -> tuple[_Ways, dict[tuple[str, str], int]]:
    """The routes every device has from BGP, and how many each has from each neighbour. The
    shortest list of networks wins, and one of its own in it is a loop."""
    best: dict[str, dict[str, tuple[int, ...]]] = {
        name: dict.fromkeys(_own(name, state), ()) for name in _BOXES}
    ways: _Ways = {name: {} for name in _BOXES}
    counts: dict[tuple[str, str], int] = {}
    for _ in _BOXES:
        heard = {name: dict(paths) for name, paths in best.items()}
        for name, box in _BOXES.items():
            offers: dict[str, dict[str, tuple[int, ...]]] = {}
            for other in box.ports:
                if not _up(state, name, other):
                    continue
                sent = {prefix: (_BOXES[other].asn, *path) for prefix, path in heard[other].items()
                        if box.asn not in path}
                counts[name, other] = len(sent)
                for prefix, path in sent.items():
                    offers.setdefault(prefix, {})[other] = path
            own = _own(name, state)
            chosen = {prefix: min(paths.values(), key=len) for prefix, paths in offers.items()
                      if prefix not in own}
            best[name] = dict.fromkeys(own, ()) | chosen
            ways[name] = {prefix: [other for other, path in offers[prefix].items()
                                   if len(path) == len(chosen[prefix])] for prefix in chosen}
    return ways, counts


def _mac(name: str, number: int) -> str:
    return f"00:00:5e:00:53:{_BOXES[name].number * 9 + number:02x}"


def _device(name: str, state: State, ways: dict[str, list[str]],
            counts: dict[tuple[str, str], int]) -> DeviceSnapshot:
    box = _BOXES[name]
    ports: dict[str, Interface] = {}
    routes: dict[str, Route] = {}
    seen: dict[str, LldpNeighbor] = {}
    sessions: dict[str, BgpNeighbor] = {}
    next_hop: dict[str, NextHop] = {}

    def route(prefix: str, protocol: str, hops: list[NextHop], preference: int = 0) -> None:
        routes[f"default|{prefix}"] = Route.model_validate({
            "prefix": prefix, "protocol": protocol, "next_hops": hops, "metric": 0,
            "preference": None if protocol == "connected" and box.platform == "eos"
            else preference})

    def port(called: str, address: str, network: str, up: bool = True, **more: object) -> str:
        """An interface with an address. On Junos the address is on a unit of it."""
        unit = f"{called}.0" if box.platform == "junos" and "." not in called else called
        about = {"name": called, "admin_up": True, "oper_up": up, **more}
        if unit != called:
            ports[called] = Interface.model_validate(about)
            about = {"name": unit, "admin_up": True, "oper_up": up}
        ports[unit] = Interface.model_validate({**about, "ipv4": [address], "ipv6": []})
        if up:
            route(network, "connected", [NextHop(interface=unit)])
            host = f"{address.partition('/')[0]}/32"
            if box.platform != "eos" and host != network:
                route(host, "local", [NextHop(interface=unit)])
        return unit

    loop = f"10.0.255.{box.number}/32"
    port(box.loopback, loop, loop, description="router ID")
    if box.upstream:
        network = f"{box.upstream.rpartition('.')[0]}.0/30"
        port("GigabitEthernet0/0/0", f"{box.upstream}/30", network, description="to the internet",
             speed_mbps=1000, mtu=1500, mac_address=_mac(name, 0), in_errors=0, out_errors=0)
        route("0.0.0.0/0", "static",
              [NextHop(address=f"{box.upstream.rpartition('.')[0]}.1")], 1)
    for number, (other, called) in enumerate(box.ports.items(), 1):
        link = _LINKS.index((name, other) if (name, other) in _LINKS else (other, name)) * 2
        mine, its = (link, link + 1) if (name, other) in _LINKS else (link + 1, link)
        up, far = _up(state, name, other), _BOXES[other]
        unit = port(called, f"10.0.254.{mine}/31", f"10.0.254.{link}/31", up,
                    description=f"to {other} {far.ports[name]}", speed_mbps=_SPEED[box.platform],
                    mtu=_MTU[box.platform], mac_address=_mac(name, number),
                    in_errors=state.errors.get(name, 0) if number == 1 else 0, out_errors=0)
        address = f"10.0.254.{its}"
        sessions[f"default|{address}"] = BgpNeighbor(
            address=address, remote_as=far.asn, state="established" if up else "idle",
            address_families={"ipv4": BgpAddressFamily(prefixes_received=counts.get((name, other)))
                              })
        if up:
            next_hop[other] = NextHop(address=address,
                                      interface=None if box.platform == "iosxe" else unit)
            chassis = _mac(other, 0)
            seen[f"{called}|{chassis}"] = LldpNeighbor(
                local_interface=called, remote_system_name=f"{other}.demo.example",
                remote_port_id=far.ports[name].replace("GigabitEthernet", "Gi"),
                remote_port_description=f"to {name} {called}", remote_chassis_id=chassis,
                management_address=f"192.0.2.{far.number}")
    for vlan in box.vlans:
        if (name, vlan) not in state.lost:
            port(f"irb.{vlan}" if box.platform == "junos" else f"Vlan{vlan}", f"10.0.{vlan}.1/24",
                 f"10.0.{vlan}.0/24", description=f"servers {vlan}", mtu=_MTU[box.platform])
    for prefix, through in ways.items():
        hops = sorted((next_hop[other] for other in through), key=lambda hop: hop.address or "")
        route(prefix, "bgp", hops, _DISTANCE[box.platform])
    return DeviceSnapshot(platform=box.platform, features={
        model.feature: model.model_dump(mode="json") for model in (
            Interfaces(interfaces=ports), BgpNeighbors(neighbors=sessions),
            Routes(routes=dict(sorted(routes.items()))), LldpNeighbors(neighbors=seen))})

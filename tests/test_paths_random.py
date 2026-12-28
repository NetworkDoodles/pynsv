"""Every address in made-up networks, followed by a slow walker that shares no code with pynsv.

The networks are small enough to try each address there is from each device, before and after a
random change. What ``trace``, ``compare`` and ``faults`` say has to be what the walker finds.
"""
from __future__ import annotations

import random
from ipaddress import IPv6Address, ip_address, ip_network
from typing import Any, get_args

import pytest

from pynsv.paths import Known, Network, compare, faults, trace
from pynsv.paths.changes import HERE, Kind
from pynsv.paths.network import End, address_of, show
from pynsv.snapshot import DeviceSnapshot, Snapshot

BASE = {4: ip_address("10.0.0.0"), 6: ip_address("2001:db8::")}
SIZE = 128                          # addresses in the made-up world
OUTSIDE = {4: "11.0.0.1", 6: "2001:db9::1"}


def address(version: int, number: int | str) -> str:
    return number if isinstance(number, str) else str(BASE[version] + number)


def prefix(version: int, number: int, size: int) -> str:
    """A prefix of ``size`` addresses. 0 is the default route."""
    if not size:
        return "0.0.0.0/0" if version == 4 else "::/0"
    length = (32 if version == 4 else 128) - size.bit_length() + 1
    return str(ip_network(f"{address(version, number)}/{length}", strict=False))


def usual(mac: str) -> str:
    """The IPv6 link-local address that a port makes from its MAC address."""
    a, b, c, d, e, f = (int(part, 16) for part in mac.split(":"))
    return str(IPv6Address(f"fe80::{a << 8 ^ 0x200 | b:x}:{c << 8 | 0xff:x}:"
                           f"{0xfe00 | d:x}:{e << 8 | f:x}"))


def local(at: Any) -> bool:
    return at.version == 6 and at.is_link_local


def made_up(rng: random.Random, version: int) -> dict[str, Any]:
    """Devices with some networks between them and routes that needn't make any sense. Some don't
    say which link-local addresses they have."""
    names = [f"r{n}" for n in range(1, rng.randint(3, 6))]
    vrfs = ["default", "RED"] if rng.random() < 0.4 else ["default"]
    world: dict[str, Any] = {name: {"ports": {}, "routes": {}, "lldp": {}, "members": [],
                                    "tells": rng.random() < 0.7} for name in names}
    sizes = rng.choices((2, 4, 8, 16), k=rng.randint(1, 5))
    # Some links have no network of their own, and lead to whoever has the address.
    lans = [(rng.randrange(0, 64) // size * size, size) if rng.random() < 0.85 else None
            for size in sizes]
    for n, lan in enumerate(lans):
        members = rng.sample(names, rng.randint(1, len(names)))
        # A cable has another port number at each end.
        cable = {name: f"Ethernet{(n + names.index(name)) % len(lans)}" for name in members}
        for name in members:
            start, size = lan or (0, 1)
            hosts = range(start, start + size) if size <= 2 or version == 6 else range(
                start + 1, start + size - 1)
            port, mac = cable[name], f"02:00:5e:00:{names.index(name):02x}:{n:02x}"
            if rng.random() < 0.2:
                world[name]["members"].append(port)
                port = port.replace("Ethernet", "Vlan")
            elif rng.random() < 0.2:
                port += ".10"
            by_hand = rng.random() < (0.8 if world[name]["tells"] else 0.2)
            link = f"fe80::{rng.randint(1, 3)}" if by_hand else usual(mac)
            world[name]["ports"][port] = {
                "vrf": rng.choice(vrfs), "lan": lan, "at": rng.choice(hosts), "mac": mac,
                "link": link if version == 6 else None, "up": rng.random() < 0.85,
                "listed": rng.random() < 0.9, "local": rng.random() < 0.6}
        for one in members:
            for other in members:
                if one != other and rng.random() < 0.4:
                    world[one]["lldp"][cable[one], other + rng.choice(("", ".lab.example"))] = (
                        rng.choice((cable[other], None)))
    for n, name in enumerate(names):
        world[name]["ports"]["Loopback0"] = {
            "vrf": rng.choice(vrfs), "lan": (64 + rng.choice((n, n, n, 0)), 1), "at": None,
            "mac": None, "link": None, "up": True, "listed": rng.random() < 0.9,
            "local": rng.random() < 0.3}
    for name in names:
        for _ in range(rng.randint(0, 7)):
            add_route(rng, world, name, vrfs)
    return world


def add_route(rng: random.Random, world: dict[str, Any], name: str, vrfs: list[str]) -> None:
    size = rng.choice((0, 0, 1, 1, 1, 2, 4, 8, 16, 32, 64, 128))
    start = rng.randrange(0, SIZE - 32) // size * size if size else 0
    if size == 1 and rng.random() < 0.7:
        start = 64 + rng.randrange(0, 6)
    every = [port for device in world.values() for port in device["ports"].values()]
    known = [port["lan"][0] if port["at"] is None else port["at"] for port in every
             if port["lan"]]
    links = [port["link"] for port in every if port["link"]]
    ports = [port for port in world[name]["ports"] if port != "Loopback0"]
    hops = []
    for _ in range(rng.choice((1, 1, 1, 2, 2, 3))):
        kind = rng.random()
        at = rng.choice(known) if rng.random() < 0.9 else rng.randrange(0, SIZE)
        port = rng.choice(ports) if ports else None
        if kind < 0.45 and port and world[name]["ports"][port]["up"]:
            hops.append((rng.choice([*links, "fe80::9"]) if links and rng.random() < 0.6 else at,
                         port))
        elif kind < 0.55 and port and world[name]["ports"][port]["up"]:
            hops.append((None, port))
        elif kind < 0.6:
            hops.append((None, "Null0"))
        elif kind < 0.62:
            hops.append((None, None))
        else:
            hops.append((at, None))
    if rng.random() < 0.04:
        hops = []
    protocol = rng.choice(("ospf", "bgp", "static"))
    world[name]["routes"][rng.choice(vrfs), start, size] = protocol, hops


def changed(rng: random.Random, world: dict[str, Any]) -> dict[str, Any]:
    """The same world after something happened to it."""
    after = {name: {**device, "ports": dict(device["ports"]), "routes": dict(device["routes"])}
             for name, device in world.items()}
    vrfs = sorted({port["vrf"] for device in world.values() for port in device["ports"].values()})
    for _ in range(rng.randint(0, 3)):
        name, what = rng.choice(list(after)), rng.random()
        device = after[name]
        port = rng.choice(list(device["ports"]))
        if what < 0.4:
            device["ports"][port] = {**device["ports"][port], "up": not device["ports"][port]["up"]}
        elif what < 0.5 and port != "Loopback0" and device["ports"][port]["lan"]:
            start, size = device["ports"][port]["lan"]
            device["ports"][port] = {**device["ports"][port], "at": start + size // 2}
        elif what < 0.6 and device["routes"]:
            del device["routes"][rng.choice(list(device["routes"]))]
        elif what < 0.95:
            add_route(rng, after, name, vrfs)
        elif len(after) > 2:
            del after[name]
    return after


def snapshot(world: dict[str, Any], version: int, unread: str = "", silent: str = "") -> Snapshot:
    devices = {}
    for name, device in world.items():
        rows: list[dict[str, Any]] = []
        ports = {port: {"name": port, "admin_up": True, "oper_up": True, "mac_address": None,
                        "ipv4": [], "ipv6": [] if device["tells"] else None}
                 for port in device["members"]}
        for port, has in device["ports"].items():
            start, size = has["lan"] or (0, 0)
            mine = address(version, start if has["at"] is None else has["at"])
            its = {4: [], 6: [f"{has['link']}/64"] if has["link"] else []}
            if has["lan"]:
                its[version].append(f"{mine}/{prefix(version, start, size).partition('/')[2]}")
            if has["listed"]:
                ports[port] = {"name": port, "admin_up": True, "oper_up": has["up"],
                               "mac_address": has["mac"], "ipv4": its[4],
                               "ipv6": its[6] if device["tells"] else None}
            if has["up"] and has["lan"]:
                here = [{"address": None, "interface": port}]
                rows.append({"vrf": has["vrf"], "prefix": prefix(version, start, size),
                             "protocol": "connected", "next_hops": here})
                if has["local"] and size > 1:
                    rows.append({"vrf": has["vrf"], "prefix": prefix(version, has["at"], 1),
                                 "protocol": "local", "next_hops": here})
        for (vrf, start, size), (protocol, hops) in device["routes"].items():
            rows.append({"vrf": vrf, "prefix": prefix(version, start, size), "protocol": protocol,
                         "next_hops": [{"address": None if at is None else address(version, at),
                                        "interface": port} for at, port in hops]})
        # As in a routing table: one route for a prefix, and the device's own come first.
        best: dict[str, Any] = {}
        for row in rows:
            best.setdefault(f"{row['vrf']}|{row['prefix']}", row)
        seen = {f"{port}|{there}": {"local_interface": port, "remote_system_name": there,
                                    "remote_port_id": its}
                for (port, there), its in device["lldp"].items()}
        features = {"routes": {"routes": best}, "interfaces": {"interfaces": ports},
                    "lldp": {"neighbors": seen}}
        devices[name] = DeviceSnapshot(platform="eos", features=features)
        if name == unread:
            del features["routes"]
            devices[name].errors["routes"] = "it timed out"
        if name == silent:
            features.clear()
            devices[name].errors["connect"] = "it timed out"
    return Snapshot(devices=devices)


def rows_of(entry: DeviceSnapshot, feature: str, table: str) -> dict[str, Any]:
    return entry.features[feature][table] if feature in entry.features else {}


class Walker:
    """The rules once more, as plainly as they can be written and with no regard for time."""

    def __init__(self, snapshot: Snapshot, other: Snapshot | None = None):
        self.devices = snapshot.devices
        self.tables: dict[tuple[str, str], list[tuple[Any, dict[str, Any]]]] = {}
        self.vrf_of: dict[tuple[str, str], str] = {}
        self.nets: dict[tuple[str, str], set[Any]] = {}
        for name, entry in self.devices.items():
            if "routes" not in entry.features:
                continue
            self.tables[name, "default"] = []
            for row in entry.features["routes"]["routes"].values():
                self.tables.setdefault((name, row["vrf"]), []).append(
                    (ip_network(row["prefix"]), row))
                if row["protocol"] in ("connected", "local"):
                    for hop in row["next_hops"]:
                        self.vrf_of[name, hop["interface"]] = row["vrf"]
                        if row["protocol"] == "connected":
                            self.nets.setdefault((name, hop["interface"]), set()).add(
                                ip_network(row["prefix"]))
        self.has: set[tuple[Any, str, str, str]] = set()     # address, device, VRF, port
        self.down: set[tuple[Any, str, str]] = set()
        self.apart: set[tuple[Any, str, str]] = set()
        self.would: dict[tuple[str, str], set[Any]] = {}
        for name, entry in self.devices.items():
            for port, row in rows_of(entry, "interfaces", "interfaces").items():
                self.addresses(name, port, row)
            for (device, vrf), routes in self.tables.items():
                for net, row in routes:
                    if device == name and net.num_addresses == 1 and row["next_hops"]:
                        for hop in row["next_hops"]:
                            if row["protocol"] == "local" or (row["protocol"] == "connected" and
                                                              hop["interface"] == "Loopback0"):
                                self.has.add((net[0], name, vrf, hop["interface"]))
        self.other = Walker(other) if other else None
        every = [self.devices, other.devices] if other else [self.devices]
        self.silent = {name for one in every for name in one} - {
            name for one in every for name, entry in one.items() if entry.features}

    def addresses(self, name: str, port: str, row: dict[str, Any]) -> None:
        texts = [*row["ipv4"], *(row["ipv6"] or ())]
        nets = {ip_network(text, strict=False) for text in texts} - {ip_network("fe80::/64")}
        if not row["oper_up"]:
            self.would[name, port] = nets
        elif (name, "default") not in self.tables and nets:
            self.nets[name, port] = nets
        if row["ipv6"] is None and row["mac_address"]:
            texts.append(usual(row["mac_address"]))
        for at in (ip_address(text.partition("/")[0]) for text in texts):
            if (row["oper_up"] and local(at)) or any(
                    at in net for net in self.nets.get((name, port), ())):
                self.has.add((at, name, self.vrf_of.get((name, port), "default"), port))
            else:
                (self.apart if row["oper_up"] else self.down).add((at, name, port))

    def best(self, node: tuple[str, str], at: Any) -> tuple[Any, dict[str, Any]] | None:
        fits = [(net, row) for net, row in self.tables.get(node, ())
                if net.version == at.version and at in net]
        return max(fits, key=lambda fit: fit[0].prefixlen, default=None)

    def steps(self, node: tuple[str, str], at: Any) -> list[tuple[Any, ...]]:
        """(port, next hop, device and VRF) or (port, next hop, how it ends, who)"""
        if any(has[0] == at and has[1:3] == node for has in self.has):
            return [("", None, "own", ())]
        if (node[0], "default") not in self.tables:
            return [("", None, "unread", ())]
        found = self.best(node, at)
        if not found:
            return [("", None, "none", ())]
        steps = []
        known = ["down", "gone"]
        if self.other and any(has[0] == at for has in self.other.has):
            known.append("unsure")
        for step in self.by(node, found[1], []):
            if step[2] == "lan":
                there = self.across(node, step[0], at)
                steps += [one for one in there if len(one) == 3 or one[2] in known] or [step]
            else:
                steps.append(step)
        return list(dict.fromkeys(steps))

    def by(self, node: tuple[str, str], row: dict[str, Any],
           before: list[Any]) -> list[tuple[Any, ...]]:
        if not row["next_hops"]:
            return [("", None, "dropped", ())]
        steps: list[tuple[Any, ...]] = []
        itself = any(hop["address"] and ip_network(row["prefix"]) == ip_network(hop["address"])
                     for hop in row["next_hops"])
        for hop in row["next_hops"]:
            port, to = hop["interface"], hop["address"] and ip_address(hop["address"])
            if port == "Null0":
                steps.append(("", None, "dropped", ()))
            elif row["protocol"] in ("connected", "local") or itself:
                steps.append((port or "", None, "lan", ()))
            elif port:
                steps += self.over(node, port, to)
            elif not to:
                steps.append(("", None, "vpn", ()))
            else:
                steps += self.look_again(node, to, [*before, row])
        return steps

    def look_again(self, node: tuple[str, str], to: Any, before: list[Any]) -> list[Any]:
        found = self.best(node, to)
        if found and (found[1]["protocol"] in ("connected", "local")
                      or any(hop["address"] and ip_network(hop["address"]) == found[0]
                             for hop in found[1]["next_hops"])):
            return [step for hop in found[1]["next_hops"]
                    for step in self.over(node, hop["interface"] or "", to)]
        main = self.best((node[0], "default"), to) if node[1] != "default" else None
        if main and (not found or main[0].prefixlen > found[0].prefixlen):
            return [("", to, "vpn", ())]
        if not found or any(self.same(found[1], row) for row in before):
            return [("", to, "unresolved", ())]
        return self.by(node, found[1], before)

    @staticmethod
    def same(one: dict[str, Any], other: dict[str, Any]) -> bool:
        return (one["protocol"], one["next_hops"]) == (other["protocol"], other["next_hops"])

    def over(self, node: tuple[str, str], port: str, to: Any) -> list[tuple[Any, ...]]:
        vrf = self.vrf_of.get((node[0], port), node[1])
        if vrf == "default" and node[1] != "default":
            return [(port, to, "vpn", ())]
        if to:
            return self.across((node[0], vrf), port, to)
        mine = self.nets.get((node[0], port), set())
        others = {(name, other): nets & mine for (name, other), nets in self.nets.items()
                  if nets & mine and (name, other) != (node[0], port)}
        ends = {(name, self.vrf_of.get((name, other), "default"))
                for (name, other), nets in others.items()
                if any(net.num_addresses in (2, 4) for net in nets)}
        if len(ends) == 1:
            return [(port, None, *ends)]
        could = {name for name, _ in others} or self.anyone(node[0], port)
        return [(port, None, "unsure" if could else "out", tuple(sorted(could)))]

    def across(self, node: tuple[str, str], port: str, to: Any) -> list[tuple[Any, ...]]:
        there = [has for has in self.where(to, node[0], port, self.nets.get((node[0], port), set()))
                 if has[1:3] != node]
        if not there:
            return [self.nobody(node, port, to)]
        shared = not local(to) and any(
            sum(has[0] == own[0] for has in self.has) > 1 for own in self.has
            if own[1::2] == (node[0], port) and not local(own[0]))
        if shared or len({has[1:3] for has in there}) > 1:
            near = self.near(there, node[0], port)
            near = [has for has in near if has[2] == node[1]] or near
            if not near:
                return [(port, to, "unsure", tuple(sorted({has[1] for has in there})))]
            there = near
        return [(port, to, has) for has in sorted({has[1:3] for has in there})]

    def where(self, to: Any, name: str, port: str, mine: set[Any]) -> list[Any]:
        """Who has an address at the other end of a port that is on these networks."""
        there = [has for has in self.has if has[0] == to]
        return ([has for has in there if self.nets.get(has[1::2], set()) & mine]
                or self.near(there, name, port)
                or (there if (":5eff:fe00:" in str(to) if local(to) else not mine) else []))

    def near(self, there: list[Any], name: str, port: str) -> list[Any]:
        """Those that LLDP sees on the port, or else on the ports of the VLAN."""
        for seen in self.sees(name, port):
            if near := [has for has in there if has[1] in seen]:
                return near
        return []

    def nobody(self, node: tuple[str, str], port: str, to: Any) -> tuple[Any, ...]:
        mine = self.nets.get((node[0], port), set())
        down = {f"{name} {its}" for at, name, its in self.down if at == to
                and (self.would[name, its] & mine or not mine and not local(to))}
        if down:
            return port, to, "down", tuple(sorted(down))
        had = self.other.where(to, node[0], port, mine) if self.other else []
        there = {its: nets & mine for its, nets in self.nets.items() if nets & mine}
        have = {has[1::2] for has in self.has if has[0] == to} | {
            (name, its) for at, name, its in self.down | self.apart if at == to}
        if local(to):
            could = {name for name, _ in there}.union(*self.sees(node[0], port)) - {
                name for name, entry in self.devices.items() for row in
                rows_of(entry, "interfaces", "interfaces").values() if row["ipv6"] is not None}
            could |= {its[0] for its in have if its in {has[1::2] for has in had}
                      or not mine or not (self.nets.get(its) or self.would.get(its))}
        else:
            could = {name for name, _ in have} | {
                its[0] for its, nets in there.items() for net in nets if to in net
                and not any(has[0] in net and has[1::2] == its for has in self.has)}
        gone = sorted({has[1:3] for has in had if has[1] not in could})
        for one in gone:
            if (one[0], "default") not in self.tables:
                return port, to, one
        if gone:
            return port, to, "gone", tuple(dict.fromkeys(one[0] for one in gone))
        could = could - {node[0]} or self.anyone(node[0], port)
        return port, to, "unsure" if could else "out", tuple(sorted(could))

    def anyone(self, name: str, port: str) -> set[str]:
        """A device that gave no answer can have any address."""
        return {it for some in self.sees(name, port) for it in some} & self.silent or self.silent

    def sees(self, name: str, port: str) -> list[set[str]]:
        """Who is at the other end of a port, the surest first."""
        if name not in self.devices:
            return []
        found = [self.on(name, port.partition(".")[0])]
        if port.startswith("Vlan"):
            members = {its.partition(".")[0] for its, row in
                       rows_of(self.devices[name], "interfaces", "interfaces").items()
                       if not row["ipv4"] and not row["ipv6"]} - {
                its.partition(".")[0] for device, its in self.nets if device == name}
            found.append({other for its in members for other in self.on(name, its)})
        return found

    def on(self, name: str, port: str) -> set[str]:
        """Only one of the two has to say so."""
        found = set()
        for device, entry in self.devices.items():
            for row in rows_of(entry, "lldp", "neighbors").values():
                there = row["remote_system_name"].partition(".")[0]
                if device == name and row["local_interface"] == port:
                    found.add(there)
                if there == name and row["remote_port_id"] == port:
                    found.add(device)
        return found & self.devices.keys()

    def fate(self, start: tuple[str, str], at: Any) -> tuple[set[Any], int, Any]:
        """Where it ends, in how many ways, and the way itself."""
        steps, todo = {}, [start]
        while todo:
            node = todo.pop()
            if node not in steps:
                steps[node] = self.steps(node, at)
                todo += [step[2] for step in steps[node] if len(step) == 3]
        after = {node: self.after(node, steps) for node in steps}
        round_ = {node for node in steps if node in after[node]}
        ends: set[Any] = {(end, node, port, to, who) for node, some in steps.items()
                          for port, to, end, who in (step for step in some if len(step) == 4)}
        for node in round_:
            loop = sorted(other for other in after[node] if node in after[other])
            ends.add(("loop", loop[0], "", None, tuple(name for name, _ in loop)))
        ways = 0 if round_ else self.count(start, steps)
        way = frozenset((node, step[0], step[2] if len(step) == 3 else (
            *step[1:3], step[3] if step[2] == "unsure" else ()))
                        for node, some in steps.items() for step in some)
        return ends, ways, way

    @staticmethod
    def after(node: tuple[str, str], steps: dict[Any, Any]) -> set[Any]:
        found: set[Any] = set()
        while more := {step[2] for one in found | {node} for step in steps[one]
                       if len(step) == 3} - found:
            found |= more
        return found

    def count(self, node: tuple[str, str], steps: dict[Any, Any]) -> int:
        return sum(self.count(step[2], steps) if len(step) == 3 else 1 for step in steps[node])


def written(end: Any) -> tuple[Any, ...]:
    """One of pynsv's ends, the way the walker writes them."""
    at = ip_address(show(end.address)) if end.address else None
    return end.kind, end.node, end.interface, at, end.among


GOOD, OPEN = {"own", "lan", "out", "vpn"}, {"unsure", "unread"}


def happened(was: Any, now: Any) -> tuple[Any, ...] | None:
    """What a change did to one path, from what the walker found: kind, ends, ways, partly."""
    if was[2] == now[2]:
        return None

    def split(ends: set[Any]) -> tuple[set[Any], set[Any], set[Any]]:
        good = {("lan", HERE, "", None, ()) if end[0] == "lan" else end
                for end in ends if end[0] in GOOD}
        return good, {e for e in ends if e[0] not in GOOD | OPEN}, {e for e in ends if e[0] in OPEN}

    (good_was, bad_was, open_was), (good, bad, open_) = split(was[0]), split(now[0])
    if bad and (not bad_was or good_was and not good):
        return "lost", bad, None, bool(good)
    if open_was != open_:
        return "unknown", open_was ^ open_, None, False
    if bad_was and good and (not bad or not good_was):
        return "found", good, None, bool(bad)
    if bad != bad_was:
        return "still", bad, None, bool(good)
    if not good:
        return None
    less = not good - good_was and now[1] < was[1]
    more = not good_was - good and now[1] > was[1]
    if less or more:
        return "fewer" if less else "more", set(), (was[1], now[1]), False
    return ("other", set(), None, False) if good == good_was else ("elsewhere", good, None, False)


def itself(ends: set[Any], at: Any) -> set[Any]:
    """That the address of the packet is down or gone is the same from everywhere."""
    return {(kind, HERE, "", None, who) if to == at and kind in ("down", "gone")
            else (kind, node, port, to, who) for kind, node, port, to, who in ends}


def seen_from(start: Any, ends: set[Any]) -> set[Any]:
    return {(kind, HERE if node == start and kind in ("none", "dropped", "lan", "out", "vpn")
             else node, *rest) for kind, node, *rest in ends}


def not_for_hosts(*walkers: Walker) -> set[Any]:
    """The first and last address of a network, unless a device has it."""
    nets = {net for walker in walkers for some in walker.nets.values() for net in some
            if net.version == 4 and net.num_addresses > 2}
    return {at for net in nets for at in (net[0], net[-1])} - {
        has[0] for walker in walkers for has in walker.has | walker.down}


def everywhere(version: int) -> list[Any]:
    return [ip_address(address(version, n)) for n in range(SIZE)] + [ip_address(OUTSIDE[version])]


def both(seed: int) -> tuple[int, Snapshot, Snapshot]:
    rng = random.Random(seed)
    version = rng.choice((4, 4, 6))
    before = made_up(rng, version)
    after = changed(rng, before)
    unread = rng.choice(list(after)) if rng.random() < 0.1 else ""
    silent = rng.choice(list(before)) if rng.random() < 0.15 and not unread else ""
    return version, snapshot(before, version, silent=silent if rng.random() < 0.7 else ""), (
        snapshot(after, version, unread, silent))


def check_trace(seed: int) -> None:
    version, _, taken = both(seed)
    network, walker = Network(Known(taken)), Walker(taken)
    for node in network.known.tables:
        for at in everywhere(version):
            found = trace(network, node, address_of(str(at)))
            ends, ways, _ = walker.fate(node, at)
            assert ({written(end) for end in found.fate.ends}, found.fate.ways) == (ends, ways), (
                f"seed {seed}: {at} from {node}")


def region(order: list[Any], at: Any) -> Any:
    return max((net for net in order if net.version == at.version and at in net),
               key=lambda net: net.prefixlen, default=None)


def check_compare(seed: int) -> None:
    version, before, after = both(seed)
    found = compare(Known(before, "before"), Known(after, "after"))
    walkers = Walker(before, after), Walker(after, before)
    said = {(show(prefix), node): group.said for group in found.groups
            for prefix, nodes in group.paths.items() for node in nodes}
    order = [ip_network(show(prefix)) for prefix in found.destinations.order]
    every = {show(prefix) for prefix, _ in found.destinations}
    unused, tried = not_for_hosts(*walkers), set()
    for at in everywhere(version):
        prefix = region(order, at)
        if at in unused or prefix is None:
            assert str(prefix) not in every or at not in unused
            continue
        assert str(prefix) in every, f"seed {seed}: {at} is in no destination"
        tried.add(str(prefix))
        expected = {node: happened(*(walker.fate(node, at) for walker in walkers))
                    for node in found.starts if not any(
                        has[0] == at and has[1:3] == node for one in walkers for has in one.has)}
        for node in found.starts:
            kind, ends, *rest = expected.get(node) or (None, set())
            got = said.get((str(prefix), node))
            if kind is None:
                assert got is None, f"seed {seed}: {at} from {node}"
                continue
            assert got is not None, f"seed {seed}: {at} from {node}: {kind}, {ends}"
            if list(expected.values()).count(expected[node]) == 1:
                ends = seen_from(node, ends)
            assert (got.kind, {written(end) for end in got.ends}, got.ways, got.partly) == (
                kind, itself(ends, at), *rest), f"seed {seed}: {at} from {node}"
    # Nothing is said of a destination that has no address.
    assert {prefix for prefix, _ in said} <= tried, f"seed {seed}"
    for prefix in {prefix for group in found.groups for prefix in group.paths}:
        example = ip_address(show(found.destinations.address_in(prefix)))
        assert region(order, example) == ip_network(show(prefix)), f"seed {seed}"


def check_faults(seed: int) -> None:
    version, _, taken = both(seed)
    known, walker = Known(taken), Walker(taken)
    _, every, found = faults(known)
    said: dict[tuple[str, Any], set[Any]] = {}
    for end, paths in found.items():
        for prefix, nodes in paths.items():
            for node in nodes:
                said.setdefault((show(prefix), node), set()).add(written(end))
    order = [ip_network(show(prefix)) for prefix in every.order]
    unused = not_for_hosts(walker)
    for at in everywhere(version):
        if at in unused or (prefix := region(order, at)) is None:
            continue
        for node in known.tables:
            ends, _, _ = walker.fate(node, at)
            bad = {end for end in ends if end[0] not in GOOD | OPEN | {"dropped"}}
            bad &= itself(bad, at)
            nowhere = [step[2] for step in walker.steps(node, at) if len(step) == 4] == ["none"]
            assert said.get((str(prefix), node), set()) == (set() if nowhere else bad), (
                f"seed {seed}: {at} from {node}")


CHECKS = {"trace": check_trace, "compare": check_compare, "faults": check_faults}


@pytest.mark.parametrize("what", CHECKS)
def test_what_is_said_is_what_a_walk_from_address_to_address_finds(what: str) -> None:
    for seed in range(40):
        CHECKS[what](seed)


def test_the_made_up_networks_have_everything_in_them() -> None:
    """Every kind of change and every end, so that the test above is about all of them."""
    kinds: set[str] = set()
    ends: set[str] = set()
    for seed in range(400):
        _, before, after = both(seed)
        for group in compare(Known(before), Known(after)).groups:
            kinds.add(group.said.kind)
            ends |= {end.kind for end in group.said.ends}
    assert kinds == set(get_args(Kind))
    assert ends == set(get_args(End))

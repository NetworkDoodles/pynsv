"""Cisco ASA.

Everything is read from text: an ASA has no JSON for its show commands. Its tables call an
interface by its nameif, such as "outside". Here it goes by its own name, as in the interface
table and on every other platform.
"""
from __future__ import annotations

import re
from collections.abc import Iterator

from ..models import (
    Arp,
    ArpEntry,
    BgpAddressFamily,
    BgpNeighbor,
    BgpNeighbors,
    Failover,
    FailoverUnit,
    Health,
    HealthReading,
    Interface,
    Interfaces,
    NextHop,
    OspfNeighbor,
    OspfNeighbors,
    Ospfv3Neighbor,
    Ospfv3Neighbors,
    Route,
    Routes,
    Vpn,
    VpnTunnel,
)
from ..models.failover import FailoverState
from . import ParseError, collector
from ._util import (
    attached_default,
    bgp_shut,
    bgp_state,
    blank_to_none,
    canonical_ip,
    cidr,
    dotted_area,
    elected_role,
    normalize_mac,
    ospf_state,
    readings,
    to_int,
)

P = "asa"

# What a command says when its feature is off.
_OFF = re.compile(r"not (?:active|running|configured|enabled)", re.IGNORECASE)


def _checked(command: str, output: str) -> str:
    """The output, unless the device refused the command. Being off is not a refusal."""
    for line in output.splitlines():
        refused = line.startswith(("ERROR", "%", "Command authorization failed"))
        if refused and not _OFF.search(line):
            raise ParseError(f"'{command}' was refused: {line.strip()}")
    return output


def _blocks(output: str, start: re.Pattern[str]) -> Iterator[tuple[re.Match[str], str]]:
    """Each line that fits ``start``, with the text from there to the next one."""
    found = list(start.finditer(output))
    ends = [match.start() for match in found[1:]] + [len(output)]
    for match, end in zip(found, ends, strict=False):
        yield match, output[match.start():end]


def _find(pattern: str, text: str) -> str | None:
    m = re.search(pattern, text, re.MULTILINE)
    return m[1] if m else None


# "GigabitEthernet0/0       outside                    0", in 'show nameif'
_NAMEIF = re.compile(r"^(\S+) +(\S+) +\d+ *$", re.MULTILINE)


class _Named(dict[str, str]):
    """The interface behind each nameif. One that isn't listed keeps the name it has."""

    def __missing__(self, name: str) -> str:
        return name


def _named(context: str) -> _Named:
    return _Named((name, interface) for interface, name in _NAMEIF.findall(context))


# Interface GigabitEthernet0/0 "outside", is up, line protocol is up
_INTERFACE = re.compile(r'^Interface (\S+) "(.*?)", is ([a-z ]+), line protocol is ([a-z]+)',
                        re.MULTILINE)
_V6_INTERFACE = re.compile(r"^(\S+) is [a-z ]+, line protocol is ", re.MULTILINE)
_V6_LINK_LOCAL = re.compile(r"link-local address is (\S+)")
_V6_ADDRESS = re.compile(r"^\s+(\S+:\S*), subnet is \S+/(\d+)", re.MULTILINE)


@collector(P, "interfaces", "show interface", context="show ipv6 interface")
def interfaces(output: str, addresses: str = "") -> Interfaces:
    v6 = {}
    for head, text in _blocks(addresses, _V6_INTERFACE):
        v6[head[1]] = sorted(
            [f"{canonical_ip(address)}/{length}" for address, length in _V6_ADDRESS.findall(text)]
            + [f"{canonical_ip(m[1])}/64" for m in _V6_LINK_LOCAL.finditer(text)])
    out = {}
    for head, text in _blocks(_checked("show interface", output), _INTERFACE):
        # A shut loopback still says "line protocol is up".
        admin_up = "administratively" not in head[3]
        address = re.search(r"^\s+IP address ([\d.]+), subnet mask ([\d.]+)", text, re.MULTILINE)
        mac = normalize_mac(_find(r"MAC address ([0-9a-f.]{14})", text))
        out[head[1]] = Interface(
            name=head[1],
            admin_up=admin_up,
            oper_up=admin_up and head[3] == "up" and head[4] == "up",
            description=blank_to_none(_find(r"^\s+Description: (.*)$", text)),
            mtu=to_int(_find(r"\bMTU (\d+)", text)),
            speed_mbps=to_int(_find(r"\bBW (\d+) Mbps", text)),
            mac_address=None if mac == "00:00:00:00:00:00" else mac,
            ipv4=[cidr(address[1], address[2])] if address else [],
            ipv6=v6.get(head[2], []),
            in_errors=to_int(_find(r"^\s+(\d+) input errors", text)),
            out_errors=to_int(_find(r"^\s+(\d+) output errors", text)),
        )
    if not out:
        raise ParseError("'show interface' has no interface in it")
    return Interfaces(interfaces=out)


# Neighbor  V  AS  MsgRcvd  MsgSent  TblVer  InQ  OutQ  Up/Down  State/PfxRcd
# A long IPv6 address has a line to itself.
_BGP_ROW = re.compile(r"^([0-9a-fA-F.:]+)?\s+4\s+(\d+(?:\.\d+)?)(?:\s+\d+){5}\s+\S+\s+(\S.*?)\s*$")
_BGP_ADDRESS_ONLY = re.compile(r"^[0-9a-fA-F]*[.:][0-9a-fA-F.:]+\s*$")


def _asn(text: str) -> int:
    high, _, low = text.rpartition(".")
    return int(high) * 65536 + int(low) if high else int(low)


# In place of a count or a state: the two ends did not agree the family. That is also there for
# a while after a session went down, so the state has to come from the neighbour itself.
_BGP_NOT_NEGOTIATED = "(NoNeg)"
_BGP_STATE = re.compile(r"^BGP neighbor is ([^\s,]+),.*\n\s+BGP state = (\w+)", re.MULTILINE)


@collector(P, "bgp", "show bgp summary", context=(
    "show bgp ipv6 unicast summary",
    "show bgp neighbors | include ^BGP neighbor is|BGP state =",
    "show bgp ipv6 unicast neighbors | include ^BGP neighbor is|BGP state ="))
def bgp(output: str, ipv6: str = "") -> BgpNeighbors:
    """An IPv4 session and an IPv6 one, each with the routes of its own family."""
    out: dict[str, BgpNeighbor] = {}
    states = {canonical_ip(who): state for who, state in _BGP_STATE.findall(ipv6)}
    for family, text in (("ipv4", _checked("show bgp summary", output)), ("ipv6", ipv6)):
        carried = None
        for line in text.splitlines():
            if _BGP_ADDRESS_ONLY.match(line):
                carried = line.strip()
            elif (m := _BGP_ROW.match(line)) and (address := m[1] or carried):
                carried = None
                address, last = canonical_ip(address), m[3]
                up = last.isdigit()
                if last == _BGP_NOT_NEGOTIATED:
                    last = states.get(address, "idle")
                peer = out.setdefault(f"default|{address}", BgpNeighbor(
                    address=address, remote_as=_asn(m[2]),
                    state="established" if up else bgp_state(last),  # type: ignore[arg-type]
                    admin_up=not bgp_shut(last)))
                peer.address_families[family] = BgpAddressFamily(  # type: ignore[index]
                    prefixes_received=int(last) if up else None)
    return BgpNeighbors(neighbors=out)


_OSPF_NEIGHBOR = re.compile(r"^ ?Neighbor (\d+\.\d+\.\d+\.\d+)(?:, interface address (\S+))?",
                            re.MULTILINE)


def _ospf_neighbors(output: str, nameifs: str) -> Iterator[tuple[re.Match[str], str, str]]:
    """(the neighbour's first line, its interface, all of its text)"""
    named = _named(nameifs)
    for head, said in _blocks(output, _OSPF_NEIGHBOR):
        interface = _find(r"^\s+In the area \S+ via interface (\S+)", said)
        if interface is None:
            raise ParseError(f"no interface for OSPF neighbour {head[1]}")
        yield head, named[interface], said


def _ospf_facts(said: str, who: str | None) -> dict[str, str | None]:
    return {
        "state": ospf_state(_find(r"State is ([^,\s]+)", said) or ""),
        "role": elected_role(who, _find(r"\bDR is ([\d.]+)", said),
                             _find(r"\bBDR is ([\d.]+)", said)),
        "area": dotted_area(_find(r"^\s+In the area (\S+)", said)),
    }


@collector(P, "ospf", "show ospf neighbor detail", context="show nameif")
def ospf(output: str, nameifs: str = "") -> OspfNeighbors:
    out = {}
    for head, interface, said in _ospf_neighbors(
            _checked("show ospf neighbor detail", output), nameifs):
        out[f"default|{head[1]}|{interface}"] = OspfNeighbor(
            neighbor_id=head[1], address=head[2], interface=interface,
            **_ospf_facts(said, head[2]))  # type: ignore[arg-type]
    return OspfNeighbors(neighbors=out)


@collector(P, "ospfv3", "show ipv6 ospf neighbor detail", context="show nameif")
def ospfv3(output: str, nameifs: str = "") -> Ospfv3Neighbors:
    out = {}
    for head, interface, said in _ospf_neighbors(
            _checked("show ipv6 ospf neighbor detail", output), nameifs):
        out[f"default|ipv6|{head[1]}|{interface}"] = Ospfv3Neighbor(
            neighbor_id=head[1], interface=interface,
            address=canonical_ip(_find(r"link-local address (\S+)", said) or "") or None,
            **_ospf_facts(said, head[1]))  # type: ignore[arg-type]
    return Ospfv3Neighbors(neighbors=out)


_CODES = {
    "C": "connected", "L": "local", "S": "static", "SI": "static", "B": "bgp", "BI": "bgp",
    "R": "rip", "D": "eigrp", "EX": "eigrp",
    "O": "ospf", "IA": "ospf", "N1": "ospf", "N2": "ospf", "E1": "ospf", "E2": "ospf",
    "OI": "ospf", "OE1": "ospf", "OE2": "ospf", "ON1": "ospf", "ON2": "ospf",
    "i": "isis", "su": "isis", "L1": "isis", "L2": "isis", "ia": "isis",
    "I1": "isis", "I2": "isis", "IS": "isis",
}
# "S*  0.0.0.0 0.0.0.0 [1/0] via 10.0.0.2, outside", and "O IA  10.1.0.0 255.255.0.0 ...".
# What follows an IPv6 prefix is on the next line, and so are the other next hops.
_ROUTE = re.compile(r"^([A-Za-z][A-Za-z0-9]{0,2})\S*(?: [A-Za-z][A-Za-z0-9*]{1,2})?\s+"
                    r"(?:(\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)"
                    r"|([0-9a-fA-F:]*:[0-9a-fA-F:.]*/\d+))"
                    r"(.*)$")
_COST = re.compile(r"\[(\d+)/(\d+)\]")
_VIA = re.compile(r"\bvia ([0-9a-fA-F.:]+)(?:, (.+))?$")
_ATTACHED = re.compile(r"is directly connected, (\S+)")


@collector(P, "routes", "show route", context=("show ipv6 route", "show nameif"))
def routes(output: str, others: str = "") -> Routes:
    named = _named(others)
    out: dict[str, Route] = {}
    current = None
    for line in f"{_checked('show route', output)}\n{others}".splitlines():
        if m := _ROUTE.match(line):
            # IA is OSPF between areas in one table and IS-IS in the other.
            protocol = "isis" if m[4] and m[1] == "IA" else _CODES.get(m[1], "other")
            prefix = canonical_ip(m[4]) if m[4] else cidr(m[2], m[3])
            current = out[f"default|{prefix}"] = Route(
                prefix=prefix, protocol=protocol,  # type: ignore[arg-type]
                preference=attached_default(protocol, None),
                metric=attached_default(protocol, None))
            line = m[5]
        elif not line.startswith(" "):
            current = None
        if current is None:
            continue
        if m := _COST.search(line):
            current.preference, current.metric = int(m[1]), int(m[2])
        if m := _ATTACHED.search(line):
            current.next_hops.append(NextHop(interface=named[m[1]]))
        elif m := _VIA.search(line.rstrip()):
            # With a time, it is "via 10.5.0.2, 00:00:01, outside".
            interface = (m[2] or "").rpartition(", ")[2] or None
            current.next_hops.append(NextHop(
                address=None if m[1] == "::" else canonical_ip(m[1]),
                interface=named[interface] if interface else None))
    for route in out.values():
        route.next_hops.sort(key=lambda hop: (hop.address or "", hop.interface or ""))
    return Routes(routes=out)


# "	outside 192.0.2.1 5254.0012.0101 211". An alias or a static entry has "-" for its age.
_ARP = re.compile(r"^\s+(\S+) (\d+\.\d+\.\d+\.\d+) ([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\b",
                  re.MULTILINE)


@collector(P, "arp", "show arp", context="show nameif")
def arp(output: str, nameifs: str = "") -> Arp:
    named = _named(nameifs)
    out = {}
    for name, address, mac in _ARP.findall(_checked("show arp", output)):
        interface = named[name]
        out[f"default|{address}|{interface}"] = ArpEntry(
            address=address, interface=interface, mac_address=normalize_mac(mac) or "")
    return Arp(entries=out)


@collector(P, "health", "show cpu usage", context="show memory")
def health(output: str, memory: str = "") -> Health:
    cpu = _find(r"^CPU utilization for .*5 minutes: (\d+)%", _checked("show cpu usage", output))
    if cpu is None:
        raise ParseError("'show cpu usage' has no CPU in it")
    found = [HealthReading(kind="cpu", name="cpu", percent=int(cpu))]
    if used := _find(r"^Used memory:.*\((\d+)%\)", memory):
        found.append(HealthReading(kind="memory", name="memory", percent=int(used)))
    return readings(found)


# "	This host: Primary - Active"
_UNIT = re.compile(r"^\s+(This|Other) host: (Primary|Secondary) - (.+?)\s*$", re.MULTILINE)
# "		  Interface outside (192.0.2.1): No Link (Waiting)"
_MONITORED = re.compile(r"^\s+Interface (\S+) \(.*?\): (.+?)\s*$", re.MULTILINE)
_UNIT_STATES: dict[str, FailoverState] = {
    "active": "active", "standby ready": "standby", "failed": "failed", "not detected": "absent"}


@collector(P, "failover", "show failover", context="show nameif")
def failover(output: str, nameifs: str = "") -> Failover:
    switched = _find(r"^Failover (On|Off)\b", _checked("show failover", output))
    if switched is None:
        raise ParseError("'show failover' doesn't say whether failover is on")
    if switched == "Off":
        return Failover()
    named = _named(nameifs)
    versions = re.search(r"^Version: Ours ([^,\s]+), Mate (\S+)", output, re.MULTILINE)
    # What comes after is the traffic between the two.
    units, _, _ = output.partition("Stateful Failover Logical Update Statistics")
    out = {}
    for head, text in _blocks(units, _UNIT):
        unit = head[2].lower()
        version = versions[1 if head[1] == "This" else 2] if versions else None
        out[unit] = FailoverUnit(
            unit=unit,  # type: ignore[arg-type]
            state=_UNIT_STATES.get(head[3].lower(), "changing"),
            version=None if version == "Unknown" else version,
            failed_interfaces=sorted(named[name]
                                     for name, state in _MONITORED.findall(text)
                                     if state.lower().startswith(("failed", "no link"))))
    if not out:
        raise ParseError("no unit in 'show failover'. Two active units, one per group of "
                         "contexts, can't be read")
    return Failover(units=out)


_VPN_INTERFACE = re.compile(r"^interface: (\S+)", re.MULTILINE)
_CRYPTO_MAP = re.compile(r"^\s+Crypto map tag: ", re.MULTILINE)
_IDENT = re.compile(r"(local|remote) ident \(addr/mask/prot/port\): "
                    r"\(([\d.]+|[0-9a-fA-F:]+)/([^/]+)/(\d+)/(\d+)\)")


def _traffic(address: str, mask: str, protocol: str, port: str) -> str:
    """'10.1.0.0/24', and '10.1.0.0/24 protocol 6 port 443' for a tunnel that takes only that"""
    if mask.isdigit() or ":" not in address:
        address = canonical_ip(cidr(address, mask))
    return (address + (f" protocol {protocol}" if protocol != "0" else "")
            + (f" port {port}" if port != "0" else ""))


@collector(P, "vpn", "show crypto ipsec sa", context="show nameif")
def vpn(output: str, nameifs: str = "") -> Vpn:
    """Every pair of networks has its own tunnel, with one key or more in each direction."""
    named = _named(nameifs)
    out: dict[str, VpnTunnel] = {}
    for head, on_interface in _blocks(_checked("show crypto ipsec sa", output), _VPN_INTERFACE):
        for _, text in _blocks(on_interface, _CRYPTO_MAP):
            settings = _find(r"in use settings =\{(.*?)\}", text) or ""
            if re.search(r"\bRA\b", settings):      # somebody's laptop
                continue
            ends = {end: _traffic(*rest) for end, *rest in _IDENT.findall(text)}
            peer = _find(r"current_peer: ([0-9a-fA-F.:]+)", text)
            if peer is None or len(ends) < 2:
                raise ParseError("a tunnel in 'show crypto ipsec sa' has no peer or no networks")
            peer = canonical_ip(peer)
            inbound, _, outbound = text.partition("outbound esp sas:")
            ike = _find(r"\b(IKEv[12])\b", settings)
            transform = _find(r"^\s+transform: (.*?)(?: no compression)?\s*$", text)
            out[f"{peer}|{ends['local']}|{ends['remote']}"] = VpnTunnel(
                peer=peer, local=ends["local"], remote=ends["remote"],
                interface=named[head[1]],
                state="up" if all("SA State: active" in way for way in (inbound, outbound))
                else "down",
                ike=ike.lower() if ike else None,  # type: ignore[arg-type]
                transform=blank_to_none(transform))
    return Vpn(tunnels=out)

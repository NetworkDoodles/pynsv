"""Read the config of a Cisco ASA or FTD.

FTD writes its rules in the ASA's language: the access policy is one access list for every
interface, with the rule's ID on each line and its name in a remark.

The text is what ``show running-config`` prints, whole or in parts: ``interface``, ``object``,
``object-group``, ``access-list``, ``access-group``, ``nat``, ``route``. Two more commands can
follow it in the same text: ``show access-list`` for the hit counts, and ``show route`` for the
routes a routing protocol brings.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import Literal

from .asa import Firewall, Interface, Nat, Route, Side
from .ranges import (
    ANY,
    ANY4,
    ANY6,
    ANY_PORT,
    ANY_SERVICE,
    ICMP,
    ICMP6,
    PROTOCOLS,
    TCP,
    UDP,
    WITH_PORTS,
    Ranges,
    address,
    merge,
    network,
    protocol,
    show_address,
)
from .rules import Match, Rule, Services

PORTS = {
    "aol": 5190, "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "chargen": 19, "cifs": 3020,
    "citrix-ica": 1494, "cmd": 514, "ctiqbe": 2748, "daytime": 13, "discard": 9, "dnsix": 195,
    "domain": 53, "echo": 7, "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20, "gopher": 70,
    "h323": 1720, "hostname": 101, "http": 80, "https": 443, "ident": 113, "imap4": 143,
    "irc": 194, "isakmp": 500, "kerberos": 750, "klogin": 543, "kshell": 544, "ldap": 389,
    "ldaps": 636, "login": 513, "lotusnotes": 1352, "lpd": 515, "mobile-ip": 434,
    "nameserver": 42, "netbios-dgm": 138, "netbios-ns": 137, "netbios-ssn": 139, "nfs": 2049,
    "nntp": 119, "ntp": 123, "pcanywhere-data": 5631, "pcanywhere-status": 5632,
    "pim-auto-rp": 496, "pop2": 109, "pop3": 110, "pptp": 1723, "radius": 1645,
    "radius-acct": 1646, "rip": 520, "rsh": 514, "rtsp": 554, "secureid-udp": 5510, "sip": 5060,
    "smtp": 25, "snmp": 161, "snmptrap": 162, "sqlnet": 1521, "ssh": 22, "sunrpc": 111,
    "syslog": 514, "tacacs": 49, "talk": 517, "telnet": 23, "tftp": 69, "time": 37, "uucp": 540,
    "vxlan": 4789, "who": 513, "whois": 43, "www": 80, "xdmcp": 177,
}
_ICMP_TYPES = {
    ICMP: {"echo-reply": 0, "unreachable": 3, "source-quench": 4, "redirect": 5,
           "alternate-address": 6, "echo": 8, "router-advertisement": 9,
           "router-solicitation": 10, "time-exceeded": 11, "parameter-problem": 12,
           "timestamp-request": 13, "timestamp-reply": 14, "information-request": 15,
           "information-reply": 16, "mask-request": 17, "mask-reply": 18, "traceroute": 30,
           "conversion-error": 31, "mobile-redirect": 32},
    ICMP6: {"unreachable": 1, "packet-too-big": 2, "time-exceeded": 3, "parameter-problem": 4,
            "echo": 128, "echo-reply": 129, "membership-query": 130, "membership-report": 131,
            "membership-reduction": 132, "router-solicitation": 133, "router-advertisement": 134,
            "neighbor-solicitation": 135, "neighbor-advertisement": 136, "neighbor-redirect": 137,
            "router-renumbering": 138},
}
_OTHER_NAMES = {"ipsec": 50, "pptp": 47}            # protocols with a second name
_ACTIONS: dict[str, Literal["allow", "block"]] = {
    "permit": "allow", "deny": "block", "trust": "allow"}
_LOG_LEVELS = ("alerts", "critical", "debugging", "disable", "default", "emergencies", "errors",
               "informational", "notifications", "warnings", *"01234567")
_FTD_RULE = re.compile(r"remark rule-id (\d+): (?:L\d )?RULE: (.+)")
# On an FTD only deny and trust are final. Everything else is a permit, and Snort does the rest:
# Allow, but also a block with reset, an interactive block and Monitor.
SNORT = "its action in the access policy, which Snort applies"
_BASE_POLICY = "DfltGrpPolicy"           # the group policy the others inherit from
# Part of every FTD's list: what comes back from a Teredo tunnel. It never starts a connection, and
# would leave every udp connection open whose source port isn't given.
_TEREDO_BACK = "permit udp any eq 3544 any range 1025 65535"
_DEFAULT_ACTION = re.compile(r"default ?action ?rule", re.IGNORECASE)
_LEARNS = {"ospf": "OSPF", "ospfv3": "OSPFv3", "bgp": "BGP", "eigrp": "EIGRP", "rip": "RIP",
           "isis": "IS-IS"}
_SHOWN_ROUTE = re.compile(r"[A-Z][A-Z* ]{0,4}?(?: (?:E[12]|N[12]|IA|EX|ia|L[12]|su))?\*?\s+"
                          r"(\d+(?:\.\d+){3}) (\d+(?:\.\d+){3})\b(.*)")


class _Unread(ValueError):
    """Part of a line that isn't understood."""


class _Words:
    """The words of a line, taken one at a time."""

    def __init__(self, words: Sequence[str]) -> None:
        self._words, self._at = words, 0

    def peek(self, ahead: int = 0) -> str:
        at = self._at + ahead
        return self._words[at] if at < len(self._words) else ""

    def take(self) -> str:
        if not (word := self.peek()):
            raise _Unread("it ends too early")
        self._at += 1
        return word

    def skip(self, *words: str) -> str:
        """Take the next word if it is one of these."""
        return self.take() if self.peek() in words else ""


@dataclass(frozen=True)
class _Part:
    """Addresses or ports as far as the config tells: these for sure, and at most those."""
    sure: Ranges
    most: Ranges
    why: tuple[str, ...] = ()

    @classmethod
    def join(cls, parts: Iterable[_Part]) -> _Part:
        parts = list(parts)
        return cls(merge(r for p in parts for r in p.sure), merge(r for p in parts for r in p.most),
                   tuple(dict.fromkeys(why for p in parts for why in p.why)))


def _known(ranges: Ranges) -> _Part:
    return _Part(ranges, ranges)


def _blocks(text: str) -> Iterator[tuple[str, list[str]]]:
    """Every line at the left margin, with the indented lines under it."""
    head, body = "", []
    for line in text.splitlines():
        if not line.strip() or line.startswith(("!", ":")):
            continue
        if line[0].isspace():
            body.append(line.strip())
            continue
        if head:
            yield head, body
        head, body = line.strip(), []
    if head:
        yield head, body


def _pack(services: Iterable[tuple[Ranges, Ranges]]) -> Services:
    """Services with the same source ports, put together."""
    by_port: dict[Ranges, list[tuple[int, int]]] = {}
    for service, port in services:
        by_port.setdefault(port, []).extend(service)
    return tuple((merge(ranges), port) for port, ranges in by_port.items())


class _Reader:
    def __init__(self, text: str, name: str) -> None:
        self.names: dict[str, str] = {}
        self.objects: dict[tuple[str, str], list[list[str]]] = {}
        self.groups: dict[str, tuple[str, str, list[list[str]]]] = {}   # kind, protocol, lines
        self.times: dict[str, str] = {}
        self.titles: dict[int, str] = {}                # FTD: rule ID -> its name
        self.inherit: list[str] = []                    # group policies that don't name a filter
        self._networks: dict[tuple[str, str], _Part] = {}
        self.fw = Firewall(name=name or "firewall")
        blocks = [(head, head.split(), body) for head, body in _blocks(text)]
        for head, words, body in blocks:
            self._define(head, words, body, named=bool(name))
        if re.search(r"(?m)^(?:: )?(?:NGFW Version|access-(?:group|list) (?:CSM_FW_ACL_|NGFW_ONBOX"
                     r"_ACL)\b)", text):
            self.fw.kind = "FTD"
        for _, words, body in blocks:
            if words[0] == "interface":
                self._interface(body)
        lines: dict[str, list[tuple[int, list[str], str]]] = {}
        shown: dict[str, list[tuple[int, list[str], str]]] = {}     # from show access-list
        table: list[Route] = []
        for head, words, body in blocks:
            if words[:2] == ["Routing", "Table:"]:
                break                   # the one of the management interface, or of a VRF
            if found := _SHOWN_ROUTE.fullmatch(" ".join((head, *body))):
                table += self._shown_route(*found.groups())
        if table:
            self.fw.table = True
        for head, words, body in blocks:
            if words[0] == "access-list" and len(words) > 2:
                numbered = len(words) > 4 and words[2] == "line"
                rest = words[4:] if numbered else words[2:]
                if rest and rest[0] in ("extended", "advanced", "remark", "standard", "ethertype"):
                    into = (shown if numbered else lines).setdefault(words[1], [])
                    into.append((int(words[3]) if numbered else len(into) + 1, rest, head))
            else:
                try:
                    self._line(head, words, body)
                except (_Unread, ValueError, IndexError) as exc:
                    self.fw.unread.append(f"{head} ({exc})")
        for acl in dict.fromkeys((*lines, *shown)):
            self.fw.acls[acl] = [rule for line, rest, head in lines.get(acl) or shown[acl]
                                 if (rule := self._ace(acl, line, rest, head))]
            if acl in lines and acl in shown:
                hits = {line: _hits(head) for line, _, head in shown[acl]}
                self.fw.acls[acl] = [replace(rule, hits=hits.get(rule.line))
                                     for rule in self.fw.acls[acl]]
        self.fw.vpn_filters |= dict.fromkeys(self.inherit, self.fw.vpn_filters.get(_BASE_POLICY))
        self.fw.people = {name: lines for name, (kind, _, lines) in self.groups.items()
                          if kind in ("user", "security")}
        self.fw.nat.sort(key=lambda n: (n.section, *n.order))
        if table:
            self.fw.routes = [r for r in self.fw.routes if r.low > ANY4[0][1]] + table
        if not self.fw.interfaces and not self.fw.acls:
            raise ValueError("this is not the config of an ASA or FTD: it has no interface with a "
                             "name (nameif) and no access list")

    def _define(self, head: str, words: list[str], body: list[str], named: bool) -> None:
        lines = [line.split() for line in body]
        match words:
            case ["hostname", name, *_] if not named:
                self.fw.name = name
            case ["name", number, alias, *_]:
                self.names[alias] = number
            case ["object", "network" | "service" as kind, name, *_]:
                self.objects.setdefault((kind, name), []).extend(lines)
            case ["object-group", kind, name, *rest]:
                self.groups[name] = kind, rest[0] if rest else "", lines
            case ["time-range", name, *_]:
                self.times[name] = ", ".join(body)
            case ["access-list", *_] if found := _FTD_RULE.search(head):
                self.titles[int(found[1])] = found[2].strip()

    # ---- parts of a line ----

    def _number(self, word: str) -> int:
        """An address, or a name that stands for one."""
        try:
            return address(self.names.get(word, word))
        except ValueError:
            raise _Unread(f"'{word}' is not an address") from None

    def _mask(self, word: str, mask: str) -> tuple[int, int]:
        try:
            return network(f"{self.names.get(word, word)}/{mask}")
        except ValueError:
            raise _Unread(f"'{word} {mask}' is not a network") from None

    def _address(self, words: _Words) -> _Part:
        word = words.take()
        if word in ("any", "any4", "any6"):
            return _known({"any": ANY, "any4": ANY4, "any6": ANY6}[word])
        if word == "host":
            number = self._number(words.take())
            return _known(((number, number),))
        if word == "object":
            return self._network(words.take())
        if word == "object-group":
            return self._network_group(words.take())
        if word == "interface":
            name = words.take()
            own = self.fw.interfaces.get(name, Interface(name)).addresses
            return _known(merge((a, a) for a in own)) if own else _Part(
                (), ANY, (f"the address of {name} isn't in the config",))
        if "/" in word:
            return _known((self._mask(*word.split("/", 1)),))
        return _known((self._mask(word, words.take()),))

    def _network(self, name: str) -> _Part:
        key = ("network", name)
        if key not in self._networks:
            found = _Part((), ANY, (f"object {name} isn't in the config",))
            for line in self.objects.get(key, []):
                words = _Words(line)
                what = words.take()
                if what == "host":
                    number = self._number(words.take())
                    found = _known(((number, number),))
                elif what == "subnet":
                    found = self._address(words)
                elif what == "range":
                    low, high = self._number(words.take()), self._number(words.take())
                    found = _known(((low, high),))
                elif what == "fqdn":
                    family = {"v4": ANY4, "v6": ANY6}.get(words.skip("v4", "v6"), ANY)
                    found = _Part((), family, (f"object {name} stands for the DNS name "
                                               f"{words.take()}",))
            self._networks[key] = found
        return self._networks[key]

    def _network_group(self, name: str, inside: tuple[str, ...] = ()) -> _Part:
        key = ("group", name)
        if key in self._networks:
            return self._networks[key]
        kind, _, lines = self.groups.get(name, ("", "", []))
        if kind != "network" or name in inside:
            return _Part((), ANY, (f"group {name} isn't in the config" if not kind else
                                   f"group {name} contains itself" if name in inside else
                                   f"group {name} is one of {kind}s",))
        parts = []
        for line in lines:
            words = _Words(line)
            what = words.take()
            if what == "network-object":
                parts.append(self._address(words))
            elif what == "group-object":
                parts.append(self._network_group(words.take(), (*inside, name)))
        self._networks[key] = _Part.join(parts)
        return self._networks[key]

    def _port(self, word: str) -> int:
        if word.isdigit() and int(word) < 65536:
            return int(word)
        if word in PORTS:
            return PORTS[word]
        raise _Unread(f"port '{word}'")

    def _ports(self, words: _Words) -> Ranges | None:
        """``eq 80``, ``range 1 9``: the ports, or None if none are named here."""
        how = words.skip("eq", "neq", "lt", "gt", "range")
        if not how:
            return None
        low = self._port(words.take())
        if how == "range":
            high = self._port(words.take())
            return ((min(low, high), max(low, high)),)
        ranges = {"eq": [(low, low)], "neq": [(0, low - 1), (low + 1, 65535)],
                  "lt": [(0, low - 1)], "gt": [(low + 1, 65535)]}[how]
        return tuple((a, b) for a, b in ranges if a <= b)

    def _port_group(self, name: str, inside: tuple[str, ...] = ()) -> Ranges:
        kind, _, lines = self.groups.get(name, ("", "", []))
        if kind != "service" or name in inside:
            raise _Unread(f"group {name}")
        found: list[tuple[int, int]] = []
        for line in lines:
            words = _Words(line)
            what = words.take()
            if what == "port-object":
                found += self._ports(words) or ()
            elif what == "group-object":
                found += self._port_group(words.take(), (*inside, name))
            elif what != "description":
                raise _Unread(f"group {name}: '{' '.join(line)}'")
        return merge(found)

    def _ports_of(self, words: _Words) -> Ranges | None:
        # A group of addresses can come next as well.
        if words.peek() == "object-group" and \
                self.groups.get(words.peek(1), ("",))[0] == "service":
            words.take()
            return self._port_group(words.take())
        return self._ports(words)

    def _protocols(self, word: str) -> list[int] | None:
        """Protocol numbers, or None for ``ip``, which is all of them."""
        if word == "ip" or word == "0":
            return None
        if word == "tcp-udp":
            return [TCP, UDP]
        number = PROTOCOLS.get(word, _OTHER_NAMES.get(word, int(word) if word.isdigit() else 256))
        if number > 255:
            raise _Unread(f"protocol '{word}'")
        return [number]

    def _icmp(self, number: int, words: _Words) -> Ranges:
        """``echo``, ``3 1`` or nothing: the types and codes after an ICMP."""
        types = _ICMP_TYPES[number]
        word = words.peek()
        if word not in types and not word.isdigit():
            return protocol(number)
        kind = types.get(word, int(word) if word.isdigit() else 0)
        words.take()
        if kind > 255:
            raise _Unread(f"ICMP type {kind}")
        if words.peek().isdigit() and int(words.peek()) < 256:
            code = int(words.take())
            return protocol(number, ((kind << 8 | code, kind << 8 | code),))
        return protocol(number, ((kind << 8, kind << 8 | 255),))

    def _service(self, words: _Words) -> list[tuple[Ranges, Ranges]]:
        """``tcp source eq 7 destination eq 80``, ``icmp echo``, ``gre``: one service."""
        numbers = self._protocols(words.take())
        if numbers is None:
            return [(ANY_SERVICE, ANY_PORT)]
        if numbers[0] in _ICMP_TYPES:
            return [(self._icmp(numbers[0], words), ANY_PORT)]
        source, destination = ANY_PORT, ANY_PORT
        while word := words.peek():
            if word in ("source", "destination"):
                words.take()
            ports = self._ports(words)
            if ports is None:
                raise _Unread(f"'{word}' in a service")
            if word == "source":
                source = ports
            else:
                destination = ports
        return [(merge(r for n in numbers for r in protocol(n, destination)), source)]

    def _service_object(self, name: str) -> list[tuple[Ranges, Ranges]]:
        for line in self.objects.get(("service", name), []):
            if line[0] == "service":
                return self._service(_Words(line[1:]))
        raise _Unread(f"object {name}")

    def _service_group(self, name: str, inside: tuple[str, ...] = ()
                       ) -> list[tuple[Ranges, Ranges]]:
        kind, of, lines = self.groups.get(name, ("", "", []))
        if name in inside or kind not in ("service", "protocol"):
            raise _Unread(f"group {name}")
        if kind == "service" and of:        # ports of a protocol the group names itself
            ports = self._port_group(name)
            return [(merge(r for n in self._protocols(of) or [] for r in protocol(n, ports)),
                     ANY_PORT)]
        found = []
        for line in lines:
            words = _Words(line)
            what = words.take()
            if what == "service-object":
                found += self._service_object(words.take()) if words.skip("object") \
                    else self._service(words)
            elif what == "protocol-object":
                found += self._service(words)
            elif what == "group-object":
                found += self._service_group(words.take(), (*inside, name))
            elif what != "description":
                raise _Unread(f"group {name}: '{' '.join(line)}'")
        return found

    def _icmp_group(self, number: int, name: str, inside: tuple[str, ...] = ()) -> Ranges:
        kind, _, lines = self.groups.get(name, ("", "", []))
        if kind != "icmp-type" or name in inside:
            raise _Unread(f"group {name}")
        found: list[tuple[int, int]] = []
        for line in lines:
            words = _Words(line)
            what = words.take()
            if what == "icmp-object":
                found += self._icmp(number, words)
            elif what == "group-object":
                found += self._icmp_group(number, words.take(), (*inside, name))
        return merge(found)

    # ---- a rule ----

    def _who(self, words: _Words) -> list[str]:
        """Conditions on who the user is, which come before an address."""
        why = []
        while word := words.skip("user", "user-group", "object-group-user", "security-group",
                                 "object-group-security"):
            who = words.take()
            if word == "security-group" and who in ("name", "tag"):
                who += f" {words.take()}"
            if who != "any":
                why.append(f"only for {word} {who}")
        return why

    def _after(self, words: _Words) -> list[str]:
        """What follows the ports. Little of it changes what the line matches."""
        why = []
        while words.peek():
            word = words.take()
            if word == "log":
                words.skip(*_LOG_LEVELS)
                if words.skip("interval"):
                    words.take()
            elif word == "time-range":
                name = words.take()
                when = self.times.get(name, "which isn't in the config")
                why.append(f"only during the time range {name} ({when})")
            elif word in ("rule-id", "event-log"):
                words.take()
            elif not word.startswith(("(", "0x")):
                raise _Unread(f"'{word}'")
        return why

    def _ace(self, acl: str, line: int, rest: list[str], text: str) -> Rule | None:
        if rest[0] not in ("extended", "advanced") or len(rest) < 2 or rest[1] not in _ACTIONS \
                or "inactive" in rest or "(inactive)" in rest:
            return None
        found = re.search(r"\brule-id (\d+)", text)
        rule_id = int(found[1]) if found else None
        title = self.titles.get(rule_id, "") if rule_id is not None else ""
        shown = re.sub(r"\s+(?:rule-id \d+|\((?:hitcnt=|inactive)).*$", "", " ".join(rest[1:]))
        if shown == _TEREDO_BACK:
            return None
        # The default action has nothing after it, and can't be a block with reset.
        snort = rest[:2] == ["advanced", "permit"] and not _DEFAULT_ACTION.fullmatch(title)
        rule = Rule("inspect" if snort else _ACTIONS[rest[1]], shown, Match(), None, acl=acl,
                    line=line, name=title, rule_id=rule_id, hits=_hits(text))
        try:
            most, sure, why = self._matching(_Words(rest[2:]))
            return replace(rule, most=most, sure=sure, unsure=(*why, *((SNORT,) if snort else ())))
        except _Unread as exc:
            self.fw.unread.append(f"{text} ({exc})")
            return replace(rule, unsure=(f"this line isn't understood ({exc})",))

    def _matching(self, words: _Words) -> tuple[Match, Match | None, tuple[str, ...]]:
        """What a line matches, from its protocol to its end."""
        numbers: list[int] | None = None
        fixed: list[tuple[Ranges, Ranges]] | None = None
        if words.skip("object-group"):
            group = words.take()
            fixed = self._service_group(group)
            if self.groups[group][0] == "protocol":     # ports can follow, as after a protocol
                found = {low >> 16 for ranges, _ in fixed for low, _ in ranges}
                numbers, fixed = None if 0 in found else sorted(found), None
        elif words.skip("object"):
            fixed = self._service_object(words.take())
        else:
            numbers = self._protocols(words.take())

        with_ports = fixed is None and numbers is not None and WITH_PORTS.issuperset(numbers)
        arrives = words.take() if words.skip("ifc") else None
        why = self._who(words)
        source = self._address(words)
        from_port = self._ports_of(words) if with_ports else None
        leaves = words.take() if words.skip("ifc") else None
        why += self._who(words)
        destination = self._address(words)
        if fixed is not None:
            services = _pack(fixed)
        elif numbers is None:
            services = ((ANY_SERVICE, ANY_PORT),)
        elif with_ports:
            to_port = self._ports_of(words)
            services = ((merge(r for n in numbers
                               for r in protocol(n, ANY_PORT if to_port is None else to_port)),
                         ANY_PORT if from_port is None else from_port),)
        elif len(numbers) == 1 and numbers[0] in _ICMP_TYPES:
            services = ((self._icmp_group(numbers[0], words.take()) if words.skip("object-group")
                         else self._icmp(numbers[0], words), ANY_PORT),)
        else:
            services = ((merge(r for n in numbers for r in protocol(n)), ANY_PORT),)
        why += self._after(words)

        most = Match(source.most, destination.most, services,
                     frozenset({arrives}) if arrives else None,
                     frozenset({leaves}) if leaves else None)
        sure = None if why or not source.sure or not destination.sure else \
            replace(most, source=source.sure, destination=destination.sure)
        return most, sure, (*source.why, *destination.why, *why)

    # ---- everything else ----

    def _shown_route(self, number: str, mask: str, rest: str) -> Iterator[Route]:
        """``[110/20] via 10.0.0.3, 5w2d, inside``, maybe several, or ``is directly connected``."""
        for part in re.split(r"(?=\[\d+/)", rest):
            by = re.search(r"\bvia ([\d.]+)|directly connected", part)
            if by and (name := part.rsplit(",", 1)[-1].strip()):
                yield Route(*self._mask(number, mask), name,
                            f"by {by[1]}" if by[1] else "directly connected")

    def _interface(self, body: list[str]) -> None:
        name, level, dynamic, on, management = "", 0, False, True, False
        networks: list[tuple[int, int]] = []
        addresses: list[int] = []
        for line in body:
            match line.split():
                case ["nameif", name]:
                    pass
                case ["security-level", number]:
                    level = int(number)
                case ["ip", "address", "dhcp" | "pppoe", *rest]:
                    dynamic = True
                    if "setroute" in rest:
                        self.fw.routes.append(
                            Route(*ANY4[0], name, "the default route it is given"))
                case ["ip", "address", number, mask, *_]:
                    networks.append(self._mask(number, mask))
                    addresses.append(self._number(number))
                case ["ipv6", "address", number, *_] if "/" in number:
                    networks.append(self._mask(*number.split("/", 1)))
                    addresses.append(self._number(number.split("/", 1)[0]))
                case ["shutdown"]:
                    on = False
                case ["management-only", *_]:
                    management = True
        if dynamic and not addresses:
            # Nobody has an address in 0.0.0.0/8, so one of those can stand in for it.
            addresses.append(len(self.fw.interfaces) + 1)
        if name:
            self.fw.interfaces[name] = Interface(
                name, level, merge(networks) if on else (), tuple(addresses) if on else (),
                dynamic, management)

    def _line(self, head: str, words: list[str], body: list[str]) -> None:
        fw = self.fw
        match words:
            case ["access-group", acl, "global", *_]:
                fw.applied["", "in"] = acl
            case ["access-group", acl, "in" | "out" as way, "interface", name, *rest]:
                if "control-plane" in rest:
                    fw.to_itself[name] = acl
                else:
                    fw.applied[name, way] = acl
            case ["nat", *_]:
                fw.nat.append(self._manual_nat(_Words(words[1:]), head, len(fw.nat)))
            case ["object", "network", name, *_]:
                for line in body:
                    if line.startswith("nat "):
                        fw.nat.append(self._object_nat(name, _Words(line.split()[1:]), line))
            case ["route", interface, number, mask, via, *rest] if "tunneled" not in rest:
                fw.routes.append(Route(*self._mask(number, mask), interface, f"by {via}",
                                       int(rest[0]) if rest and rest[0].isdigit() else 1))
            case ["ipv6", "route", interface, prefix, via, *rest] if "tunneled" not in rest:
                fw.routes.append(Route(*self._mask(*prefix.split("/", 1)), interface, f"by {via}",
                                       int(rest[0]) if rest and rest[0].isdigit() else 1))
            case ["firewall", "transparent"]:
                fw.unread.append("firewall transparent (it bridges: name the interface a "
                                 "connection arrives on)")
            case ["vrf", name, *_] | ["context", name, *_]:
                fw.unread.append(f"{words[0]} {name} (its routes and rules are read as if there "
                                 "were only one table)")
            case ["router", how, *_]:
                fw.learns = tuple(dict.fromkeys((*fw.learns, _LEARNS.get(how, how))))
            case ["same-security-traffic", "permit", "inter-interface"]:
                fw.between_equals = True
            case ["same-security-traffic", "permit", "intra-interface"]:
                fw.back_out = True
            case ["http", "server", "enable", *port]:
                fw.web_port = int(port[0]) if port else 443
            case ["ssh" | "telnet" | "http" as what, number, mask, name] if name in fw.interfaces:
                fw.admin.append((what, (self._mask(number, mask),), name))
            case ["ssh" | "telnet" | "http" as what, prefix, name] if "/" in prefix:
                fw.admin.append((what, (self._mask(*prefix.split("/", 1)),), name))
            case ["icmp", "permit" | "deny" as what, *rest]:
                self._ping(what, _Words(rest), ICMP)
            case ["ipv6", "icmp", "permit" | "deny" as what, *rest]:
                self._ping(what, _Words(rest), ICMP6)
            case ["ip", "local", "pool", _, ends, *_]:
                low, _, high = ends.partition("-")
                fw.vpn_pools = merge((*fw.vpn_pools, (self._number(low),
                                                      self._number(high or low))))
            case ["webvpn"]:
                fw.web_vpn = tuple(line.split()[1] for line in body if line.startswith("enable "))
            case ["crypto", "ikev1" | "ikev2", "enable", name, *_]:
                fw.ike = tuple(dict.fromkeys((*fw.ike, name)))
            case ["crypto", "map", name, _, "match", "address", acl]:
                fw.tunnels.append((name, acl))
            case ["crypto", "map", name, "interface", interface]:
                fw.tunnels = [(interface if on == name else on, acl) for on, acl in fw.tunnels]
            case ["group-policy" | "username" as what, name, "attributes"]:
                filters = [line.split()[-1] for line in body if line.startswith("vpn-filter ")]
                if filters:
                    who = name if what == "group-policy" else f"user {name}"
                    fw.vpn_filters[who] = None if filters[0] == "none" else filters[0]
                elif what == "group-policy":
                    self.inherit.append(name)
            case ["no", "sysopt", "connection", "permit-vpn"]:
                fw.vpn_skips_acls = False
            case ["management-access", name]:
                fw.managed_through_vpn = name

    def _ping(self, what: str, words: _Words, number: int) -> None:
        ranges = self._address(words).most
        kinds = _ICMP_TYPES[number]
        kind = words.take()
        if kind in kinds or kind.isdigit():
            self.fw.pings.append((what == "permit", ranges, kinds.get(kind) if kind in kinds
                                  else int(kind), words.take()))
        else:
            self.fw.pings.append((what == "permit", ranges, None, kind))

    # ---- NAT ----

    def _side(self, name: str) -> Side:
        """Addresses in the order they were written, which is how they are paired."""
        if name == "any":
            return Side(ANY)
        if name in self.groups:
            kind, _, lines = self.groups[name]
            if kind != "network":
                raise _Unread(f"group {name}")
            found: list[tuple[int, int]] = []
            for line in lines:
                if line[0] == "group-object":
                    found += self._side(line[1]).ranges
                elif line[0] == "network-object":
                    found += self._exactly(self._address(_Words(line[1:])), name)
            return Side(tuple(found))
        if ("network", name) in self.objects:
            return Side(self._exactly(self._network(name), name))
        number = self._number(name)
        return Side(((number, number),))

    @staticmethod
    def _exactly(part: _Part, name: str) -> Ranges:
        if part.why:
            raise _Unread(f"object {name}")
        return part.sure

    def _between(self, words: _Words) -> tuple[str, str]:
        """``(inside,outside)``; left out, it is every interface."""
        if not words.peek().startswith("("):
            return "any", "any"
        inside, _, outside = words.take().strip("()").partition(",")
        return inside, outside

    def _pool(self, words: _Words, *ends: str) -> str:
        """What dynamic NAT turns the source into, in words."""
        names = []
        while words.peek() and words.peek() not in ends:
            names.append(words.take())
        name = next((name for name in names if name not in ("pat-pool", "interface")), "a pool")
        if names[:1] == ["interface"]:
            return "interface"
        ranges = self._side(name).ranges
        one = len(ranges) == 1 and ranges[0][0] == ranges[0][1]
        return show_address(ranges[0][0]) if one else f"an address of {name}"

    def _manual_nat(self, words: _Words, text: str, at: int) -> Nat:
        inside, outside = self._between(words)
        nat = Nat(3 if words.skip("after-auto") else 1, inside, outside, False, text, order=(at,))
        if words.peek().isdigit():
            words.take()
        try:
            if words.take() != "source":
                raise _Unread("no source")
            static = words.take() == "static"
            source = self._side(words.take())
            nat = replace(nat, static=static)
            if not static:
                nat = replace(nat, mapped_name=self._pool(words, "destination", "service", "dns",
                                                          "inactive", "description"))
            elif not words.skip("interface"):
                nat = replace(nat, mapped=self._side(words.peek()), mapped_name=words.take())
            words.skip("ipv6")
            if words.skip("destination"):
                words.take()        # static, the only kind there is
                to = self._own_side(outside if inside == "any" else inside) \
                    if words.skip("interface") else self._side(words.take())
                nat = replace(nat, to=to, really_to=self._side(words.take()))
            if words.skip("service"):
                nat = replace(nat, **self._nat_ports(words.take(), words.take()))
            options = self._options(words)
            if "inactive" in options:
                return replace(nat, source=Side(()))
            return replace(nat, source=source, route_lookup="route-lookup" in options,
                           one_way="unidirectional" in options)
        except _Unread as exc:
            self.fw.unread.append(f"{text} ({exc})")
            return replace(nat, source=None)

    def _own_side(self, name: str) -> Side:
        own = self.fw.interfaces.get(name, Interface(name)).addresses
        if not own:
            raise _Unread(f"the address of {name}")
        return Side(tuple((a, a) for a in own[:1]))

    @staticmethod
    def _options(words: _Words) -> list[str]:
        found = []
        while words.peek() and words.peek() != "description":
            found.append(words.take())
        return found

    def _nat_ports(self, first: str, second: str) -> dict[str, tuple[Ranges, Ranges]]:
        """A service pair: ports of the source (a port forward), or ports of the destination."""
        (one, one_source), (two, two_source) = (
            self._service_object(name)[0] if name != "any" else (ANY_SERVICE, ANY_PORT)
            for name in (first, second))
        numbers = {low >> 16 for low, _ in one}
        if one_source != ANY_PORT or two_source != ANY_PORT:
            return {"source_port": (merge(r for n in numbers for r in protocol(n, one_source)),
                                    merge(r for n in numbers for r in protocol(n, two_source)))}
        return {"destination_port": (one, two)}

    def _object_nat(self, name: str, words: _Words, line: str) -> Nat:
        inside, outside = self._between(words)
        nat = Nat(2, inside, outside, False, f"object network {name}: {line}")
        try:
            static = words.take() == "static"
            source = self._side(name)
            size = sum(high - low + 1 for low, high in source.ranges)
            nat = replace(nat, static=static,
                          order=(not static, size, min(source.ranges)[0], name))
            if not static:
                return replace(nat, source=source, mapped_name=self._pool(words, "dns"))
            if not words.skip("interface"):
                nat = replace(nat, mapped=self._side(words.peek()), mapped_name=words.take())
            words.skip("ipv6")
            options = self._options(words)
            if "service" in options:
                at = options.index("service")
                number = (self._protocols(options[at + 1]) or [0])[0]
                real, mapped = (self._port(word) for word in options[at + 2:at + 4])
                nat = replace(nat, source_port=(protocol(number, ((real, real),)),
                                                protocol(number, ((mapped, mapped),))))
            return replace(nat, source=source, route_lookup="route-lookup" in options)
        except (_Unread, ValueError, IndexError) as exc:
            self.fw.unread.append(f"{nat.text} ({exc})")
            return replace(nat, source=None, order=nat.order or (True, 0, 0, name))


def _hits(text: str) -> int | None:
    found = re.search(r"\(hitcnt=(\d+)\)", text)
    return int(found[1]) if found else None


def read_config(text: str, name: str = "") -> Firewall:
    """Read a config. ``name`` replaces the hostname in it."""
    return _Reader(text, name).fw

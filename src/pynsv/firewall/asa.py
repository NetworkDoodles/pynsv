"""What a Cisco ASA or FTD does with a new connection, worked out from its config.

FTD runs the ASA's engine underneath, so one model does for both: the interface a connection
arrives on, NAT of its destination, a route, the access lists, NAT of its source.

What a config can't tell makes an answer "unsure", with the reason: the time of day, what a DNS
name stands for, who the user is, or which application Snort finds.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Literal

from .flow import Answer, Flow
from .ranges import (
    ANY4,
    ANY6,
    ANY_PORT,
    ICMP,
    ICMP6,
    TCP,
    UDP,
    WITH_PORTS,
    Ranges,
    holds,
    merge,
    network,
    show_address,
)
from .rules import Decision, Match, Packet, Rule, decide

# Inside addresses, which a routing protocol may well know a better way to than the default route.
_PRIVATE = merge(network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                      "100.64.0.0/10", "fc00::/7"))


@dataclass(frozen=True)
class Interface:
    """An interface with a name. One that gets its address by DHCP has a stand-in for it."""
    name: str
    level: int = 0
    networks: Ranges = ()
    addresses: tuple[int, ...] = ()
    dynamic: bool = False
    management: bool = False            # it forwards nothing


@dataclass(frozen=True)
class Route:
    low: int
    high: int
    interface: str
    text: str
    metric: int = 0

    @property
    def default(self) -> bool:
        return (self.low, self.high) in (ANY4[0], ANY6[0])


@dataclass(frozen=True)
class Way:
    """Where an address is, as far as the config tells."""
    interfaces: tuple[str, ...]         # none, one, or several that are worth the same
    why: str
    doubt: str = ""                     # why it may be somewhere else


@dataclass(frozen=True)
class Side:
    """Addresses of a NAT rule. The first of one side becomes the first of the other."""
    ranges: tuple[tuple[int, int], ...]

    def place(self, number: int) -> int | None:
        before = 0
        for low, high in self.ranges:
            if low <= number <= high:
                return before + number - low
            before += high - low + 1
        return None

    def at(self, place: int) -> int | None:
        for low, high in self.ranges:
            if place <= high - low:
                return low + place
            place -= high - low + 1
        return None


@dataclass(frozen=True)
class Nat:
    """A NAT rule, seen from the hosts behind it: ``source`` turns into ``mapped``."""
    section: int                        # 1 manual, 2 object, 3 manual after the object rules
    inside: str                         # the interface of the real addresses, "any" for all
    outside: str
    static: bool
    text: str
    source: Side | None = None          # None: it couldn't be read
    mapped: Side | None = None          # None: the interface's own address, or a pool
    mapped_name: str = "interface"
    to: Side | None = None              # the destination these hosts send to
    really_to: Side | None = None       # and what becomes of it
    source_port: tuple[Ranges, Ranges] | None = None        # real, mapped, for (protocol, port)
    destination_port: tuple[Ranges, Ranges] | None = None   # as sent, and what becomes of it
    route_lookup: bool = False
    one_way: bool = False
    order: tuple[object, ...] = ()

    def keeps(self, number: int) -> bool:
        """Whether it leaves this address as it is, which exempts it from the rules below."""
        place = self.source.place(number) if self.source else None
        return (self.static and self.mapped is not None and place is not None
                and self.mapped.at(place) == number
                and (not self.source_port or self.source_port[0] == self.source_port[1]))


@dataclass(frozen=True)
class _Moved:
    """What NAT made of a destination."""
    destination: int
    service: int
    leaves: str | None
    nat: Nat


@dataclass
class Firewall:
    """What a config says, ready to be asked."""
    name: str = "firewall"
    kind: Literal["ASA", "FTD"] = "ASA"
    interfaces: dict[str, Interface] = field(default_factory=dict)
    acls: dict[str, list[Rule]] = field(default_factory=dict)
    applied: dict[tuple[str, str], str] = field(default_factory=dict)   # interface, in/out -> ACL
    nat: list[Nat] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    table: bool = False                             # the IPv4 routes are its whole routing table
    learns: tuple[str, ...] = ()                    # the protocols that bring it other routes
    between_equals: bool = False                    # same-security-traffic, inter-interface
    back_out: bool = False                          # same-security-traffic, intra-interface
    admin: list[tuple[str, Ranges, str]] = field(default_factory=list)  # ssh/http/telnet, from, on
    web_port: int | None = None                     # of the firewall's own web server
    pings: list[tuple[bool, Ranges, int | None, str]] = field(default_factory=list)
    to_itself: dict[str, str] = field(default_factory=dict)             # control-plane ACLs
    web_vpn: tuple[str, ...] = ()
    ike: tuple[str, ...] = ()
    vpn_pools: Ranges = ()
    vpn_filters: dict[str, str | None] = field(default_factory=dict)    # policy or user -> ACL
    vpn_skips_acls: bool = True
    tunnels: list[tuple[str, str]] = field(default_factory=list)        # interface, crypto ACL
    managed_through_vpn: str | None = None
    people: dict[str, object] = field(default_factory=dict)             # groups of users, and tags
    unread: list[str] = field(default_factory=list)     # lines that matter and weren't understood

    # ---- the rules, as lists ----

    @cached_property
    def inbound(self) -> list[Rule]:
        """What decides as a connection comes in, on whichever interface."""
        rules = self._same_level()
        everywhere = self.applied.get(("", "in"))
        for name in sorted({*self.interfaces, *(i for i, way in self.applied if way == "in")}):
            acl = self.applied.get((name, "in")) if name else None
            if acl:
                rules += [_bound(rule, arrives=name) for rule in self._lines(acl)]
            elif name and not everywhere and (own := self.interfaces.get(name)):
                lower = frozenset(o.name for o in self.interfaces.values() if o.level <= own.level)
                rules.append(_built_in("allow", f"no access list on {name}, and it may connect to "
                                                "interfaces of a lower or the same security level",
                                       arrives=frozenset({name}), leaves=lower))
        if everywhere:
            rules += self._lines(everywhere)
        return [*rules, _built_in("block", _NOTHING)]

    @cached_property
    def outbound(self) -> list[Rule]:
        """What decides as it goes out, where an access list is applied that way."""
        listed = frozenset(name for name, way in self.applied if way == "out")
        rules = [_bound(rule, leaves=name) for name in sorted(listed)
                 for rule in self._lines(self.applied[name, "out"])]
        if listed:
            rules.append(_built_in("block", "no rule for leaving allows it", leaves=listed))
        return [*rules, _built_in("allow", "no access list for leaving")]

    @property
    def lists(self) -> dict[str, list[Rule]]:
        """Every list that traffic goes through: in, out, and those that aren't on an interface.

        VPN users can have one, and what goes to the firewall itself. If all there is to read are
        access lists, any of them could be a filter.
        """
        found = {"on the way in": self.inbound, "on the way out": self.outbound}
        alone = not self.interfaces and not self.applied
        for acl in (acl for acl in self.acls if acl not in self.applied.values()):
            if alone or acl in self.vpn_filters.values():
                found[acl] = self.vpn_filter(acl)
            elif acl in self.to_itself.values():
                found[acl] = self._to_itself(acl, "no rule for the firewall itself")
        return found

    @property
    def not_filters(self) -> list[str]:
        """The access lists that do something else, such as pick the traffic for a VPN tunnel."""
        return [acl for acl in self.acls
                if acl not in self.applied.values() and acl not in self.lists]

    @property
    def besides(self) -> dict[str, object]:
        """What decides about a connection apart from those lists, by what to call it."""
        return {
            "NAT": self.nat,
            "routes": (self.routes, self.table, self.learns),
            "the addresses of the interfaces": {
                i.name: replace(i, level=0) for i in self.interfaces.values()},
            "what the firewall itself answers": (
                self.admin, self.web_port, self.pings, self.web_vpn, self.ike, self.to_itself,
                self.managed_through_vpn),
            "the VPN, or which filter its users have": (
                self.vpn_pools, self.vpn_filters, self.vpn_skips_acls,
                [(interface, self.acls.get(acl)) for interface, acl in self.tunnels]),
            "who is in a group of users": self.people,
        }

    def vpn_filter(self, acl: str) -> list[Rule]:
        """What decides for the VPN users who have this filter."""
        return [*self._lines(acl), _built_in("block", _NOTHING)]

    def _to_itself(self, acl: str, otherwise: str) -> list[Rule]:
        """What a control-plane access list decides. It doesn't end by blocking the rest."""
        return [*self._lines(acl), _built_in("allow", otherwise)]

    def _lines(self, acl: str) -> list[Rule]:
        """An access list that is applied. If the text doesn't have it, it could say anything."""
        if acl in self.acls:
            return self.acls[acl]
        return [Rule("allow", f"access list {acl}", Match(), None, built_in=True,
                     unsure=(f"what the access list {acl} says, which isn't in the config",))]

    def _same_level(self) -> list[Rule]:
        if self.kind == "FTD":          # every interface has level 0, and the policy decides
            return []
        rules = []
        for level in sorted({i.level for i in self.interfaces.values()}):
            names = frozenset(i.name for i in self.interfaces.values() if i.level == level)
            for name in sorted(names):
                if not self.between_equals and names - {name}:
                    rules.append(_built_in(
                        "block", f"interfaces of the same security level ({level}) may not talk to "
                                 "each other here",
                        arrives=frozenset({name}), leaves=names - {name}))
                if not self.back_out:
                    rules.append(_built_in(
                        "block", "traffic may not go back out of the interface it came in by",
                        arrives=frozenset({name}), leaves=frozenset({name})))
        return rules

    # ---- routes ----

    def route(self, number: int) -> Way:
        """The interface towards an address, and why."""
        found = [r for r in self.routes if r.low <= number <= r.high]
        if not self.table or number > ANY4[0][1]:
            found += [Route(low, high, i.name, "directly connected")
                      for i in self.interfaces.values() for low, high in i.networks
                      if low <= number <= high]
        # Management-only interfaces have a routing table of their own.
        through = [r for r in found if not self._management(r.interface)]
        found = [r for r in through if not r.default] or \
            [r for r in found if self._management(r.interface) and not r.default] or through
        best = min(((r.high - r.low, r.metric) for r in found), default=None)
        chosen = [r for r in found if (r.high - r.low, r.metric) == best]
        names = tuple(dict.fromkeys(r.interface for r in chosen))
        default = all(r.default for r in chosen)
        if len(names) > 1:
            return Way(names, "", f"it has routes of equal worth on {' and '.join(names)}")
        if self.learns and default and (not chosen or holds(_PRIVATE, number)) and not (
                self.table and number <= ANY4[0][1]):
            return Way(names, "", f"it learns routes by {', '.join(self.learns)}, and a config "
                                  "doesn't show those (add what show route says)")
        return Way(names, ("the default route" if default else chosen[0].text) if chosen
                   else "no route")

    def _management(self, name: str | None) -> bool:
        return name in self.interfaces and self.interfaces[name].management

    # ---- one connection ----

    def decide(self, flow: Flow) -> Answer:
        """What happens to a new connection, in the order the firewall goes about it."""
        source, destination, service = flow.numbers(
            {i.name: i.addresses[0] for i in self.interfaces.values() if i.addresses})
        if flow.interface and self.interfaces and flow.interface not in self.interfaces:
            raise ValueError(f"{self.name} has no interface '{flow.interface}'. It has "
                             f"{', '.join(sorted(self.interfaces))}")
        arrives, why, vpn = self._arrival(source, destination, flow.interface)
        if arrives is None:
            return Answer("unsure", f"which interface {flow.source} arrives on isn't clear: {why}",
                          depends_on=("the interface it arrives on",))
        steps = [f"arrives on {arrives}{': ' if why else ''}{why}"]

        moved, doubts = self._incoming_nat(source, destination, service, flow.source_port, arrives)
        real = destination
        if moved:
            if (moved.destination, moved.service) != (destination, service):
                port = "" if moved.service == service else f" port {moved.service & 65535}"
                steps.append(f"NAT sends it on to {show_address(moved.destination)}{port}: "
                             f"{moved.nat.text}")
            real, service = moved.destination, moved.service
        elif own := next((i.name for i in self.interfaces.values()
                          if destination in i.addresses), None):
            return self._for_itself(source, destination, service, own, arrives, vpn, steps)

        way = Way((moved.leaves,), "the NAT rule says so") if moved and moved.leaves \
            else self.route(real)
        if not way.interfaces and not way.doubt and (
                self.routes or any(i.networks for i in self.interfaces.values())):
            return Answer("blocked", f"there is no route to {show_address(real)}",
                          arrives=arrives, steps=tuple(steps))
        leaves = way.interfaces[0] if len(way.interfaces) == 1 and not way.doubt else None
        if leaves:
            steps.append(f"leaves by {leaves}: {way.why}")
        if leaves == arrives and not moved and not vpn:
            if arrives in self.interfaces and self.interfaces[arrives].dynamic:
                return Answer("unsure", f"{arrives} gets its address by DHCP, and "
                                        f"{flow.destination} may be it", arrives=arrives,
                              steps=tuple(steps),
                              depends_on=(f"whether it is: if so, ask for '{arrives}' instead",))
            steps.append("that is where it came from, so it may never pass the firewall")
        for name in (arrives, leaves):
            if self._management(name):
                return Answer("blocked", f"{name} is for management only and forwards nothing",
                              arrives=arrives, leaves=leaves, steps=tuple(steps))

        packet = Packet(source, real, service, flow.source_port, arrives, leaves)
        answer = self._through_vpn(packet) if vpn and self.vpn_skips_acls \
            else self._by_rules(packet, way.doubt)
        if doubts:
            answer = replace(answer, verdict="unsure", depends_on=(*answer.depends_on, *doubts))
        if answer.verdict != "blocked":
            if leaves and (other := self._replies(moved, source, real, service, arrives, leaves)):
                answer = Answer("blocked", "NAT would send the replies by another rule than this "
                                           f"came in by, and drops it (rpf-check): {other.text}")
            elif holds(self.vpn_pools, real) and any(self.vpn_filters.values()):
                answer = replace(answer, verdict="unsure", depends_on=(
                    *answer.depends_on, "the VPN filter that user has"))
        if answer.verdict != "blocked" and leaves:
            steps += self._outgoing_nat(moved, source, destination, service, flow.source_port,
                                        arrives, leaves)
        return replace(answer, arrives=arrives, leaves=leaves, steps=tuple(steps), vpn=vpn)

    def _arrival(self, source: int, destination: int, named: str | None
                 ) -> tuple[str | None, str, bool]:
        """The interface a connection comes in by, why, and whether it comes through a VPN."""
        on, tunnel = self._tunnel(source, destination)
        if tunnel and named in (None, on):
            return on, f"from {tunnel}", True
        if named:
            return named, "", False
        way = self.route(source)
        if way.doubt or not way.interfaces:
            return None, way.doubt or way.why, False
        return way.interfaces[0], way.why, False

    def _by_rules(self, packet: Packet, doubt: str = "") -> Answer:
        came, went = decide(self.inbound, packet), decide(self.outbound, packet)
        for decided in (came, went):
            if decided.verdict == "blocked":
                return Answer("blocked", self._reason(decided, packet), decided.rule)
        if came.verdict == went.verdict == "allowed":
            return Answer("allowed", self._reason(came, packet), came.rule)
        open_ones = [d for d in (came, went) if d.verdict == "unsure"]
        settles = [_doubt(rule, packet, doubt) for d in open_ones for rule in d.depends_on]
        rule, last = open_ones[0].rule, open_ones[0].last
        return Answer("unsure", self._reason(open_ones[0], packet), rule,
                      tuple(dict.fromkeys(settles)), last if last is not rule else None)

    def _reason(self, decided: Decision, packet: Packet) -> str:
        rule = decided.rule
        if not rule.built_in:
            said = f"{rule.label}: {rule.text}"
        elif rule.text != _NOTHING:
            said = rule.text
        elif acl := self.applied.get((packet.arrives or "", "in"), self.applied.get(("", "in"))):
            said = f"no line of {acl} matches, and an access list ends in a block"
        else:
            level = {n: f"{n} (level {i.level})" for n, i in self.interfaces.items()}
            said = (f"no access list on {packet.arrives}, and "
                    f"{level.get(packet.arrives or '', packet.arrives)} may not connect to "
                    f"{level.get(packet.leaves or '', 'a higher level')}")
        above = next(iter(decided.depends_on), rule) is not rule
        return f"if nothing above it matches, {said}" if above else said

    # ---- VPN ----

    def _tunnel(self, source: int, destination: int) -> tuple[str | None, str]:
        """The interface and the kind of VPN a source is behind, if it is behind one."""
        if holds(self.vpn_pools, source):
            on = next(iter((*self.web_vpn, *self.ike)), None) or next(
                (r.interface for r in self.routes if r.default), None)
            return on, "a VPN client" if on else ""
        for interface, acl in self.tunnels:
            for rule in self.acls.get(acl, []):
                # A crypto access list names the near side first; this comes from the far side.
                if rule.action == "allow" and rule.sure and holds(rule.sure.source, destination) \
                        and holds(rule.sure.destination, source):
                    return interface, "a site-to-site VPN"
        return None, ""

    def _through_vpn(self, packet: Packet) -> Answer:
        skips = "VPN traffic skips the interfaces' access lists (sysopt connection permit-vpn)"
        filters = set(self.vpn_filters.values())
        if not holds(self.vpn_pools, packet.source) or not filters - {None}:
            return Answer("allowed", skips)
        found: dict[str, Answer] = {}
        for acl in sorted(filters, key=str):
            if acl is None:
                found["allowed"] = Answer("allowed", skips)
                continue
            decided = decide(self.vpn_filter(acl), packet)
            found[decided.verdict] = Answer(
                decided.verdict, f"the VPN filter {acl}: {decided.rule.text}", decided.rule,
                tuple(_doubt(rule, packet) for rule in decided.depends_on))
        if len(found) == 1:
            return next(iter(found.values()))
        return Answer("unsure", "not every VPN user has the same filter",
                      depends_on=("the group policy or the name of the VPN user",))

    # ---- the firewall's own addresses ----

    def _for_itself(self, source: int, destination: int, service: int, own: str, arrives: str,
                    vpn: bool, steps: Sequence[str]) -> Answer:
        """A connection to the firewall itself, which its interfaces' access lists don't see."""
        reason, allowed, listed = self._listens(source, service, own, arrives, vpn)
        answer = Answer("allowed" if allowed else "blocked", reason)
        # What ssh, telnet and http let in comes in whatever a control-plane access list says.
        if allowed and not listed and (acl := self.to_itself.get(arrives)):
            decided = decide(self._to_itself(acl, reason),
                             Packet(source, destination, service, None, arrives))
            if decided.verdict != "allowed":
                answer = Answer(decided.verdict, f"the control-plane access list {acl}: "
                                                 f"{decided.rule.text}", decided.rule,
                                tuple(_doubt(r, None) for r in decided.depends_on))
        return replace(answer, arrives=arrives, vpn=vpn, steps=(
            *steps, f"that is {own}'s own address, so it is for the firewall itself"))

    def _listens(self, source: int, service: int, own: str, arrives: str, vpn: bool
                 ) -> tuple[str, bool, bool]:
        """Whether it answers: the reason, yes or no, and whether a list of addresses says so."""
        number, port = service >> 16, service & 65535
        manages = vpn and own == self.managed_through_vpn
        if own != arrives and not manages:
            return f"it answers on {own}'s address only to what arrives there", False, False
        if number in (ICMP, ICMP6):
            asked = [p for p in self.pings if p[3] == own]
            for allow, ranges, kind, _ in asked:
                if holds(ranges, source) and kind in (None, port >> 8):
                    return f"an icmp rule on {own}", allow, False
            return (f"{own} has icmp rules, and none matches", False, False) if asked else \
                ("it answers pings unless told not to", True, False)
        what = "ssh" if service == TCP << 16 | 22 else "telnet" if service == TCP << 16 | 23 else ""
        if port == 443 and number in (TCP, UDP) and own in self.web_vpn:
            return f"the VPN portal is on for {own}", True, False
        if number == UDP and port in (500, 4500) and own in self.ike:
            return f"IKE is on for {own}", True, False
        if number == TCP and port == self.web_port:
            what = "http"
        if not what:
            return "it doesn't listen there", False, False
        on = own if manages else arrives
        found = any(w == what and i == on and holds(ranges, source) for w, ranges, i in self.admin)
        return (f"{what} to {self.name} is {'open' if found else 'not open'} to "
                f"{show_address(source)} on {on}"), found, True

    # ---- NAT ----

    def _incoming_nat(self, source: int, destination: int, service: int, source_port: int | None,
                      arrives: str) -> tuple[_Moved | None, list[str]]:
        """What NAT makes of the destination: the first rule that matches decides."""
        doubts: list[str] = []
        for nat in self.nat:
            if nat.source is None:
                if {arrives, "any"} & {nat.inside, nat.outside}:
                    doubts.append(f"a NAT rule that isn't understood: {nat.text}")
                continue
            if nat.static and not nat.one_way and nat.outside in (arrives, "any") and (
                    moved := self._back(nat, source, destination, service, arrives)):
                return moved, doubts
            # From the real side, a rule can change the destination as well.
            if nat.to and nat.really_to and nat.inside in (arrives, "any") and \
                    _changes(nat, source, destination, service, source_port):
                place = nat.to.place(destination)
                became = nat.really_to.at(place) if place is not None else None
                if became is not None:
                    port = _shifted(service, *nat.destination_port) if nat.destination_port \
                        else service
                    out = None if nat.route_lookup or nat.outside == "any" else nat.outside
                    return _Moved(became, port, out, nat), doubts
        return None, doubts

    def _back(self, nat: Nat, source: int, destination: int, service: int, arrives: str
              ) -> _Moved | None:
        """A static rule the other way round: a connection to the translated address."""
        assert nat.source
        if nat.really_to and nat.really_to.place(source) is None:
            return None
        if nat.mapped is None:
            on = self.interfaces.get(nat.outside)
            place = 0 if on and destination in on.addresses else None
        else:
            place = nat.mapped.place(destination)
        real = nat.source.at(place) if place is not None else None
        # The port of a destination, in a rule for these hosts, is not one they listen on.
        if real is None or nat.destination_port:
            return None
        if nat.source_port:
            if not holds(nat.source_port[1], service):
                return None
            service = _shifted(service, nat.source_port[1], nat.source_port[0])
        return _Moved(real, service, None if nat.route_lookup or nat.inside == "any"
                      else nat.inside, nat)

    def _replies(self, moved: _Moved | None, source: int, real: int, service: int, arrives: str,
                 leaves: str) -> Nat | None:
        """A NAT rule that would change the replies, and isn't the one the connection came by."""
        number, port = service >> 16, service & 65535
        for nat in self.nat:
            if nat.source and nat.inside in (leaves, "any") and nat.outside in (arrives, "any") \
                    and not nat.destination_port and _changes(
                        replace(nat, to=nat.really_to), real, source, number << 16,
                        port if number in WITH_PORTS else None):
                return None if nat.keeps(real) or (moved and moved.nat is nat) else nat
        return None

    def _outgoing_nat(self, moved: _Moved | None, source: int, destination: int, service: int,
                      source_port: int | None, arrives: str, leaves: str) -> list[str]:
        for nat in self.nat:
            if nat.source and nat.inside in (arrives, "any") and nat.outside in (leaves, "any") \
                    and (_changes(nat, source, destination, service, source_port)
                         or (moved and moved.nat is nat and nat.to)):
                place = nat.source.place(source)
                became = nat.mapped.at(place) if nat.static and nat.mapped and place is not None \
                    else None
                if became == source:
                    return []
                shown = nat.mapped_name if nat.mapped_name != "interface" \
                    else f"the address of {leaves}"
                if became is not None:
                    shown = show_address(became)
                return [f"NAT changes its source to {shown}: {nat.text}"]
        return []


_NOTHING = "no rule allows it"


def _changes(nat: Nat, source: int, destination: int, service: int, source_port: int | None
             ) -> bool:
    """Whether a rule is about a packet from the hosts behind it."""
    if nat.source is None or nat.source.place(source) is None:
        return False
    if nat.to and nat.to.place(destination) is None:
        return False
    if nat.source_port and (source_port is None or not holds(
            nat.source_port[0], service >> 16 << 16 | source_port)):
        return False
    return not nat.destination_port or holds(nat.destination_port[0], service)


def _shifted(service: int, was: Ranges, now: Ranges) -> int:
    """The service that takes this one's place: ports of a range move together."""
    place, target = Side(was).place(service), Side(now)
    found = target.at(place) if place is not None else None
    return found if found is not None else target.ranges[0][0]


def _doubt(rule: Rule, packet: Packet | None, way: str = "") -> str:
    """What about a rule keeps the answer open."""
    if rule.unsure:
        return "; ".join(rule.unsure) if rule.built_in else rule.doubt
    if packet and packet.source_port is None and any(p != ANY_PORT for _, p in rule.most.services):
        return f"{rule.label}: the source port"
    return f"the interface it leaves by{': ' if way else ''}{way}"


def _bound(rule: Rule, arrives: str = "", leaves: str = "") -> Rule:
    """A line of an access list, on the interface the list is applied to."""
    def on(match: Match) -> Match:
        return replace(match, arrives=frozenset({arrives}) if arrives else match.arrives,
                       leaves=frozenset({leaves}) if leaves else match.leaves)
    return replace(rule, most=on(rule.most), sure=on(rule.sure) if rule.sure else None)


def _built_in(action: Literal["allow", "block"], text: str, arrives: frozenset[str] | None = None,
              leaves: frozenset[str] | None = None) -> Rule:
    match = Match(arrives=arrives, leaves=leaves)
    return Rule(action, text, match, match, built_in=True)

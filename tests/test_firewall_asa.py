"""What an ASA does with a connection, on small made-up configs: a rule of its engine each."""
from __future__ import annotations

import pytest

from pynsv.firewall.asa import Firewall
from pynsv.firewall.asa_config import read_config
from pynsv.firewall.flow import Flow
from pynsv.firewall.ranges import address, show_addresses

BASE = """hostname edge
interface GigabitEthernet0/0
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
interface GigabitEthernet0/1
 nameif dmz
 security-level 50
 ip address 10.0.5.1 255.255.255.0
interface GigabitEthernet0/2
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
interface GigabitEthernet0/3
 nameif lab
 security-level 50
 ip address 10.0.6.1 255.255.255.0
interface GigabitEthernet0/4
 no nameif
 shutdown
route outside 0.0.0.0 0.0.0.0 198.51.100.1 1
object network WEB
 host 10.0.5.10
object network PUBLIC_WEB
 host 198.51.100.10
"""
PC, WEB, LAB, INTERNET = "10.0.0.20", "10.0.5.10", "10.0.6.20", "203.0.113.5"


def ask(config: str | Firewall, source: str, destination: str, service: str, **more):
    firewall = config if isinstance(config, Firewall) else read_config(config)
    return firewall.decide(Flow(source, destination, service, **more))


def verdict(config: str | Firewall, source: str, destination: str, service: str, **more) -> str:
    return ask(config, source, destination, service, **more).verdict


def test_nothing_is_left_unread():
    assert read_config(BASE).unread == []
    assert read_config(BASE).name == "edge"
    assert read_config(BASE, "other").name == "other"


def test_part_of_a_config():
    """Routes and rules alone, without the interfaces they name."""
    config = ("route outside 0.0.0.0 0.0.0.0 198.51.100.1 1\nroute inside 10.0.0.0 255.0.0.0 "
              "10.0.0.2 1\naccess-list A extended permit tcp any any eq 443\n"
              "access-group A in interface inside\n")
    assert verdict(config, PC, INTERNET, "tcp/443") == "allowed"
    assert verdict(config, PC, INTERNET, "tcp/22") == "blocked"
    assert verdict(config, INTERNET, "203.0.113.99", "tcp/443") == "blocked"    # out and back in


def test_not_a_config():
    with pytest.raises(ValueError, match="not the config of an ASA"):
        read_config("interface Vlan1\n ip address 10.0.0.1 255.255.255.0\n")


# ---- security levels ----

def test_without_access_lists_the_levels_decide():
    assert verdict(BASE, PC, WEB, "tcp/22") == "allowed"
    up = ask(BASE, WEB, PC, "tcp/22")
    assert up.verdict == "blocked"
    assert "dmz (level 50) may not connect to inside (level 100)" in up.reason


def test_interfaces_of_the_same_level():
    assert verdict(BASE, WEB, LAB, "tcp/22") == "blocked"
    assert verdict(BASE + "same-security-traffic permit inter-interface\n",
                   WEB, LAB, "tcp/22") == "allowed"
    # An access list doesn't help while the firewall is told to keep them apart.
    anything = ("access-list IN extended permit ip any any\naccess-group IN in interface dmz\n")
    assert verdict(BASE + anything, WEB, LAB, "tcp/22") == "blocked"


def test_out_of_the_same_interface():
    assert verdict(BASE, PC, "10.0.0.30", "tcp/22") == "blocked"
    back = ask(BASE + "same-security-traffic permit intra-interface\n", PC, "10.0.0.30", "tcp/22")
    assert back.verdict == "allowed"
    assert "it may never pass the firewall" in back.steps[-1]


# ---- access lists ----

LISTED = BASE + """access-list DMZ_IN remark what the servers need
access-list DMZ_IN extended permit tcp object WEB any eq ssh
access-list DMZ_IN extended permit tcp any any eq www inactive
access-list DMZ_IN extended deny udp any any range 100 200 log
access-list DMZ_IN extended permit udp any any gt 99
access-group DMZ_IN in interface dmz
"""


def test_an_access_list_replaces_the_levels_and_ends_in_a_block():
    allowed = ask(LISTED, WEB, PC, "tcp/22")
    assert allowed.verdict == "allowed"
    assert allowed.rule and allowed.rule.line == 2      # the remark counts, as on the device
    assert (allowed.arrives, allowed.leaves) == ("dmz", "inside")
    inactive = ask(LISTED, WEB, PC, "tcp/80")
    assert inactive.verdict == "blocked" and "no line of DMZ_IN matches" in inactive.reason
    assert verdict(LISTED, WEB, INTERNET, "tcp/443") == "blocked"     # the level doesn't count now
    assert verdict(LISTED, WEB, PC, "udp/150") == "blocked"
    assert verdict(LISTED, WEB, PC, "udp/201") == "allowed"


def test_lines_for_every_interface_come_after_its_own():
    config = LISTED + ("access-list ALL extended permit tcp any any eq 8080\n"
                       "access-list ALL extended permit udp any any eq 150\n"
                       "access-group ALL global\n")
    assert verdict(config, WEB, PC, "tcp/8080") == "allowed"
    assert verdict(config, WEB, PC, "udp/150") == "blocked"
    assert verdict(config, PC, WEB, "tcp/22") == "blocked"      # no level to fall back on


def test_an_access_list_on_the_way_out():
    config = BASE + ("access-list OUT extended deny tcp any any eq 25\n"
                     "access-list OUT extended permit ip any any\n"
                     "access-group OUT out interface outside\n")
    assert verdict(config, PC, INTERNET, "tcp/25") == "blocked"
    assert verdict(config, PC, INTERNET, "tcp/443") == "allowed"
    assert verdict(config, PC, WEB, "tcp/25") == "allowed"


def test_an_access_list_that_is_not_in_the_text():
    answer = ask(BASE + "access-group GONE in interface dmz\n", WEB, PC, "tcp/22")
    assert answer.verdict == "unsure"
    assert answer.depends_on == ("what the access list GONE says, which isn't in the config",)


GROUPS = BASE + """object network BRANCH
 subnet 10.9.0.0 255.255.0.0
object network SOME
 range 10.0.0.20 10.0.0.29
object-group network THERE
 description where it may go
 network-object object SOME
 network-object host 10.0.0.40
 network-object 10.0.0.64 255.255.255.192
 group-object MORE
object-group network MORE
 network-object 2001:db8:5::/64
object-group service PORTS tcp
 port-object eq www
 port-object range 8000 8010
object-group service BOTH tcp-udp
 port-object eq domain
object-group service NESTED tcp
 description more of them
 group-object PORTS
 port-object eq 9000
object-group service TWICE tcp-udp
 port-object eq 7000
object-group service MIXED
 description of every kind
 service-object tcp destination eq 5000
 service-object udp source eq 7 destination range 6000 6001
 service-object icmp echo
 service-object object SVC
 group-object PORTS
 group-object TWICE
object service SVC
 service tcp destination gt 65000
object-group protocol TU
 protocol-object tcp
 protocol-object udp
object-group icmp-type PINGS
 icmp-object echo
access-list DMZ_IN extended permit tcp any object-group THERE object-group PORTS
access-list DMZ_IN extended permit object-group TU any object-group THERE object-group BOTH
access-list DMZ_IN extended permit object-group MIXED any host 10.0.0.90
access-list DMZ_IN extended permit icmp any host 10.0.0.91 object-group PINGS
access-list DMZ_IN extended permit icmp any host 10.0.0.92 unreachable
access-list DMZ_IN extended permit gre any host 10.0.0.92
access-list DMZ_IN extended permit tcp any host 10.0.0.93 object-group NESTED
access-list DMZ_IN extended permit tcp object-group THERE object-group PORTS any
access-group DMZ_IN in interface dmz
"""


@pytest.mark.parametrize("destination, service, expected", [
    ("10.0.0.20", "tcp/80", "allowed"), ("10.0.0.29", "tcp/8010", "allowed"),
    ("10.0.0.30", "tcp/80", "blocked"), ("10.0.0.40", "tcp/8000", "allowed"),
    ("10.0.0.100", "tcp/80", "allowed"), ("10.0.0.20", "tcp/8011", "blocked"),
    ("10.0.0.20", "udp/80", "blocked"), ("10.0.0.20", "udp/53", "allowed"),
    ("10.0.0.20", "tcp/53", "allowed"),
    ("10.0.0.90", "tcp/5000", "allowed"), ("10.0.0.90", "udp/6000", "unsure"),
    ("10.0.0.90", "icmp", "allowed"), ("10.0.0.90", "icmp/3", "blocked"),
    ("10.0.0.90", "tcp/65001", "allowed"), ("10.0.0.90", "tcp/8005", "allowed"),
    ("10.0.0.91", "icmp", "allowed"), ("10.0.0.91", "icmp/0", "blocked"),
    ("10.0.0.92", "icmp/3", "allowed"), ("10.0.0.92", "icmp", "blocked"),
    ("10.0.0.92", "gre", "allowed"), ("10.0.0.92", "esp", "blocked"),
    ("10.0.0.90", "tcp/7000", "allowed"), ("10.0.0.90", "udp/7000", "allowed"),
    ("10.0.0.93", "tcp/8010", "allowed"), ("10.0.0.93", "tcp/9000", "allowed"),
    ("10.0.0.93", "tcp/9001", "blocked"),
])
def test_objects_and_groups(destination, service, expected):
    assert read_config(GROUPS).unread == []
    assert verdict(GROUPS, WEB, destination, service) == expected


def test_the_source_port_is_asked_for_only_when_it_matters():
    answer = ask(GROUPS, WEB, "10.0.0.90", "udp/6000")
    assert answer.depends_on == ("DMZ_IN line 3: the source port",)
    assert verdict(GROUPS, WEB, "10.0.0.90", "udp/6000", source_port=7) == "allowed"
    assert verdict(GROUPS, WEB, "10.0.0.90", "udp/6000", source_port=8) == "blocked"


def test_the_address_of_an_interface():
    lines = "access-list X extended permit tcp any interface {} eq 22\n"
    rule, = read_config(BASE + lines.format("lab")).acls["X"]
    assert rule.sure and show_addresses(rule.sure.destination) == "10.0.6.1"
    rule, = read_config(BASE + lines.format("guest")).acls["X"]
    assert rule.sure is None
    assert rule.unsure == ("the address of guest isn't in the config",)


def test_the_lists_that_filter_traffic():
    config = VPN + EXEMPT + (
        "access-list SPLIT standard permit 10.0.0.0 255.255.255.0\n"
        "access-list USERS extended permit tcp any any eq 22\n"
        "access-list ITSELF extended permit tcp any any eq 23\n"
        "access-list ON_DMZ extended permit tcp any any eq 24\n"
        "access-list PICKS extended permit tcp any any eq 25\n"
        "group-policy STAFF attributes\n vpn-filter value USERS\n"
        " split-tunnel-network-list value SPLIT\n"
        "access-group ITSELF in interface outside control-plane\n"
        "access-group ON_DMZ in interface dmz\n")
    firewall = read_config(config)
    assert firewall.not_filters[-2:] == ["SPLIT", "PICKS"]
    assert list(firewall.lists) == ["on the way in", "on the way out", "USERS", "ITSELF"]
    assert "ON_DMZ" in {rule.acl for rule in firewall.lists["on the way in"]}
    # What no rule names is blocked for a VPN user, and not for the firewall itself.
    assert [firewall.lists[acl][-1].action for acl in ("USERS", "ITSELF")] == ["block", "allow"]
    # With nothing but access lists to read, any of them could be a filter.
    picks = "access-list PICKS extended permit tcp any any eq 25\n"
    alone = read_config(picks)
    assert alone.not_filters == [] and alone.lists["PICKS"][0].acl == "PICKS"
    for more in (BASE, "access-list A extended permit ip any any\naccess-group A global\n"):
        assert read_config(more + picks).not_filters == ["PICKS"]


def test_what_counts_as_a_line():
    config = BASE + ("access-list X remark\naccess-list X remark for the servers\n"
                     "access-list X extended permit tcp any any eq 22 inactive\n"
                     "access-list X extended permit tcp any any eq 23\n"
                     "access-list X\naccess-list X rename Y\n")
    assert [rule.line for rule in read_config(config).acls["X"]] == [4]


def test_names():
    config = BASE + ("names\nname 10.0.0.20 pc\nname 10.0.0.0 lan\n"
                     "access-list DMZ_IN extended permit tcp any host pc eq 22\n"
                     "access-list DMZ_IN extended permit tcp any lan 255.255.255.0 eq 23\n"
                     "access-group DMZ_IN in interface dmz\n")
    assert verdict(config, WEB, PC, "tcp/22") == "allowed"
    assert verdict(config, WEB, "10.0.0.99", "tcp/23") == "allowed"


def test_ipv6():
    config = BASE.replace("nameif inside\n", "nameif inside\n ipv6 address 2001:db8:1::1/64\n") \
        .replace("nameif dmz\n", "nameif dmz\n ipv6 address 2001:db8:5::1/64\n") + (
        "ipv6 route outside ::/0 2001:db8:ffff::1\n"
        "access-list DMZ_IN extended permit tcp any6 host 2001:db8:1::20 eq 22\n"
        "access-list DMZ_IN extended deny ip any4 any4\n"
        "access-list DMZ_IN extended permit tcp any any eq 23\n"
        "access-list DMZ_IN extended permit icmp6 any any echo\n"
        "access-group DMZ_IN in interface dmz\n")
    server, pc = "2001:db8:5::10", "2001:db8:1::20"
    assert verdict(config, server, pc, "tcp/22") == "allowed"
    assert verdict(config, server, "2001:db8:1::21", "tcp/22") == "blocked"
    assert verdict(config, server, pc, "tcp/23") == "allowed"
    assert verdict(config, WEB, PC, "tcp/23") == "blocked"
    assert verdict(config, server, pc, "icmp6") == "allowed"
    assert ask(config, server, "2001:db8:abcd::1", "tcp/23").leaves == "outside"
    with pytest.raises(ValueError, match="not both IPv4 or both IPv6"):
        ask(config, server, PC, "tcp/22")


# ---- what a config can't tell ----

@pytest.mark.parametrize("line, says", [
    ("permit tcp any object SITE eq 443", "object SITE stands for the DNS name www.example.com"),
    ("permit tcp any any eq 443 time-range WORK",
     "only during the time range WORK (periodic weekdays 8:00 to 17:00)"),
    ("permit tcp user EXAMPLE\\pat any any eq 443", "only for user EXAMPLE\\pat"),
    ("permit tcp security-group name Admins any any eq 443", "only for security-group name Admins"),
    ("permit tcp any object MISSING eq 443", "object MISSING isn't in the config"),
    ("permit tcp any any eq 443 something-new", "this line isn't understood ('something-new')"),
    ("permit tcp any any eq no-such-port", "this line isn't understood (port 'no-such-port')"),
    ("permit object-group MISSING any any", "this line isn't understood (group MISSING)"),
])
def test_an_answer_that_hangs_on_something_else(line, says):
    config = BASE + ("object network SITE\n fqdn v4 www.example.com\n"
                     "time-range WORK\n periodic weekdays 8:00 to 17:00\n"
                     f"access-list DMZ_IN extended {line}\n"
                     "access-list DMZ_IN extended permit tcp any any eq 22\n"
                     "access-group DMZ_IN in interface dmz\n")
    answer = ask(config, WEB, INTERNET, "tcp/443")
    assert answer.verdict == "unsure"
    assert answer.depends_on == (f"DMZ_IN line 1: {says}",)
    assert "if nothing above it matches" in answer.reason
    # Where it makes no difference, it isn't brought up. Not understood means it may be anything.
    other = ask(config, WEB, INTERNET, "tcp/22")
    assert other.verdict == "allowed"
    assert other.rule and other.rule.line == 2
    assert bool(read_config(config).unread) == ("isn't understood" in says)


@pytest.mark.parametrize("ports, opens", [
    ("", [0, 79, 80, 81, 90, 91, 65535]), ("eq 80", [80]), ("neq 80", [0, 79, 81, 90, 91, 65535]),
    ("lt 80", [0, 79]), ("gt 80", [81, 90, 91, 65535]), ("lt 0", []), ("gt 65535", []),
    ("range 80 90", [80, 81, 90]), ("range 90 80", [80, 81, 90]), ("eq 65535", [65535]),
])
def test_ports(ports, opens):
    config = BASE + (f"access-list DMZ_IN extended permit tcp any any {ports}\n"
                     "access-group DMZ_IN in interface dmz\n")
    assert read_config(config).unread == []
    assert [port for port in (0, 79, 80, 81, 90, 91, 65535)
            if verdict(config, WEB, INTERNET, f"tcp/{port}") == "allowed"] == opens


def test_groups_of_protocols():
    config = BASE + ("object-group protocol BOTH\n protocol-object tcp\n protocol-object udp\n"
                     "object-group protocol ALL\n group-object BOTH\n protocol-object ip\n"
                     "access-list DMZ_IN extended permit object-group BOTH any any eq 53\n"
                     "access-list DMZ_IN extended permit object-group ALL any host 203.0.113.9\n"
                     "access-group DMZ_IN in interface dmz\n")
    assert read_config(config).unread == []
    for service, expected in (("tcp/53", "allowed"), ("udp/53", "allowed"), ("udp/54", "blocked"),
                              ("gre", "blocked")):
        assert verdict(config, WEB, INTERNET, service) == expected
    assert verdict(config, WEB, "203.0.113.9", "gre") == "allowed"


@pytest.mark.parametrize("line, says", [
    ("permit ip object-group N any", "group N contains itself"),
    ("permit tcp any any object-group S", "group S"), ("permit object-group P any any", "group P"),
    ("permit object-group X any any", "group X"), ("permit icmp any any object-group I", "group I"),
    ("permit ip any object-group S", "group S is one of services"),     # each in the wrong place
    ("permit icmp any any object-group N", "group N"), ("permit object-group N any any", "group N"),
    ("permit tcp any any object-group I", "'object-group'"),
    ("permit tcp any any eq 65536", "port '65536'"), ("permit 256 any any", "protocol '256'"),
    ("permit icmp any any 256", "ICMP type 256"), ("permit ip any", "it ends too early"),
])
def test_a_line_that_makes_no_sense_may_mean_anything(line, says):
    groups = (("network N", "N"), ("service S tcp", "S"), ("protocol P", "P"), ("service X", "X"),
              ("icmp-type I", "I"))
    config = BASE + "".join(f"object-group {head}\n group-object {name}\n" for head, name in groups)
    config += (f"access-list DMZ_IN extended {line}\naccess-group DMZ_IN in interface dmz\n")
    answer = ask(config, WEB, INTERNET, "icmp" if "icmp" in line else "tcp/443")
    assert answer.verdict == "unsure"
    assert says in answer.depends_on[0]


def test_a_group_with_a_dns_name_still_matches_the_rest():
    config = BASE + ("object network SITE\n fqdn www.example.com\n"
                     "object-group network SITES\n network-object object SITE\n"
                     " network-object host 203.0.113.5\n"
                     "access-list DMZ_IN extended permit tcp any object-group SITES eq 443\n"
                     "access-group DMZ_IN in interface dmz\n")
    assert verdict(config, WEB, INTERNET, "tcp/443") == "allowed"
    assert verdict(config, WEB, "203.0.113.6", "tcp/443") == "unsure"
    assert verdict(config, WEB, INTERNET, "tcp/80") == "blocked"


# ---- NAT ----

PUBLISHED = BASE + """object network WEB_PUBLISHED
 host 10.0.5.10
 nat (dmz,outside) static PUBLIC_WEB
object network EVERYTHING
 subnet 0.0.0.0 0.0.0.0
 nat (any,outside) dynamic interface
access-list OUT_IN extended permit tcp any object WEB eq https
access-group OUT_IN in interface outside
"""


def test_a_published_server_is_checked_by_its_real_address():
    answer = ask(PUBLISHED, INTERNET, "198.51.100.10", "tcp/443")
    assert answer.verdict == "allowed"
    assert answer.leaves == "dmz"
    assert any("NAT sends it on to 10.0.5.10" in step for step in answer.steps)
    assert verdict(PUBLISHED, INTERNET, "198.51.100.10", "tcp/80") == "blocked"


def test_a_published_server_does_not_answer_on_its_real_address():
    """The replies would be translated, which the firewall sees coming (rpf-check)."""
    answer = ask(PUBLISHED, INTERNET, WEB, "tcp/443")
    assert answer.verdict == "blocked" and "rpf-check" in answer.reason


def test_a_general_rule_above_a_published_server_breaks_it():
    config = PUBLISHED + "nat (dmz,outside) source dynamic any interface\n"
    answer = ask(config, INTERNET, "198.51.100.10", "tcp/443")
    assert answer.verdict == "blocked" and "source dynamic any interface" in answer.reason
    after = PUBLISHED + "nat (dmz,outside) after-auto source dynamic any interface\n"
    assert verdict(after, INTERNET, "198.51.100.10", "tcp/443") == "allowed"


def test_static_rules_come_before_dynamic_ones():
    out = ask(PUBLISHED, WEB, INTERNET, "tcp/443")
    assert "changes its source to 198.51.100.10" in out.steps[-1]
    assert "changes its source to the address of outside" in ask(
        PUBLISHED, "10.0.5.11", INTERNET, "tcp/443").steps[-1]


def test_small_objects_come_before_big_ones():
    config = BASE + ("object network A_BIG\n subnet 10.0.0.0 255.255.255.0\n"
                     " nat (inside,outside) dynamic 198.51.100.20\n"
                     "object network Z_SMALL\n range 10.0.0.16 10.0.0.31\n"
                     " nat (inside,outside) dynamic 198.51.100.30\n")
    assert "198.51.100.30" in ask(config, PC, INTERNET, "tcp/443").steps[-1]
    assert "198.51.100.20" in ask(config, "10.0.0.32", INTERNET, "tcp/443").steps[-1]


FORWARD = BASE + """object service REAL
 service tcp source eq 8443
object service SEEN
 service tcp source eq 443
object service WRONG
 service tcp destination eq 5000
nat (dmz,outside) source static WEB interface service REAL SEEN
nat (dmz,outside) source static WEB interface service WRONG WRONG
object network GAME
 host 10.0.5.20
 nat (dmz,outside) static interface service udp 3000 3001
access-list OUT_IN extended permit tcp any object WEB
access-list OUT_IN extended permit udp any host 10.0.5.20 eq 3000
access-group OUT_IN in interface outside
"""


def test_port_forwards():
    assert read_config(FORWARD).unread == []
    answer = ask(FORWARD, INTERNET, "198.51.100.2", "tcp/443")
    assert answer.verdict == "allowed"
    assert any("NAT sends it on to 10.0.5.10 port 8443" in step for step in answer.steps)
    assert verdict(FORWARD, INTERNET, "198.51.100.2", "udp/3001") == "allowed"
    assert verdict(FORWARD, INTERNET, "198.51.100.2", "udp/3000") == "blocked"


def test_a_forward_of_a_destination_port_forwards_nothing():
    """A common mistake: seen from the server, the port it listens on is a source port."""
    answer = ask(FORWARD, INTERNET, "198.51.100.2", "tcp/5000")
    assert answer.verdict == "blocked" and "it doesn't listen there" in answer.reason


def test_a_forward_is_about_its_own_port():
    assert "NAT" not in str(ask(FORWARD, WEB, INTERNET, "tcp/25").steps)
    assert "NAT" not in str(ask(FORWARD, WEB, INTERNET, "tcp/25", source_port=25).steps)
    back = ask(FORWARD, WEB, INTERNET, "tcp/25", source_port=8443).steps[-1]
    assert back.startswith("NAT changes its source to the address of outside")


def test_an_address_that_keeps_its_ports_or_does_not():
    """The replies of a server have to leave with the port the connection came in for."""
    config = BASE + ("object service REAL\n service tcp source eq 8443\n"
                     "object service SEEN\n service tcp source eq 443\n"
                     "nat (dmz,outside) source static WEB WEB service REAL {}\n"
                     "access-list OUT_IN extended permit tcp any object WEB\n"
                     "access-group OUT_IN in interface outside\n")
    assert verdict(config.format("REAL"), INTERNET, WEB, "tcp/8443") == "allowed"
    assert "rpf-check" in ask(config.format("SEEN"), INTERNET, WEB, "tcp/8443").reason
    assert verdict(config.format("SEEN"), INTERNET, WEB, "tcp/443") == "allowed"


def test_nat_for_any_interface_leaves_the_way_to_the_routes():
    config = BASE + ("nat (any,outside) source static WEB PUBLIC_WEB\n"
                     "access-list OUT_IN extended permit tcp any object WEB\n"
                     "access-group OUT_IN in interface outside\n")
    answer = ask(config, INTERNET, "198.51.100.10", "tcp/80")
    assert (answer.verdict, answer.leaves) == ("allowed", "dmz")
    # Without route-lookup it's the interface of the rule, wherever the address may be.
    config = BASE + ("object network LAB_PC\n host 10.0.6.20\n"
                     "nat (inside,outside) source static any any destination static LAB_PC LAB_PC")
    assert ask(config, PC, LAB, "tcp/80").leaves == "outside"
    assert ask(config + " route-lookup\n", PC, LAB, "tcp/80").leaves == "lab"


def test_sending_every_dns_question_to_one_server():
    config = BASE + ("object network DNS\n host 10.0.5.53\n"
                     "object network THEIRS\n host 192.0.2.53\n"
                     "object service ASKED\n service udp destination eq 53\n"
                     "object service ANSWERED\n service udp destination eq 5353\n"
                     "nat (inside,dmz) source dynamic any interface destination static THEIRS DNS "
                     "service ASKED ANSWERED\n")
    answer = ask(config, PC, "192.0.2.53", "udp/53")
    assert (answer.verdict, answer.leaves) == ("allowed", "dmz")
    assert answer.steps[1].startswith("NAT sends it on to 10.0.5.53 port 5353: ")
    assert answer.steps[-1].startswith("NAT changes its source to the address of dmz: ")
    assert ask(config, PC, "192.0.2.53", "udp/54").leaves == "outside"
    assert ask(config, PC, "192.0.2.54", "udp/53").leaves == "outside"


def test_a_rule_that_changes_both_ends():
    config = BASE + ("object network LAN\n subnet 10.0.0.0 255.255.255.0\n"
                     "object network LAN_THERE\n subnet 192.0.2.0 255.255.255.0\n"
                     "object network THEM\n subnet 10.0.0.0 255.255.255.0\n"
                     "object network THEM_HERE\n subnet 198.18.0.0 255.255.255.0\n"
                     "nat (inside,outside) source static LAN LAN_THERE "
                     "destination static THEM_HERE THEM\n"
                     "access-list OUT_IN extended permit tcp host 10.0.0.77 host 10.0.0.20 eq 22\n"
                     "access-group OUT_IN in interface outside\n")
    out = ask(config, PC, "198.18.0.77", "tcp/22")
    assert out.verdict == "allowed" and out.leaves == "outside"
    assert any("NAT sends it on to 10.0.0.77" in step for step in out.steps)
    assert "changes its source to 192.0.2.20" in out.steps[-1]
    back = ask(config, "10.0.0.77", "192.0.2.20", "tcp/22", interface="outside")
    assert back.verdict == "allowed" and back.leaves == "inside"


def test_a_group_is_translated_in_the_order_it_is_written():
    config = BASE + ("object network THREE\n range 10.0.5.20 10.0.5.22\n"
                     "object-group network LAST\n network-object host 10.0.5.9\n"
                     "object-group network REAL\n description one, three and one\n"
                     " network-object host 10.0.5.10\n network-object object THREE\n"
                     " group-object LAST\n"
                     "object network FOUR\n range 198.51.100.110 198.51.100.113\n"
                     "object-group network SEEN\n network-object host 198.51.100.101\n"
                     " network-object object FOUR\n"
                     "nat (dmz,outside) source static REAL SEEN\n")
    for real, seen in ((10, 101), (20, 110), (21, 111), (22, 112), (9, 113)):
        steps = ask(config, INTERNET, f"198.51.100.{seen}", "tcp/80").steps
        assert steps[1].startswith(f"NAT sends it on to 10.0.5.{real}: ")
        steps = ask(config, f"10.0.5.{real}", INTERNET, "tcp/80").steps
        assert steps[-1].startswith(f"NAT changes its source to 198.51.100.{seen}: ")
    assert "NAT" not in str(ask(config, INTERNET, "198.51.100.114", "tcp/80").steps)
    assert "NAT" not in str(ask(config, "10.0.5.23", INTERNET, "tcp/80").steps)


def test_a_range_of_ports_moves_together():
    config = BASE + ("object service REAL\n service tcp source range 8000 8010\n"
                     "object service SEEN\n service tcp source range 9000 9010\n"
                     "nat (dmz,any) source static WEB PUBLIC_WEB service REAL SEEN\n")
    for port, real in ((9000, 8000), (9003, 8003), (9010, 8010)):
        steps = ask(config, INTERNET, "198.51.100.10", f"tcp/{port}").steps
        assert f"NAT sends it on to 10.0.5.10 port {real}: " in steps[1]
    assert "NAT" not in str(ask(config, INTERNET, "198.51.100.10", "tcp/9011").steps)


@pytest.mark.parametrize("pool, shown", [
    ("interface", "the address of outside"), ("198.51.100.60", "198.51.100.60"),
    ("PUBLIC_WEB dns", "198.51.100.10"), ("POOL interface", "an address of POOL"),
    ("pat-pool POOL round-robin", "an address of POOL"),
])
def test_what_a_dynamic_rule_turns_the_source_into(pool, shown):
    config = BASE + ("object network POOL\n range 198.51.100.50 198.51.100.59\n"
                     "object network LAN\n subnet 10.0.0.0 255.255.255.0\n"
                     f" nat (inside,outside) dynamic {pool}\n"
                     "access-list INSIDE_IN extended permit tcp any any eq 443\n"
                     "access-group INSIDE_IN in interface inside\n")
    assert read_config(config).unread == []
    assert ask(config, PC, INTERNET, "tcp/443").steps[-1].startswith(
        f"NAT changes its source to {shown}: object network LAN: nat ")
    # What is blocked isn't translated.
    assert "NAT" not in str(ask(config, PC, INTERNET, "tcp/80").steps)


def test_nat_that_is_not_understood():
    config = BASE + "nat (inside,dmz) source static MISSING MISSING\n"
    answer = ask(config, PC, WEB, "tcp/22")
    assert answer.verdict == "unsure" and "source static MISSING" in answer.depends_on[0]
    assert verdict(config, PC, INTERNET, "tcp/22") == "unsure"
    assert verdict(config, WEB, INTERNET, "tcp/22") == "unsure"
    assert verdict(config, LAB, INTERNET, "tcp/22") == "allowed"
    assert len(read_config(config).unread) == 1
    config = BASE + "nat (guest,outside) source static any any destination static interface WEB\n"
    assert "(the address of guest)" in read_config(config).unread[0]


# ---- routes ----

ROUTED = BASE + ("same-security-traffic permit inter-interface\nrouter ospf 1\n"
                 "route lab 10.1.0.0 255.255.0.0 10.0.6.2\n")


def test_routes_a_config_does_not_show():
    unknown = ask(ROUTED, "10.2.0.9", WEB, "tcp/22")
    assert unknown.verdict == "unsure" and "learns routes by OSPF" in unknown.reason
    assert verdict(ROUTED, "10.2.0.9", WEB, "tcp/22", interface="inside") == "allowed"
    assert verdict(ROUTED, "10.1.0.9", WEB, "tcp/22") == "allowed"
    assert verdict(ROUTED, PC, INTERNET, "tcp/22") == "allowed"
    # Where it leaves by makes a difference: dmz may go to outside, and not to inside.
    onward = ask(ROUTED, WEB, "10.2.0.9", "tcp/22")
    assert onward.verdict == "unsure"
    assert onward.depends_on == ("the interface it leaves by: it learns routes by OSPF, and a "
                                 "config doesn't show those (add what show route says)",)


SHOWN = """
Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP
       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area
Gateway of last resort is 198.51.100.1 to network 0.0.0.0

S*       0.0.0.0 0.0.0.0 [1/0] via 198.51.100.1, outside
C        10.0.0.0 255.255.255.0 is directly connected, inside
L        10.0.0.1 255.255.255.255 is directly connected, inside
O        10.0.5.0 255.255.255.0 is directly connected, dmz
O E2     10.2.0.0 255.255.0.0
           [110/20] via 10.0.0.3, 5w2d, inside
O IA     10.3.0.0 255.255.0.0 [110/20] via 10.0.5.3, 00:01:07, dmz
                              [110/20] via 10.0.6.3, 00:01:07, lab
"""


def test_the_routing_table_after_the_config():
    config = ROUTED + SHOWN
    learned = ask(config, "10.2.0.9", WEB, "tcp/22")
    assert learned.verdict == "allowed" and learned.steps[0] == "arrives on inside: by 10.0.0.3"
    assert verdict(config, WEB, "10.2.0.9", "tcp/22") == "blocked"
    # The table is all there is: a static route that isn't in it isn't in use.
    assert ask(config, WEB, "10.1.0.9", "tcp/22").leaves == "outside"
    two = ask(config, "10.3.0.9", PC, "tcp/22")
    assert two.verdict == "unsure" and "routes of equal worth on dmz and lab" in two.reason


def test_the_first_address_of_a_network_is_in_it():
    config = BASE.replace("10.0.6.1 255.255.255.0", "10.0.6.1 255.255.255.254") + (
        "route inside 10.9.9.9 255.255.255.255 10.0.0.2\n"
        "route dmz 10.9.8.0 255.255.255.0 10.0.5.2\n")
    firewall = read_config(config)
    for address_, interface in (("10.0.6.0", "lab"), ("10.9.9.9", "inside"), ("10.9.8.0", "dmz"),
                                ("10.9.8.255", "dmz"), ("10.9.9.8", "outside")):
        assert firewall.route(address(address_)).interfaces == (interface,)


def test_no_route():
    config = BASE.replace("route outside 0.0.0.0 0.0.0.0 198.51.100.1 1\n", "")
    answer = ask(config, PC, INTERNET, "tcp/443")
    assert answer.verdict == "blocked" and "no route to 203.0.113.5" in answer.reason
    assert verdict(config, INTERNET, PC, "tcp/443") == "unsure"


def test_an_interface_for_management_forwards_nothing():
    config = BASE + ("interface Management0/0\n nameif mgmt\n management-only\n"
                     " security-level 100\n ip address 192.0.2.1 255.255.255.0\n"
                     "ssh 192.0.2.0 255.255.255.0 mgmt\n")
    assert "for management only" in ask(config, "192.0.2.9", WEB, "tcp/22").reason
    assert verdict(config, "192.0.2.9", "192.0.2.1", "tcp/22") == "allowed"
    # Its default route is for the firewall's own traffic, and nobody else's.
    config += "route mgmt 0.0.0.0 0.0.0.0 192.0.2.254 1\n"
    assert ask(config, PC, INTERNET, "tcp/443").leaves == "outside"
    assert ask(config, INTERNET, WEB, "tcp/443").arrives == "outside"


def test_an_interface_that_is_shut_down():
    config = BASE.replace("nameif lab\n", "nameif lab\n shutdown\n")
    assert ask(config, PC, LAB, "tcp/22").leaves == "outside"
    assert ask(config, PC, "10.0.6.1", "tcp/22").steps[-1].startswith("leaves by outside")


# ---- the firewall's own addresses ----

ITSELF = BASE + """ssh 10.0.0.0 255.255.255.0 inside
ssh version 2
http server enable 8443
http 10.0.0.20 255.255.255.255 inside
crypto ikev2 enable outside
webvpn
 enable outside
"""


@pytest.mark.parametrize("source, destination, service, expected", [
    (PC, "10.0.0.1", "tcp/22", "allowed"), (INTERNET, "198.51.100.2", "tcp/22", "blocked"),
    (PC, "10.0.0.1", "tcp/8443", "allowed"), ("10.0.0.21", "10.0.0.1", "tcp/8443", "blocked"),
    (PC, "10.0.5.1", "tcp/22", "blocked"),              # another interface's address
    (PC, "10.0.5.1", "icmp", "blocked"), (PC, "10.0.0.1", "icmp", "allowed"),
    (INTERNET, "outside", "tcp/443", "allowed"), (INTERNET, "outside", "udp/500", "allowed"),
    (INTERNET, "outside", "tcp/25", "blocked"), (INTERNET, "outside", "icmp", "allowed"),
])
def test_the_firewall_itself(source, destination, service, expected):
    answer = ask(ITSELF, source, destination, service)
    assert answer.verdict == expected
    if service in ("tcp/22", "tcp/8443") and destination in ("10.0.0.1", "198.51.100.2"):
        assert (" is open to " in answer.reason) == (expected == "allowed")
    assert "for the firewall itself" in answer.steps[-1]


def test_pings_to_the_firewall():
    config = BASE + "icmp permit host 203.0.113.5 echo outside\n"
    assert verdict(config, INTERNET, "outside", "icmp") == "allowed"
    assert verdict(config, INTERNET, "outside", "icmp/13") == "blocked"
    assert verdict(config, "203.0.113.6", "outside", "icmp") == "blocked"
    assert verdict(config, PC, "inside", "icmp") == "allowed"


@pytest.mark.parametrize("first, ping, reply", [
    ("deny any echo-reply", "allowed", "blocked"), ("deny any 8", "blocked", "allowed"),
    ("deny any", "blocked", "blocked"),
])
def test_the_first_icmp_line_that_matches_decides(first, ping, reply):
    config = BASE + f"icmp {first} outside\nicmp permit any outside\n"
    assert verdict(config, INTERNET, "outside", "icmp") == ping
    assert verdict(config, INTERNET, "outside", "icmp/0") == reply


def test_an_access_list_for_the_firewall_itself():
    config = ITSELF + ("ssh 203.0.113.0 255.255.255.0 outside\n"
                       "access-list CP extended deny ip host 203.0.113.5 any\n"
                       "access-group CP in interface outside control-plane\n")
    for service in ("udp/500", "tcp/443", "icmp"):
        assert verdict(config, INTERNET, "outside", service) == "blocked"
        assert verdict(config, "203.0.113.6", "outside", service) == "allowed"
    # What the ssh, telnet and http commands let in is let in whatever that list says.
    assert verdict(config, INTERNET, "outside", "tcp/22") == "allowed"
    # Connections through the firewall aren't its business.
    assert read_config(config).applied == {}


DHCP = BASE.replace(" ip address 198.51.100.2 255.255.255.0", " ip address dhcp setroute") \
    .replace("route outside 0.0.0.0 0.0.0.0 198.51.100.1 1\n", "") + """object service HTTPS
 service tcp source eq https
nat (dmz,outside) source static WEB interface service HTTPS HTTPS
access-list OUT_IN extended permit tcp any object WEB eq https
access-group OUT_IN in interface outside
"""


def test_an_address_by_dhcp_goes_by_the_name_of_its_interface():
    answer = ask(DHCP, INTERNET, "outside", "tcp/443")
    assert answer.verdict == "allowed" and answer.leaves == "dmz"
    guess = ask(DHCP, INTERNET, "198.51.100.77", "tcp/443")
    assert guess.verdict == "unsure" and "outside gets its address by DHCP" in guess.reason
    # Two of them are told apart.
    two = DHCP.replace(" ip address 10.0.6.1 255.255.255.0", " ip address dhcp")
    assert "that is lab's own address" in ask(two, LAB, "lab", "tcp/22", interface="lab").steps[-1]
    assert ask(two, INTERNET, "outside", "tcp/443").leaves == "dmz"


# ---- VPN ----

VPN = BASE + """ip local pool CLIENTS 10.7.0.1-10.7.0.254 mask 255.255.255.0
webvpn
 enable outside
object network LAN
 subnet 10.0.0.0 255.255.255.0
object network VPN
 subnet 10.7.0.0 255.255.255.0
object network EVERYTHING
 subnet 0.0.0.0 0.0.0.0
 nat (any,outside) dynamic interface
"""
EXEMPT = "nat (inside,outside) source static LAN LAN destination static VPN VPN no-proxy-arp " \
         "route-lookup\n"


def test_vpn_clients_skip_the_access_lists_and_need_their_nat_exemption():
    without = ask(VPN, "10.7.0.5", PC, "tcp/22")
    assert without.verdict == "blocked" and "rpf-check" in without.reason
    answer = ask(VPN + EXEMPT, "10.7.0.5", PC, "tcp/22")
    assert answer.verdict == "allowed" and "sysopt connection permit-vpn" in answer.reason
    assert verdict(VPN + EXEMPT + "no sysopt connection permit-vpn\n",
                   "10.7.0.5", PC, "tcp/22") == "blocked"
    # A rule that leaves an address alone does no harm to the replies, even one for one direction.
    assert verdict(VPN + EXEMPT.replace("\n", " unidirectional\n"),
                   "10.7.0.5", PC, "tcp/22") == "allowed"


def test_vpn_clients_arrive_where_the_vpn_is():
    assert ask(VPN + EXEMPT, "10.7.0.5", PC, "tcp/22").steps[0] == \
        "arrives on outside: from a VPN client"
    # Without a line that turns it on, that's where the default route goes.
    config = (VPN + EXEMPT).replace("webvpn\n enable outside\n", "")
    assert ask(config, "10.7.0.5", PC, "tcp/22").arrives == "outside"
    moved = VPN.replace("webvpn\n enable outside\n", "webvpn\n enable lab\n")
    assert ask(moved, "10.7.0.5", PC, "tcp/22").arrives == "lab"
    # Naming the interface doesn't make it VPN traffic.
    plain = ask(LISTED, WEB, PC, "tcp/3389", interface="dmz")
    assert (plain.verdict, plain.vpn) == ("blocked", False)
    # Traffic to the internet has the client's address changed like everyone else's.
    assert "the address of outside" in ask(VPN + EXEMPT, PC, INTERNET, "tcp/443").steps[-1]


def test_vpn_filters():
    one = VPN + EXEMPT + ("access-list VPN_F extended permit tcp any host 10.0.0.20 eq 443\n"
                          "group-policy STAFF internal\ngroup-policy STAFF attributes\n"
                          " vpn-filter value VPN_F\n")
    assert verdict(one, "10.7.0.5", PC, "tcp/443") == "allowed"
    blocked = ask(one, "10.7.0.5", PC, "tcp/22")
    assert blocked.verdict == "blocked" and "the VPN filter VPN_F" in blocked.reason
    night = ask(one.replace("eq 443", "eq 443 time-range NIGHT"), "10.7.0.5", PC, "tcp/443")
    assert night.verdict == "unsure" and "time range NIGHT" in night.depends_on[0]
    two = one + "group-policy ADMIN internal\ngroup-policy ADMIN attributes\n vpn-filter none\n"
    assert verdict(two, "10.7.0.5", PC, "tcp/443") == "allowed"
    assert verdict(two, "10.7.0.5", PC, "tcp/22") == "unsure"
    # It works in both directions, and says so for a connection to a client.
    assert verdict(one, PC, "10.7.0.5", "tcp/22") == "unsure"
    # A policy that doesn't name one has that of the default policy. A user can have their own.
    base = one.replace("STAFF attributes\n vpn-filter value VPN_F", (
        "STAFF attributes\n banner value hi\ngroup-policy DfltGrpPolicy attributes\n"
        " vpn-filter value VPN_F"))
    assert read_config(base).vpn_filters == {"DfltGrpPolicy": "VPN_F", "STAFF": "VPN_F"}
    assert verdict(base, "10.7.0.5", PC, "tcp/22") == "blocked"
    user = base + "username dana attributes\n service-type remote-access\n"
    assert verdict(user, "10.7.0.5", PC, "tcp/22") == "blocked"
    answer = ask(user + " vpn-filter none\n", "10.7.0.5", PC, "tcp/22")
    assert (answer.verdict, answer.depends_on) == \
        ("unsure", ("the group policy or the name of the VPN user",))


def test_another_site():
    config = BASE + ("access-list SITE extended permit ip 10.0.0.0 255.255.255.0 "
                     "10.8.0.0 255.255.0.0\n"
                     "crypto map VPN 10 match address SITE\ncrypto map VPN interface outside\n")
    answer = ask(config, "10.8.0.9", PC, "tcp/22")
    assert answer.verdict == "allowed"
    assert answer.steps[0] == "arrives on outside: from a site-to-site VPN"
    assert verdict(config, "10.8.0.9", WEB, "tcp/22") == "blocked"      # not in the tunnel


def test_managing_through_the_vpn():
    config = VPN + "ssh 0.0.0.0 0.0.0.0 inside\nmanagement-access inside\n"
    assert verdict(config, "10.7.0.5", "inside", "tcp/22") == "allowed"
    assert verdict(config, INTERNET, "10.0.0.1", "tcp/22") == "blocked"


def test_hit_counts():
    shown = """access-list cached ACL log flows: total 0, denied 0 (deny-flow-max 4096)
            alert-interval 300
access-list DMZ_IN; 4 elements; name hash: 0x1234abcd
access-list DMZ_IN line 1 remark what the servers need
access-list DMZ_IN line 2 extended permit tcp object WEB any eq ssh (hitcnt=7) 0x11111111
  access-list DMZ_IN line 2 extended permit tcp host 10.0.5.10 any eq ssh (hitcnt=7) 0x22222222
access-list DMZ_IN line 3 extended permit tcp any any eq www inactive (hitcnt=0) (inactive) 0x3
access-list DMZ_IN line 4 extended deny udp any any range snmp 200 log (hitcnt=0) 0x44444444
access-list DMZ_IN line 5 extended permit udp any any gt 99 (hitcnt=12) 0x55555555
"""
    rules = read_config(LISTED + shown).acls["DMZ_IN"]
    assert [(r.line, r.hits) for r in rules] == [(2, 7), (4, 0), (5, 12)]
    assert rules[0].text == "permit tcp object WEB any eq ssh"
    # The command's output can also stand alone.
    alone = read_config(shown).acls["DMZ_IN"]
    assert [(r.line, r.hits, r.unsure == ()) for r in alone] == [
        (2, 7, False), (4, 0, True), (5, 12, True)]


@pytest.mark.parametrize("source, destination, service, says", [
    ("10.0.0", PC, "tcp/22", "10.0.0"), (PC, "nowhere", "tcp/22", "nowhere"),
    (PC, WEB, "tcp", "needs a port, such as tcp/443"), (PC, WEB, "tcp/70000", "up to 65535"),
    (PC, WEB, "gre/1", "has no ports"), (PC, WEB, "http", "is not a service"),
    (PC, WEB, "icmp/300", "up to 255"), (PC, WEB, "300", "is not a service"),
    (PC, WEB, "tcp/65536", "up to 65535"), (PC, WEB, "0", "is not a service"),
    (PC, "2001:db8::1", "tcp/22", "not both IPv4 or both IPv6"),
])
def test_a_flow_that_makes_no_sense(source, destination, service, says):
    with pytest.raises(ValueError, match=says):
        ask(BASE, source, destination, service)


def test_an_interface_that_does_not_exist():
    with pytest.raises(ValueError, match="edge has no interface 'guest'. It has dmz, inside, lab"):
        ask(BASE, PC, WEB, "tcp/22", interface="guest")

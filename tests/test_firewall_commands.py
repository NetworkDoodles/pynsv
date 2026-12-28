"""pynsv flow and pynsv rules, and the packet-tracer command they hand over."""
from __future__ import annotations

import io
from pathlib import Path

import pytest

from pynsv.cli import main
from pynsv.firewall import Flow, packet_tracer

EXAMPLES = Path(__file__).parent.parent / "examples" / "firewall"
EDGE, NEW = str(EXAMPLES / "edge.cfg"), str(EXAMPLES / "edge.new.cfg")
FTD = str(Path(__file__).parent / "firewall" / "ftd.cfg")


@pytest.mark.parametrize("asked, code, first", [
    ("203.0.113.5 198.51.100.10 tcp/443", 0, "allowed: 203.0.113.5 to 198.51.100.10 tcp/443"),
    ("203.0.113.5 198.51.100.10 tcp/22", 1, "blocked: 203.0.113.5 to 198.51.100.10 tcp/22"),
    ("203.0.113.5 198.51.100.10 tcp/22 --expect blocked", 0, "blocked: "),
    ("203.0.113.5 198.51.100.10 tcp/443 --expect blocked", 1, "allowed: "),
    ("10.0.0.9 inside tcp/22", 0, "allowed: 10.0.0.9 to inside tcp/22"),
])
def test_flow(capsys, asked, code, first):
    assert main(["flow", EDGE, *asked.split()]) == code
    assert capsys.readouterr().out.startswith(first)


def test_flow_says_why_and_how_to_ask_the_firewall(capsys):
    main(["flow", EDGE, "203.0.113.5", "198.51.100.10", "tcp/443"])
    assert capsys.readouterr().out == """\
allowed: 203.0.113.5 to 198.51.100.10 tcp/443
  OUTSIDE_IN line 2: permit tcp any object WEB object-group WEB_PORTS
  on the way:
    arrives on outside: the default route
    NAT sends it on to 10.0.5.10: object network WEB: nat (dmz,outside) static WEB_PUBLIC
    leaves by dmz: the NAT rule says so
  to ask edge itself: packet-tracer input outside tcp 203.0.113.5 40000 198.51.100.10 443
"""


def test_flow_can_be_unsure(capsys):
    assert main(["flow", FTD, "10.0.10.50", "203.0.113.5", "tcp/443", "--expect", "allowed"]) == 2
    out = capsys.readouterr().out
    assert out.startswith("not sure: ")
    assert "  depends on guest-web-filtered (rule 268434436): its action in the access" in out
    assert "  otherwise DEFAULT ACTION RULE (rule 268434432): deny ip any any\n" in out
    assert out.endswith("go on to the rules below it.\n")
    assert main(["flow", FTD, "10.0.10.50", "10.0.0.9", "tcp/22", "--expect", "blocked"]) == 0


def test_rules_that_never_match(capsys):
    assert main(["rules", EDGE]) == 1
    assert capsys.readouterr().out == """\
edge (ASA): 10 rules, 2 of them can never match

Never match, so what they say doesn't happen
  DMZ_IN line 4: permit tcp object WEB object BACKUP eq 445
    after DMZ_IN line 2: deny ip any object-group INTERNAL log

Never match, and aren't needed
  GUEST_IN line 4: permit tcp any any eq https
    after GUEST_IN line 3: permit tcp any any object-group WEB_PORTS
"""
    assert main(["rules", NEW]) == 0
    assert capsys.readouterr().out == "edge (ASA): 9 rules, none found that can never match\n"


def test_what_a_change_does(capsys):
    assert main(["rules", EDGE, NEW]) == 1
    out = capsys.readouterr().out
    assert out.endswith("""
Now allowed
  DMZ_IN line 3: permit tcp any object BACKUP
    tcp from any IPv4 to 10.0.0.30, arriving on dmz
      before: DMZ_IN line 2: deny ip any object-group INTERNAL log
""")
    # The other way round, the rule that blocks it is the one that was there all along.
    assert main(["rules", NEW, EDGE]) == 1
    assert "Now blocked\n  DMZ_IN line 2: deny ip any" in capsys.readouterr().out
    assert main(["rules", EDGE, EDGE]) == 0
    assert "the rules let the same connections through" in capsys.readouterr().out


def test_the_rest_of_what_rules_can_say(capsys, tmp_path):
    text = Path(EDGE).read_text()
    old, new = tmp_path / "old.cfg", tmp_path / "new.cfg"
    old.write_text(text + (
        "access-list DMZ_IN line 1 extended permit udp any object DNS eq domain (hitcnt=5) 0x1\n"
        "access-list DMZ_IN line 5 extended permit tcp any any object-group WEB_PORTS (hitcnt=0)\n"
        "access-list OUTSIDE_IN extended permit tcp any any eq nonsense\n"))
    assert main(["rules", str(old)]) == 1
    out = capsys.readouterr().out
    assert ("Not hit since the counters were last cleared\n"
            "  DMZ_IN line 5: permit tcp any any object-group WEB_PORTS\n") in out
    assert "Not understood" in out and "eq nonsense (port 'nonsense')" in out
    new.write_text(text.replace(
        "extended permit tcp any any object-group WEB_PORTS\naccess-list GUEST_IN",
        "extended permit tcp any any object-group WEB_PORTS time-range NIGHT\naccess-list GUEST_IN")
        .replace("198.51.100.1 1", "198.51.100.9 1").replace("static WEB_PUBLIC", "static WEB"))
    assert main(["rules", EDGE, str(new)]) == 1
    out = capsys.readouterr().out
    assert "May now be blocked\n  no rule allows it\n" in out and "\nNow " not in out
    assert ("depends on DMZ_IN line 5: only during the time range NIGHT (which isn't in the "
            "config)\n") in out
    assert "\nAlso different, but not compared\n  NAT\n  routes\n" in out


def test_changes_on_an_ftd(capsys, tmp_path):
    new = tmp_path / "new.cfg"
    text = Path(FTD).read_text()

    def told(was: str, now: str) -> str:
        assert text.count(was) == 1
        new.write_text(text.replace(was, now))
        assert main(["rules", FTD, str(new)]) == 1
        return capsys.readouterr().out

    # What is still up to the same rule isn't a change. The ports that are gone are.
    guest = "permit tcp ifc guest any ifc outside any"
    out = told(guest, f"{guest} eq https")
    assert "1 change\n\nMay now be blocked\n  DEFAULT ACTION RULE (rule 268434432)" in out
    assert "      before: guest-web-filtered (rule 268434436): permit tcp" in out
    assert "depends on" not in out and "unless" not in out      # it says it is up to Snort already
    assert "What the policy does with a permit isn't in the config" in out
    portal = "permit tcp ifc guest any ifc inside object PORTAL eq 8443"
    out = told(portal, portal.replace("object PORTAL", "10.0.0.0 255.255.255.0"))
    assert "1 change\n\nNow up to Snort\n  guest-portal (rule 268434434)" in out
    assert "      before: guest-no-internal (rule 268434435): deny ip" in out
    last = "access-list CSM_FW_ACL_ advanced permit udp ifc guest any ifc inside object DNS eq"
    out = told(last, last.replace("udp ifc guest any ifc inside object DNS eq",
                                  "tcp ifc inside any ifc outside any eq 25 rule-id 7\n" + last))
    assert "1 change\n\nBy another rule now, in Snort\n  rule 7: permit tcp" in out
    assert "      before: inside-to-internet (rule 268434437): permit ip" in out
    # A rule that is gone leaves its traffic to many others. That is one thing to read.
    old = tmp_path / "old.cfg"
    old.write_text(text.replace(last, (
        "access-list CSM_FW_ACL_ advanced permit ip any any rule-id 7\n" + last)))
    assert main(["rules", str(old), FTD]) == 1
    out = capsys.readouterr().out
    assert "By another rule now, in Snort\n  rule 7: permit ip any any\n" in out
    assert "      now: guest-portal (rule 268434434): permit tcp" in out
    # And what goes behind it only matters if Snort doesn't stop there.
    new.write_text(old.read_text().replace("object PORTAL eq 8443", "object PORTAL eq 8444"))
    assert main(["rules", str(old), str(new)]) == 1
    assert "      unless rule 7 takes it first\n" in capsys.readouterr().out
    assert main(["rules", FTD, FTD]) == 0
    assert "ftd.cfg: the same rules decide\n" in capsys.readouterr().out


def test_rules_behind_a_permit(capsys, tmp_path):
    shown = tmp_path / "shown.txt"
    lines = [("permit tcp ifc a any any", 7), ("deny tcp ifc a any any eq 80", 0),
             ("permit udp ifc a any any", 0)]
    shown.write_text("".join(
        f"access-list CSM_FW_ACL_ line {n} advanced {text} rule-id {n} (hitcnt={hits}) 0x1\n"
        for n, (text, hits) in enumerate(lines, 1)))
    assert main(["rules", str(shown)]) == 0
    assert capsys.readouterr().out == """\
firewall (FTD): 3 rules, none found that can never match

Behind a permit, so Snort decides if they are ever used
  rule 2: deny tcp ifc a any any eq 80
    after rule 1: permit tcp ifc a any any

Not hit in this list. Snort can have used them: show rule hits has its count
  rule 3: permit udp ifc a any any

A permit on an FTD means that Snort decides. The rule can be an Allow, but also a block with
reset, an interactive block or Monitor. If it goes by application, URL or user, Snort can also
go on to the rules below it.
"""


def test_long_lists_are_cut_short(capsys, tmp_path):
    old, new = tmp_path / "old.cfg", tmp_path / "new.cfg"
    opened = "".join(f"access-list DMZ_IN extended deny tcp any any eq {n}\n" for n in range(1, 8))
    text = Path(NEW).read_text()
    head, tail = text.split("access-list DMZ_IN", 1)
    old.write_text(head + opened + "access-list DMZ_IN" + tail)
    new.write_text(head + "access-list DMZ_IN extended permit tcp any any range 1 7\n" + opened
                   + "access-list DMZ_IN" + tail)
    assert main(["rules", str(old), str(new)]) == 1
    out = capsys.readouterr().out
    assert "7 changes" in out and out.count("      before: ") == 5
    assert out.endswith("    and 2 more changes\n")
    new.write_text(head + opened.replace("deny", "permit") + (
        "access-list DMZ_IN extended deny tcp any any range 1 7\naccess-list DMZ_IN") + tail)
    assert main(["rules", str(new)]) == 1
    out = capsys.readouterr().out
    assert out.count("    after DMZ_IN line ") == 5 and "    and 2 more rules\n" in out
    # Five of them is still a list to print whole.
    short = "".join(f"access-list DMZ_IN extended permit tcp any any eq {n}\n" for n in range(1, 6))
    new.write_text(head + short + (
        "access-list DMZ_IN extended deny tcp any any range 1 5\naccess-list DMZ_IN") + tail)
    assert main(["rules", str(new)]) == 1
    out = capsys.readouterr().out
    assert out.count("    after DMZ_IN line ") == 5 and "more" not in out
    old.write_text(head + short.replace("permit", "deny") + "access-list DMZ_IN" + tail)
    new.write_text(head + "access-list DMZ_IN extended permit tcp any any range 1 5\n"
                   + short.replace("permit", "deny") + "access-list DMZ_IN" + tail)
    assert main(["rules", str(old), str(new)]) == 1
    out = capsys.readouterr().out
    assert out.count("      before: ") == 5 and "more" not in out


def test_many_rules_before_snort_gets_there(capsys, tmp_path):
    old, new = tmp_path / "old.txt", tmp_path / "new.txt"
    line = "access-list CSM_FW_ACL_ advanced permit"
    first = [f"{line} ip any any rule-id {n}\n" for n in range(1, 9)]
    web = f"{line} tcp any any eq 443 rule-id 20\n"
    for count, end in ((5, 5), (8, 5)):
        old.write_text("".join(first[:count]) + web)
        new.write_text("".join(first[:count]))
        assert main(["rules", str(old), str(new)]) == 1
        out = capsys.readouterr().out
        assert out.count("      unless rule ") == end
        assert ("      and 3 more rules\n" in out) == (count == 8) and "0 more" not in out


SSH = "ssh 10.0.0.0 255.255.255.0 inside"


@pytest.mark.parametrize("was, now, what", [
    ("static WEB_PUBLIC", "static WEB", "NAT"),
    ("198.51.100.1 1", "198.51.100.9 1", "routes"),
    ("address 10.0.5.1 ", "address 10.0.5.2 ", "the addresses of the interfaces"),
    (SSH, "ssh 0.0.0.0 0.0.0.0 outside", "what the firewall itself answers"),
    (SSH, f"{SSH}\nno sysopt connection permit-vpn", "the VPN, or which filter its users have"),
    (SSH, f"{SSH}\nobject-group user STAFF\n user LOCAL\\dana", "who is in a group of users"),
])
def test_what_else_changed(capsys, tmp_path, was, now, what):
    new = tmp_path / "new.cfg"
    assert Path(EDGE).read_text().count(was) == 1
    new.write_text(Path(EDGE).read_text().replace(was, now))
    assert main(["rules", EDGE, str(new)]) == 2
    assert capsys.readouterr().out == (
        f"{EDGE} to {new}: the rules let the same connections through\n\n"
        f"Also different, but not compared\n  {what}\n")


def test_nothing_but_access_lists(capsys, tmp_path):
    old, new = tmp_path / "old.txt", tmp_path / "new.txt"
    old.write_text("access-list A extended permit tcp any any eq 22\n"
                   "access-list B extended permit tcp any any eq 23\n")
    new.write_text("access-list A extended permit tcp any any eq 2222\n"
                   "access-list C extended permit tcp any any eq 23\n")
    assert main(["rules", str(old), str(new)]) == 1
    out = capsys.readouterr().out
    assert "Now allowed\n  A line 1: permit tcp any any eq 2222\n" in out
    assert "Now blocked\n  no rule allows it\n    tcp/22 from any to any\n" in out
    assert out.endswith("Also different, but not compared\n"
                        f"  the access list B, which only {old} has\n"
                        f"  the access list C, which only {new} has\n")


def test_lists_that_filter_nothing(capsys, tmp_path):
    config = tmp_path / "edge.cfg"
    config.write_text(Path(NEW).read_text() + (
        "access-list PICKS extended deny ip any any\n"
        "access-list PICKS extended permit tcp any any eq 25\n"))
    assert main(["rules", str(config)]) == 0
    assert capsys.readouterr().out == """\
edge (ASA): 9 rules, none found that can never match

Left out, because they filter no traffic
  PICKS
"""


def test_a_line_that_is_not_understood_is_not_a_clean_answer(capsys, tmp_path):
    odd = tmp_path / "odd.cfg"
    odd.write_text(Path(NEW).read_text() + "access-list OTHER extended permit tcp any any eq odd\n")
    assert main(["rules", str(odd)]) == 2
    assert "none found that can never match" in capsys.readouterr().out
    assert main(["rules", str(odd), str(odd)]) == 2
    assert "access-list OTHER extended permit tcp any any eq odd (port 'odd')" in \
        capsys.readouterr().out


def test_a_rule_with_several_entries_is_one_rule(capsys, tmp_path):
    shown = tmp_path / "shown.txt"
    lines = [("trust tcp ifc a any any eq 80", 7, 4), ("trust tcp ifc a any any eq 81", 7, 4),
             ("deny tcp ifc a any any eq 82", 8, 0), ("deny tcp ifc a any any eq 83", 8, 0),
             ("trust tcp ifc a any any range 80 81", 9, 0), ("trust udp ifc a any any eq 53", 9, 0),
             ("trust tcp ifc a any any range 80 83", 10, 0),
             ("trust tcp ifc a any any eq 80", 10, 0)]
    shown.write_text("".join(
        f"access-list CSM_FW_ACL_ line {n} advanced {text} rule-id {number} (hitcnt={hits}) 0x1\n"
        for n, (text, number, hits) in enumerate(lines, 1)))
    assert main(["rules", str(shown)]) == 1
    assert capsys.readouterr().out == """\
firewall (FTD): 4 rules, 1 of them can never match

Never match, so what they say doesn't happen
  rule 10: trust tcp ifc a any any range 80 83
    after rule 7: trust tcp ifc a any any eq 81
    after rule 8: deny tcp ifc a any any eq 83

Not hit in this list. Snort can have used them: show rule hits has its count
  rule 8: deny tcp ifc a any any eq 83
  rule 9: trust udp ifc a any any eq 53
"""


def test_a_config_from_stdin(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(Path(NEW).read_text()))
    assert main(["rules", "-"]) == 0


def test_what_is_not_a_config(capsys, tmp_path):
    other = tmp_path / "switch.cfg"
    other.write_text("interface Vlan1\n ip address 10.0.0.1 255.255.255.0\n")
    assert main(["rules", str(other)]) == 2
    assert "switch.cfg: this is not the config of an ASA or FTD" in capsys.readouterr().err
    assert main(["flow", EDGE, "10.0.0.9", "10.0.5.10", "http"]) == 2
    assert "'http' is not a service" in capsys.readouterr().err


# ---- packet-tracer ----

@pytest.mark.parametrize("flow, interface, expected", [
    (Flow("10.0.0.5", "203.0.113.5", "tcp/443"), "inside",
     "packet-tracer input inside tcp 10.0.0.5 40000 203.0.113.5 443"),
    (Flow("10.0.0.5", "203.0.113.5", "udp/53", source_port=5353), "inside",
     "packet-tracer input inside udp 10.0.0.5 5353 203.0.113.5 53"),
    (Flow("10.0.0.5", "203.0.113.5", "icmp"), "inside",
     "packet-tracer input inside icmp 10.0.0.5 8 0 203.0.113.5"),
    (Flow("2001:db8::5", "2001:db8:1::5", "tcp/443"), "inside",
     "packet-tracer input inside tcp 2001:db8::5 40000 2001:db8:1::5 443"),
    (Flow("10.0.0.5", "dmz", "tcp/22"), "dmz",
     "packet-tracer input dmz tcp 10.0.0.5 40000 10.0.5.1 22"),
    (Flow("10.0.0.5", "203.0.113.5", "gre"), "inside", None),
    (Flow("10.0.0.5", "outside", "tcp/443"), "inside", None),               # an address by DHCP
    (Flow("10.0.0.5", "203.0.113.5", "tcp/443"), "inside transmit", None),
    (Flow("10.0.0.5", "203.0.113.5", "tcp/443"), "inside\nreload", None),
    (Flow("10.0.0.5", "203.0.113.5", "tcp/443"), "", None),
])
def test_the_command(flow, interface, expected):
    own = {"dmz": 0x0A000501, "outside": 3}
    assert packet_tracer.command(flow, interface, own) == expected


def test_what_the_firewall_answers():
    allowed = packet_tracer.read(
        "Phase: 1\nType: ACCESS-LIST\nResult: ALLOW\n\nResult:\ninput-interface: guest(vrfid:0)\n"
        "input-status: up\noutput-interface: outside(vrfid:0)\nAction: allow\n")
    assert (allowed.verdict, allowed.arrives, allowed.leaves) == ("allowed", "guest", "outside")
    blocked = packet_tracer.read(
        "Phase: 7\nType: SNORT\nResult: DROP\n\nResult:\ninput-interface: guest\nAction: drop\n"
        "Drop-reason: (firewall) Blocked by the firewall preprocessor, Drop-location: frame 0x0 "
        "flow (NA)/NA\n")
    assert (blocked.verdict, blocked.reason) == (
        "blocked", "(firewall) Blocked by the firewall preprocessor")
    empty = packet_tracer.read(
        "Phase: 9\nType: INSPECT\nResult: DROP\n\nResult:\nAction: drop\n"
        "Drop-reason: (inspect-dns-invalid-pak) DNS Inspect invalid packet\n")
    assert empty.verdict == "allowed" and "for being empty" in empty.reason
    with pytest.raises(ValueError, match="not the output of packet-tracer"):
        packet_tracer.read("ERROR: % Invalid input detected at '^' marker.")

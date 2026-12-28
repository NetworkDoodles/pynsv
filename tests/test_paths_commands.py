"""What `pynsv trace` and `pynsv paths` print, and how they end."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from drawings import drawn
from pynsv.cli import main
from pynsv.models import MODELS

EXAMPLE = Path(__file__).parent.parent / "examples" / "paths"


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    """Run a command on drawings: run('trace {} r1 192.0.2.1', NETWORK) -> exit code, output"""
    monkeypatch.chdir(tmp_path)

    def command(line: str, *networks: str) -> tuple[int, str]:
        names = []
        for number, text in enumerate(networks):
            names.append(("before.json", "after.json")[number])
            drawn(text).save(names[-1])
        code = main(line.format(*names).split())
        out, err = capsys.readouterr()
        return code, out + err
    return command


NEXT = """
    r1
      Ethernet1 10.0.0.1/24
      0.0.0.0/0 static {hop}
    r2
      {port}
"""


@pytest.mark.parametrize("hop, port, code, verdict, last", [
    ("10.0.0.2", "Ethernet1 10.0.0.2/24", 1, "doesn't arrive", "no route"),
    ("10.0.0.2", "Ethernet1 10.0.0.2/24\n      192.0.2.0/24 static Null0", 1, "doesn't arrive",
     "192.0.2.0/24 static  dropped"),
    ("10.0.0.2", "Vlan2 192.0.2.1/24\n      Ethernet1 10.0.0.2/24", 0, "arrives",
     "has the address"),
    ("10.0.0.2", "Vlan2 192.0.2.9/24\n      Ethernet1 10.0.0.2/24", 0, "arrives",
     "192.0.2.0/24 connected  directly connected on Vlan2"),
    ("10.0.0.2", "Vlan2 192.0.3.1/24", 0, "leaves the snapshot",
     "0.0.0.0/0 static  to 10.0.0.2 on Ethernet1"),
    ("-", "Vlan2 192.0.3.1/24", 0, "leaves the snapshot",
     "0.0.0.0/0 static  into a VPN or another VRF"),
    ("10.0.0.2 Vxlan1", "Vlan2 192.0.3.1/24", 0, "leaves the snapshot",
     "0.0.0.0/0 static  into a VPN or another VRF, to 10.0.0.2 on Vxlan1"),
    ("10.0.0.2", "Ethernet1 10.0.0.2/24 down", 1, "doesn't arrive",
     "to 10.0.0.2 on Ethernet1, the address of r2 Ethernet1, which is down"),
    ("10.9.9.9 Ethernet1, 10.9.9.8", "Vlan2 192.0.3.1/24", 1, "doesn't arrive on some of its ways",
     "to 10.9.9.8, which it has no route to"),
    ("10.0.0.2", "10.0.0.0/24 connected Ethernet1", 2, "can't be followed to its end",
     "to 10.0.0.2 on Ethernet1, which may be r2"),
    ("Ethernet1", "10.0.0.0/24 connected Ethernet1", 2, "can't be followed to its end",
     "out on Ethernet1, which may be r2"),
    ("10.0.0.2", "Ethernet1 10.0.0.2/24\n      no routes: it timed out", 2,
     "can't be followed to its end", "its routes aren't known: it timed out"),
    ("10.0.0.2", "no answer: it timed out", 2, "can't be followed to its end",
     "to 10.0.0.2 on Ethernet1, which may be r2: it timed out"),
    ("10.0.0.2, 10.9.9.8", "no answer: it timed out", 1, "doesn't arrive on some of its ways",
     "to 10.9.9.8, which it has no route to"),
])
def test_how_a_path_ends(run, hop, port, code, verdict, last):
    ended, out = run("trace {} r1 192.0.2.1", NEXT.format(hop=hop, port=port))
    first, *_, end = out.splitlines()
    assert (ended, first) == (code, f"192.0.2.1 from r1 {verdict}" + (
        ", 2 ways" if "," in hop else ""))
    assert end.endswith(last)


def test_trace_shows_each_device_once_with_every_way_out(run):
    code, out = run("trace {} R1 10.0.30.9", """
        r1
          Ethernet1 10.0.12.1/30
          Ethernet2 10.0.13.1/30
          10.0.30.0/24 ospf 10.0.12.2 Ethernet1, 10.0.13.2 Ethernet2
        core2
          Ethernet1 10.0.12.2/30
          Ethernet3 10.0.24.1/30
          10.0.30.0/24 ospf 10.0.24.2 Ethernet3
        core3
          Ethernet1 10.0.13.2/30
          Ethernet3 10.0.34.1/30
          10.0.0.0/16 static 10.0.34.2
        r4
          Ethernet1 10.0.24.2/30
          Ethernet2 10.0.34.2/30
          Vlan30 10.0.30.1/24
    """)
    assert code == 0
    assert out == """10.0.30.9 from r1 arrives, 2 ways

  r1     10.0.30.0/24 ospf       to core2 (10.0.12.2 on Ethernet1)
                                 to core3 (10.0.13.2 on Ethernet2)
  core2  10.0.30.0/24 ospf       to r4 (10.0.24.2 on Ethernet3)
  core3  10.0.0.0/16 static      to r4 (10.0.34.2 on Ethernet3)
  r4     10.0.30.0/24 connected  directly connected on Vlan30
"""


VRF = """
    leaf1
      Vlan1 10.0.1.1/24 vrf RED
      Vlan2 10.0.2.1/24
    sw1
      no routes
    r3
      no routes: gone
"""


@pytest.mark.parametrize("line, said", [
    ("leaf2 10.0.0.1", "there is no device 'leaf2' in before.json. Did you mean leaf1?"),
    ("edge 10.0.0.1", "there is no device 'edge' in before.json"),
    ("leaf1 10.0.0.0/24", "a packet goes to one address, and 10.0.0.0/24 is more"),
    ("leaf1 leaf2", "'leaf2' is not an address"),
    ("leaf1 10.0.0.1 --vrf BLUE", "leaf1 has no routes in a VRF BLUE. It has RED and default"),
    ("r3 10.0.0.1", "the routes of r3 aren't known: gone"),
])
def test_what_trace_can_not_do_is_said_in_a_line(run, line, said):
    assert run("trace {} " + line, VRF) == (2, f"pynsv: {said}\n")


def test_trace_from_a_vrf(run):
    code, out = run("trace {} leaf1 10.0.1.9 --vrf RED", VRF)
    assert (code, out) == (0, """10.0.1.9 from leaf1 (RED) arrives

  leaf1 (RED)  10.0.1.0/24 connected  directly connected on Vlan1
""")


def test_a_switch_that_does_not_route(run, tmp_path):
    snapshot = drawn(VRF)
    snapshot.devices["sw1"].unsupported["routes"] = "it doesn't route"
    snapshot.save(tmp_path / "net.json")
    assert run("trace net.json sw1 10.0.0.1") == (2, "pynsv: sw1 has no routing table\n")


# One snapshot


def test_nothing_wrong(run):
    network = "r1\n  Vlan1 10.0.1.1/24\n  Vlan2 10.0.2.1/24\nr2\n  Vlan1 10.0.1.2/24"
    assert run("paths {}", network) == (
        0, "before.json: 5 destinations from 2 devices, nothing wrong\n")


def test_every_kind_of_fault_has_a_title(run):
    code, out = run("paths {}", """
        r1
          Ethernet1 10.0.0.1/24
          10.1.0.0/16 static 10.0.0.2
          10.2.0.0/16 static 10.0.0.3
          10.3.0.0/16 bgp 192.0.2.1
          10.4.0.0/16 static 10.0.0.4
        r2
          Ethernet1 10.0.0.2/24
        r3
          Ethernet1 10.0.0.3/24
          10.2.0.0/16 static 10.0.0.1
        r4
          Ethernet1 10.0.0.4/24 down
    """)
    # That nobody gets to 10.0.0.4 itself is what "down" means, and isn't listed.
    assert (code, out) == (1, """before.json: 9 destinations from 4 devices, 4 faults

Goes round in a loop
  round and round between r1 and r3
    10.2.0.0/16 from r1 and r3

Sent to a device that has no route for it
  at r2, no route
    10.1.0.0/16 from r1

Sent to a next hop that the device has no route to
  at r1, to 192.0.2.1, which it has no route to
    10.3.0.0/16 from r1

Sent to an address on a port that is down
  at r1, to 10.0.0.4 on Ethernet1, the address of r4 Ethernet1, which is down
    10.4.0.0/16 from r1
""")


def test_what_can_not_be_seen_is_said(run):
    code, out = run("paths {}", """
        r1
          Ethernet1 10.0.0.1/24
          0.0.0.0/0 static 10.0.0.2
        r2
          10.0.0.0/24 connected Ethernet1
        r3
          no routes: it timed out
    """)
    assert (code, out) == (2, """before.json: 3 destinations from 2 devices, nothing wrong \
that can be seen

Not followed, because it can't be told which device has the next hop
  at r1, to 10.0.0.2 on Ethernet1, which may be r2

Not read
  r3: it timed out
""")


def test_a_device_that_did_not_answer_can_be_the_next_hop(run):
    """Nothing in the snapshot is wrong. All the same, r1's packets needn't leave the network."""
    network = """
        r1
          Ethernet1 10.0.0.1/24
          0.0.0.0/0 static 10.0.0.2
        r2
          {}
    """
    code, out = run("paths {}", network.format("no answer: it timed out"))
    assert (code, out) == (2, """before.json: 3 destinations from 1 device, nothing wrong that \
can be seen

Not followed, because it can't be told which device has the next hop
  at r1, to 10.0.0.2 on Ethernet1, which may be r2

Not read
  r2: it timed out
""")
    assert run("paths {}", network.format("Ethernet1 10.0.0.3/24"))[0] == 0


def test_a_doubt_is_enough_not_to_call_it_right(run):
    """Everything was read here. All the same, nobody knows where ten of the packets go."""
    network = "r1\n  Ethernet1 10.0.0.1/24\n" + "".join(
        f"  10.{n}.0.0/16 static 10.0.0.{n}\n" for n in range(11, 21))
    network += "sw1\n  port Ethernet1\n  no routes\nr2\n  10.0.0.0/24 connected Ethernet1\n"
    code, out = run("paths {}", network)
    assert (code, out.splitlines()[-1]) == (2, "  sw1: its routes are not in the snapshot")
    lines = out.splitlines()[2:-3]
    assert lines[0] == "Not followed, because it can't be told which device has the next hop"
    assert lines[1:] == [f"  at r1, to 10.0.0.{n} on Ethernet1, which may be r2"
                         for n in range(11, 17)] + ["  and 4 more"]
    code, out = run("paths {}", network.replace("sw1\n  port Ethernet1\n  no routes\n", ""))
    assert code == 2
    assert out.splitlines() == [
        "before.json: 12 destinations from 2 devices, nothing wrong that can be seen", "", *lines]


def test_a_switch_that_does_not_route_is_not_one_of_the_devices(run, tmp_path):
    snapshot = drawn("r1\n  Vlan1 10.0.1.1/24\nsw1\n  Vlan1 10.0.1.2/24\n  no routes")
    snapshot.devices["sw1"].unsupported["routes"] = "it doesn't route"
    snapshot.save(tmp_path / "net.json")
    assert run("paths net.json") == (
        0, "net.json: 3 destinations from 1 device, nothing wrong\n")


# Two of them

HUB = "hub\n" + "".join(f"  Ethernet{n} 10.0.{n}.1/30\n  10.1.{n}.0/24 static 10.0.{n}.2\n"
                        for n in range(1, 21))


def test_nothing_changed(run):
    assert run("paths {} {}", HUB, HUB) == (
        0, "before.json to after.json: 60 destinations from 1 device, every path is the same\n")


def test_a_long_list_is_cut(run):
    before = HUB + "  0.0.0.0/0 static Null0\n"
    code, out = run("paths {} {}", before, before.replace("static 10.0.", "static 10.9."))
    assert code == 1
    assert out.splitlines()[2:] == [
        "No longer arrives (20 paths)",
        "  dropped",
        "    10.1.1.0/24, 10.1.2.0/24, 10.1.3.0/24, 10.1.4.0/24, 10.1.5.0/24, 10.1.6.0/24 and "
        "14 more from hub",
        "      10.1.1.1 before: hub, to 10.0.1.2 on Ethernet1",
        "      10.1.1.1 now:    hub"]


def test_many_different_things_are_cut_too(run):
    """The biggest group comes first, and what isn't shown is counted."""
    after = HUB.replace("10.1.7.0/24 static 10.0.7.2", "10.1.7.0/24 static 10.0.8.2")
    for n in range(1, 21):
        after = after.replace(f"static 10.0.{n}.2", f"static 10.0.{n}.3")
    code, out = run("paths {} {}", HUB, after)
    assert code == 1
    lines = [line for line in out.splitlines() if line and not line.startswith("      ")]
    assert lines[1:4] == ["Ends somewhere else (20 paths)", "  to 10.0.8.3 on Ethernet8",
                          "    10.1.7.0/24 and 10.1.8.0/24 from hub"]
    assert lines[4:6] == ["  to 10.0.1.3 on Ethernet1", "    10.1.1.0/24 from hub"]
    assert lines[-1] == "  and 7 more paths in 7 other groups, which --json lists"
    assert len(lines) == 2 + 12 * 2 + 1


def test_a_different_set_of_devices_has_a_line_of_its_own(run):
    """Up to six of those, and natural order: r2 comes before r10."""
    def network(ways: str) -> str:
        text = "core\n  Vlan1 10.0.0.254/24\n" + "".join(
            f"  10.{n}.0.0/16 {ways}\n" for n in range(1, 11))
        for r in range(1, 11):
            text += f"r{r}\n  Vlan1 10.0.0.{r}/24\n" + "".join(
                f"  10.{n}.0.0/16 static 10.0.0.254\n" for n in range(1, r + 1))
        return text
    code, out = run("paths {} {}", network("static 10.0.0.253"), network("static Null0"))
    assert code == 1
    assert out == """before.json to after.json: 22 destinations from 11 devices, 65 paths changed

No longer arrives (65 paths)
  at core, dropped
    10.1.0.0/16 from core, r1, r2, r3, r4, r5 and 5 more
    10.2.0.0/16 from core, r2, r3, r4, r5, r6 and 4 more
    10.3.0.0/16 from core, r3, r4, r5, r6, r7 and 3 more
    10.4.0.0/16 from core, r4, r5, r6, r7, r8 and 2 more
    10.5.0.0/16 from core, r5, r6, r7, r8, r9 and r10
    10.6.0.0/16 from core, r6, r7, r8, r9 and r10
    and 4 more destinations
      10.1.0.1 before: core, to 10.0.0.253 on Vlan1
      10.1.0.1 now:    core
"""


def test_six_lines_are_not_cut(run):
    network = "core\n  Vlan1 10.0.0.254/24\n" + "".join(
        f"  10.{n}.0.0/16 static {{}}\n" for n in range(1, 7))
    for r in range(1, 7):
        network += f"r{r}\n  Vlan1 10.0.0.{r}/24\n" + "".join(
            f"  10.{n}.0.0/16 static 10.0.0.254\n" for n in range(1, r + 1))
    out = run("paths {} {}", network.replace("{}", "10.0.0.253"), network.replace("{}", "Null0"))[1]
    assert out.splitlines()[-4:] == [
        "    10.5.0.0/16 from core, r5 and r6", "    10.6.0.0/16 from core and r6",
        "      10.1.0.1 before: core, to 10.0.0.253 on Vlan1",
        "      10.1.0.1 now:    core"]


WAYS = """
    r1
      Vlan1 10.0.0.1/24
      10.9.0.0/16 ospf {r1}
    r2
      Vlan1 10.0.0.2/24
      10.9.0.0/16 ospf {r2}
    r3
      Vlan1 10.0.0.3/24
      10.9.0.0/16 {r3}
"""


@pytest.mark.parametrize("r1, r2, r3, now", [
    ("10.0.0.2", "10.0.0.3", "static Null0", "r1 > r2 > r3, dropped"),
    # r3 is one step away, and two for what goes by way of r2.
    ("10.0.0.2, 10.0.0.3", "10.0.0.3", "static Null0", "r1 > r2 or r3 > r3, dropped"),
    ("10.0.0.2, 10.0.0.3", "Null0", "static Null0",
     "r1 > r2 or r3, at r2, dropped or at r3, dropped"),
    ("10.0.0.2, 192.0.2.1", "10.0.0.3", "static Null0",
     "r1 > r2 > r3, at r1, to 192.0.2.1, which it has no route to or at r3, dropped"),
    ("10.0.0.2", "10.0.0.3", "ospf 10.0.0.2", "r1 > r2 > r3 > r2 again"),
    ("10.0.0.2", "10.0.0.3, Null0", "ospf 10.0.0.2", "r1 > r2 > r3 > r2 again, dropped"),
    ("10.0.0.2, 10.0.0.3", "10.0.0.3", "ospf 10.0.0.2",
     "r1 > r2 or r3 > r3 again or r2 again"),
    ("10.0.0.2", "10.0.0.1", "static Null0", "r1 > r2 > r1 again"),
])
def test_the_way_in_a_line(run, r1, r2, r3, now):
    """Every device that is one step away, two steps, and so on."""
    after = WAYS.format(r1=r1, r2=r2, r3=r3)
    _, out = run("paths {} {}", WAYS.format(r1="Vlan9", r2="Vlan9", r3="static Vlan9"), after)
    line, = (line for line in out.splitlines() if line.startswith("      10.9.0.1 now:    r1"))
    # What is lost is in the title already. So look at it from the other side.
    _, out = run("paths {} {}", after, WAYS.format(r1="Vlan9", r2="Vlan9", r3="static Vlan9"))
    line, = (line for line in out.splitlines() if line.startswith("      10.9.0.1 before: r1"))
    assert line == f"      10.9.0.1 before: {now}"


def test_only_a_loop_comes_to_a_device_again(run):
    """r2 is two steps away as well. That r3 may send to r2 doesn't make it a loop."""
    network = """
        r1
          Vlan1 10.0.0.1/24
          10.9.0.0/16 ospf 10.0.0.2, 10.0.0.4
        r2
          Vlan1 10.0.0.2/24
          Vlan7 10.0.1.9/25
          10.9.0.0/16 ospf 10.0.0.3
        r3
          Vlan1 10.0.0.3/24
          Ethernet9 10.0.1.1/24
          10.9.0.0/16 static {}
        r4
          Vlan1 10.0.0.4/24
          10.9.0.0/16 ospf 10.0.0.2
    """
    _, out = run("paths {} {}", network.format("Null0"), network.format("10.0.1.9"))
    assert "\n      10.9.0.1 now:    r1 > r2 or r4 > r3 or r2 > r3\n" in out


def test_a_prefix_stands_for_what_is_in_it(run):
    """Unless something in it goes another way. Then it is the rest of it."""
    before = """
        r1
          Ethernet1 10.0.0.1/24
          10.0.0.0/8 static 10.0.0.9
          10.1.0.0/16 static 10.0.0.9
          10.1.1.0/24 static 10.0.0.9
          10.2.0.0/16 static 10.0.0.9
    """
    every = before.replace("static 10.0.0.9", "static 10.0.0.8")
    out = run("paths {} {}", before, every)[1]
    assert "\n    10.0.0.0/8 (the rest of it), 10.1.0.0/16 and 10.2.0.0/16 from r1\n" in out
    most = every.replace("10.1.1.0/24 static 10.0.0.8", "10.1.1.0/24 static 10.0.0.9")
    out = run("paths {} {}", before, most)[1]
    assert ("\n    10.0.0.0/8 (the rest of it), 10.1.0.0/16 (the rest of it) and 10.2.0.0/16 "
            "from r1\n") in out


def test_a_link_between_two_is_only_its_two_addresses(run):
    """So the network of the link isn't a part of 10.0.0.0/8 that could be missing."""
    network = "r1\n  Ethernet1 10.0.0.0/31\n  10.0.0.0/8 static {}\nr2\n  Ethernet1 10.0.0.1/31"
    code, out = run("paths {} {}", network.format("10.0.0.1"), network.format("Null0"))
    assert code == 1
    assert "\n    10.0.0.0/8 from r1\n      10.0.0.2 before: r1 > r2, no route\n" in out


def test_an_example_for_all_of_ipv6(run):
    network = "r1\n  Ethernet1 2001:db8::1/64\n  ::/0 static 2001:db8::{}"
    code, out = run("paths {} {}", network.format(2), network.format(3))
    assert code == 1
    assert "\n      2000:: before: r1, to 2001:db8::2 on Ethernet1\n" in out


def test_a_port_that_goes_down_is_named_once(run):
    before = """
        r1
          Ethernet1 10.0.0.1/24
          10.9.0.0/16 static 10.0.0.3
        r2
          Ethernet1 10.0.0.2/24
        r3
          Ethernet1 10.0.0.3/24
          Ethernet1 2001:db8::3/64
          Vlan9 10.9.0.1/24
    """
    down = before.replace("10.0.0.3/24", "10.0.0.3/24 down").replace("::3/64", "::3/64 down")
    code, out = run("paths {} {}", before, down)
    assert code == 1
    assert out == """before.json to after.json: 9 destinations from 3 devices, 9 paths changed

No longer arrives (8 paths)
  no route
    10.0.0.0/24 and 2001:db8::/64 from r3
      10.0.0.4 before: r3, directly connected on Ethernet1
      10.0.0.4 now:    r3
  r3 Ethernet1 is down
    10.0.0.3/32 (r3) from r1 and r2
      10.0.0.3 before: r1 > r3
      10.0.0.3 now:    r1
  at r1, to 10.0.0.3 on Ethernet1, the address of r3 Ethernet1, which is down
    10.9.0.0/24 from r1
      10.9.0.2 before: r1 > r3, directly connected on Vlan9
      10.9.0.2 now:    r1

Still doesn't arrive, but ends somewhere else (1 path)
  at r1, to 10.0.0.3 on Ethernet1, the address of r3 Ethernet1, which is down
    10.9.0.0/16 (the rest of it) from r1
      10.9.1.0 before: r1 > r3, no route
      10.9.1.0 now:    r1
"""


def test_an_address_that_a_device_gives_up(run):
    """r2 has another one now, and r1 still sends to the old one."""
    network = """
        r1
          Ethernet1 10.0.0.1/24
          10.9.0.0/24 static 10.0.0.2
        r2
          Ethernet1 10.0.0.{}/24
          Vlan9 10.9.0.1/24
    """
    code, out = run("paths {} {}", network.format(2), network.format(3))
    assert code == 1
    assert out == """before.json to after.json: 6 destinations from 2 devices, 4 paths changed

No longer arrives (3 paths)
  at r1, to 10.0.0.2 on Ethernet1, which r2 no longer has
    10.9.0.0/24 from r1
      10.9.0.2 before: r1 > r2, directly connected on Vlan9
      10.9.0.2 now:    r1
  r2 no longer has the address
    10.0.0.2/32 (r2) from r1
      10.0.0.2 before: r1 > r2
      10.0.0.2 now:    r1

Arrives now, and didn't (1 path)
  at r2, which has the address
    10.0.0.3/32 (r2) from r1
      10.0.0.3 before: r1, r2 did not have the address
      10.0.0.3 now:    r1 > r2
"""


@pytest.mark.parametrize("before, after, lines", [
    ("10.0.0.2, 10.0.0.3", "10.0.0.2", [
        "Has fewer ways (1 path)", "  1 way instead of 2",
        "    0.0.0.0/0 (everything else) from r1",
        "      1.0.0.0 before: r1, to 10.0.0.2 on Ethernet1 or to 10.0.0.3 on Ethernet1",
        "      1.0.0.0 now:    r1, to 10.0.0.2 on Ethernet1"]),
    ("10.0.0.2", "10.0.0.2, 10.0.0.3", [
        "Has more ways (1 path)", "  2 ways instead of 1",
        "    0.0.0.0/0 (everything else) from r1",
        "      1.0.0.0 before: r1, to 10.0.0.2 on Ethernet1",
        "      1.0.0.0 now:    r1, to 10.0.0.2 on Ethernet1 or to 10.0.0.3 on Ethernet1"]),
    ("Null0", "10.0.0.2", [
        "Arrives now, and didn't (1 path)", "  to 10.0.0.2 on Ethernet1",
        "    0.0.0.0/0 (everything else) from r1",
        "      1.0.0.0 before: r1, dropped",
        "      1.0.0.0 now:    r1"]),
    ("Null0", "192.0.2.1", [
        "Still doesn't arrive, but ends somewhere else (1 path)",
        "  at r1, to 192.0.2.1, which it has no route to",
        "    0.0.0.0/0 (everything else) from r1",
        "      1.0.0.0 before: r1, dropped",
        "      1.0.0.0 now:    r1"]),
    ("10.0.0.2", "10.0.0.2, 192.0.2.1", [
        "No longer arrives (1 path)",
        "  at r1, to 192.0.2.1, which it has no route to, on some of its ways",
        "    0.0.0.0/0 (everything else) from r1",
        "      1.0.0.0 before: r1, to 10.0.0.2 on Ethernet1",
        "      1.0.0.0 now:    r1, to 10.0.0.2 on Ethernet1"]),
])
def test_what_is_said_of_a_change(run, before, after, lines):
    network = "r1\n  Ethernet1 10.0.0.1/24\n  0.0.0.0/0 static {}"
    code, out = run("paths {} {}", network.format(before), network.format(after))
    assert code == 1
    assert out.splitlines()[2:] == lines


def test_nothing_that_is_known_of_changed(run):
    """Both have everything. All that is new is a doubt."""
    network = "r1\n  Ethernet1 10.0.0.1/24\n  0.0.0.0/0 static 10.0.0.2\nr2\n  {}"
    code, out = run("paths {} {}", network.format("Vlan1 10.0.0.2/24"),
                    network.format("10.0.0.0/24 connected Vlan1"))
    assert code == 2
    assert out.splitlines()[0].endswith(", no change that can be seen")
    assert "Can't be told (" in out


def test_what_could_not_be_compared_is_said(run):
    network = "r1\n  Vlan1 10.0.1.1/24\n  0.0.0.0/0 static 10.0.1.2\nr2\n  Vlan1 10.0.1.2/24\n"
    code, out = run("paths {} {}", network, network + "  no routes: it timed out")
    assert (code, out) == (2, """before.json to after.json: 4 destinations from 1 device, no \
change that can be seen

Can't be told (1 path)
  at r2, its routes aren't known
    0.0.0.0/0 (everything else) from r1
      1.0.0.0 before: r1 > r2, no route
      1.0.0.0 now:    r1 > r2

Not compared
  r2: it timed out (in after.json)
""")


@pytest.mark.parametrize("change, said", [
    (lambda snapshot: snapshot.models.update(routes=0),
     "after.json holds version 0 of the routes model, and paths need version "
     f"{MODELS['routes'].schema_version}: take a new one"),
    (lambda snapshot: snapshot.devices["r1"].features.pop("routes"),
     "after.json holds no routing tables, and paths come from those\n"
     "r1: its routes are not in the snapshot"),
    (lambda snapshot: _row(snapshot, "interfaces").pop("ipv4"),
     "the interfaces of r1 in after.json can't be read: 'ipv4' is missing"),
    (lambda snapshot: _row(snapshot, "interfaces").update(ipv4=["10.0.0.300/24"]),
     "the interfaces of r1 in after.json can't be read: '10.0.0.300' is not an address"),
    (lambda snapshot: _row(snapshot, "routes").update(prefix="10.0.0.0/99"),
     "the routes of r1 in after.json can't be read: '10.0.0.0/99' is not a prefix"),
    (lambda snapshot: _row(snapshot, "routes").update(next_hops=None),
     "the routes of r1 in after.json can't be read: 'NoneType' object is not iterable"),
])
def test_a_snapshot_that_can_not_be_used(run, tmp_path, change, said):
    snapshot = drawn("r1\n  Vlan1 10.0.1.1/24")
    snapshot.save(tmp_path / "good.json")
    change(snapshot)
    snapshot.save(tmp_path / "after.json")
    for line in ("paths after.json", "paths good.json after.json", "paths after.json good.json",
                 "trace after.json r1 10.0.0.1"):
        assert run(line) == (2, f"pynsv: {said}\n")


def _row(snapshot, feature):
    table, = snapshot.devices["r1"].features[feature].values()
    return next(iter(table.values()))


@pytest.mark.parametrize("row, feature", [
    ("lldp Ethernet1 r2", "lldp"), ("ospf Ethernet1 10.255.0.2", "ospf")])
def test_damage_in_what_tells_two_devices_apart(run, tmp_path, row, feature):
    snapshot = drawn(f"""
        r1
          Ethernet1 10.0.0.1/24
          0.0.0.0/0 static 10.0.0.2
          {row}
        r2
          Ethernet1 10.0.0.2/24
        r3
          Ethernet1 10.0.0.2/24
    """)
    _row(snapshot, feature).clear()
    snapshot.save(tmp_path / "net.json")
    code, out = run("paths net.json")
    assert code == 2
    assert out.startswith(f"pynsv: the {feature} of r1 in net.json can't be read: '")


# As JSON


def test_a_trace_as_json(run):
    code, out = run("trace {} r1 192.0.2.1 --json", NEXT.format(
        hop="10.0.0.2, Null0", port="Ethernet1 10.0.0.2/24 down"))
    assert code == 1
    assert json.loads(out) == {
        "from": {"device": "r1", "vrf": "default"}, "destination": "192.0.2.1",
        "arrives": False, "ways": 2,
        "ends": [
            {"end": "down", "device": "r1", "vrf": "default", "interface": "Ethernet1",
             "address": "10.0.0.2", "belongs_to": ["r2 Ethernet1"]},
            {"end": "dropped", "device": "r1", "vrf": "default"}],
        "hops": [{"device": "r1", "vrf": "default", "prefix": "0.0.0.0/0", "protocol": "static",
                  "next": [{"end": "down", "interface": "Ethernet1", "address": "10.0.0.2"},
                           {"end": "dropped", "interface": None, "address": None}]}]}


@pytest.mark.parametrize("hop, port, arrives", [
    ("10.0.0.2", "Vlan2 192.0.2.1/24\n      Ethernet1 10.0.0.2/24", True),
    ("10.0.0.2", "10.0.0.0/24 connected Ethernet1", None),
])
def test_whether_it_arrives_is_a_word_for_scripts(run, hop, port, arrives):
    found = json.loads(run("trace {} r1 192.0.2.1 --json", NEXT.format(hop=hop, port=port))[1])
    assert found["arrives"] is arrives
    if arrives is None:
        assert found["ends"][0]["could_be"] == ["r2"]
    else:
        assert [hop["device"] for hop in found["hops"]] == ["r1", "r2"]
        assert found["hops"][0]["next"] == [{"device": "r2", "vrf": "default",
                                             "interface": "Ethernet1", "address": "10.0.0.2"}]
        assert found["hops"][1] == {"device": "r2", "vrf": "default", "prefix": None,
                                    "protocol": None, "next": [
                                        {"end": "own", "interface": None, "address": None}]}


def test_the_example_as_json(capsys, monkeypatch):
    monkeypatch.chdir(EXAMPLE)
    assert main(["paths", "after.json", "--json"]) == 1
    found = json.loads(capsys.readouterr().out)
    assert (found["snapshot"], found["destinations"], found["not_read"], found["unsure"]) == (
        "after.json", 27, {}, [])
    assert [fault["devices"] for fault in found["faults"]] == [
        ["edge1", "spine1", "spine2"], ["edge1", "spine2"]]
    assert found["faults"][1]["paths"][0] == {"destination": "10.0.20.0/24", "from": [
        {"device": device, "vrf": "default"} for device in ("edge1", "leaf1", "spine2")]}

    assert main(["paths", "before.json", "after.json", "--json"]) == 1
    found = json.loads(capsys.readouterr().out)
    assert {key: found[key] for key in ("before", "after", "not_compared", "unsure")} == {
        "before": "before.json", "after": "after.json", "not_compared": {}, "unsure": []}
    assert [(group["kind"], group["partly"], group["ways"]) for group in found["changes"]] == [
        ("lost", True, None), ("lost", False, None), ("fewer", False, {"before": 2, "now": 1})]
    example = found["changes"][0]["example"]
    assert example["before"]["destination"] == example["now"]["destination"] == "10.0.20.2"
    assert (example["before"]["arrives"], example["now"]["arrives"]) == (True, False)


def test_what_is_missing_as_json(run):
    network = "r1\n  Vlan1 10.0.1.1/24\nr2\n  Vlan1 10.0.1.2/24\n"
    code, out = run("paths {} {} --json", network, network + "  no routes: it timed out")
    assert code == 2
    assert json.loads(out)["not_compared"] == {"r2": "it timed out (in after.json)"}
    code, out = run("paths {} --json", network + "  no routes: it timed out")
    assert code == 2
    assert json.loads(out)["not_read"] == {"r2": "it timed out"}

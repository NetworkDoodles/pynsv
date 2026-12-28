"""Checks on where packets go."""
import random
import textwrap

import pytest

from drawings import drawn
from pynsv import checks
from pynsv.checks import CheckError
from pynsv.checks._yaml import Text, parse
from pynsv.checks.paths import FEATURES, Paths, judge, read_goal
from pynsv.paths import Known, Network

FABRIC = """
    leaf1
      Vlan10     10.0.10.1/24
      Vlan30     10.0.30.1/24 vrf RED
      Ethernet1  10.1.1.1/31
      Ethernet2  10.1.2.1/31
      0.0.0.0/0    bgp 10.1.1.0 Ethernet1, 10.1.2.0 Ethernet2
      10.0.20.0/24 bgp 10.1.1.0 Ethernet1, 10.1.2.0 Ethernet2
      10.66.0.0/16 static Null0
      10.0.20.0/24 static Vxlan1 vrf RED
    spine1
      Ethernet1  10.1.1.0/31
      Ethernet2  10.1.3.0/31
      Ethernet9  10.1.9.1/31
      0.0.0.0/0    bgp 10.1.9.0 Ethernet9
      10.0.20.0/24 bgp 10.1.3.1 Ethernet2
    spine2
      Ethernet1  10.1.2.0/31
      Ethernet2  10.1.4.0/31
      Ethernet9  10.1.8.1/31
      0.0.0.0/0    bgp 10.1.8.0 Ethernet9
      10.0.20.0/24 bgp 10.1.4.1 Ethernet2
    leaf2
      Vlan20     10.0.20.1/24
      Ethernet1  10.1.3.1/31
      Ethernet2  10.1.4.1/31
      0.0.0.0/0    bgp 10.1.3.0 Ethernet1, 10.1.4.0 Ethernet2
    edge1
      Ethernet1  10.1.9.0/31
      Ethernet2  10.1.8.0/31
      Ethernet3  203.0.113.2/30
      0.0.0.0/0    static 203.0.113.1 Ethernet3
"""
SPINE2_LOST_IT = FABRIC.replace("      10.0.20.0/24 bgp 10.1.4.1 Ethernet2\n", "")


def load(tmp_path, block, about="devices: leaf1"):
    body = textwrap.indent(textwrap.dedent(block).strip(), "      ")
    (tmp_path / "checks.yaml").write_text(
        f"checks:\n  - name: it\n    {about}\n    paths:\n{body}\n")
    return checks.load(tmp_path / "checks.yaml")


@pytest.fixture
def made(tmp_path):
    """What a block of paths says of a network, looked at from leaf1: the outcome, and why."""
    def _made(block, network=FABRIC):
        (result,) = checks.run(load(tmp_path, block), drawn(network))
        return result.outcome, list(result.why)
    return _made


@pytest.mark.parametrize("block", [
    "10.0.20.5: arrives",
    "10.0.20.5: {arrives: true}",
    "10.0.20.5: {arrives: leaf2}",
    "10.0.20.5: {arrives: [leaf2, leaf1], ways: 2, over: [spine1, spine2]}",
    "10.0.20.5: {arrives: leaf*, over: spine*}",
    "10.0.20.5: {arrives: {not: leaf1}}",
    "10.0.20.5: {ways: {at_least: 2}, over: {includes: spine*, not: edge1}}",
    "10.0.20.5: {ways: 2}\n198.51.100.7: {ways: 2}",        # it can arrive or leave
    "10.0.20.1: {arrives: leaf2}",                      # an address the device itself has
    "10.0.10.9: {arrives: leaf1, over: none, ways: 1}",     # there without a step
    "10.1.1.0: {arrives: spine1, over: none}",
    "198.51.100.7: leaves",
    "198.51.100.7: {leaves: edge1, over: [spine1, spine2]}",
    "10.66.0.1: lost",
    "2001:db8::1: lost",
    "where: {vrf: RED}\n10.0.20.5: leaves",      # into a VPN. It isn't followed from there
    "where: {vrf: R*}\n10.0.30.7: arrives",
])
def test_a_path_that_is_what_it_must_be(made, block):
    assert made(block) == ("passed", [])


@pytest.mark.parametrize("block, said", [
    ("10.0.20.5: {arrives: leaf1}",
     "path to 10.0.20.5: arrives at leaf2, directly connected on Vlan20, not leaf1"),
    ("10.0.20.5: {arrives: {not: leaf2}}",
     "path to 10.0.20.5: arrives at leaf2, directly connected on Vlan20, and must not be"),
    ("10.0.20.5: leaves", "path to 10.0.20.5: arrives at leaf2, directly connected on Vlan20, "
                          "and must leave the snapshot"),
    ("10.0.20.1: lost", "path to 10.0.20.1: arrives at leaf2, which has the address, and must be "
                        "lost"),
    ("198.51.100.7: arrives", "path to 198.51.100.7: leaves at edge1, to 203.0.113.1 on Ethernet3, "
                              "and must arrive"),
    ("198.51.100.7: lost", "path to 198.51.100.7: leaves at edge1, to 203.0.113.1 on Ethernet3, "
                           "and must be lost"),
    ("198.51.100.7: {leaves: leaf*}",
     "path to 198.51.100.7: leaves at edge1, to 203.0.113.1 on Ethernet3, not leaf*"),
    ("10.0.20.5: {ways: 4}", "path to 10.0.20.5: has 2 ways, not 4"),
    ("10.0.10.9: {ways: {at_least: 2}}", "path to 10.0.10.9: has 1 way, not at least 2"),
    ("10.0.20.5: {over: spine1}", "path to 10.0.20.5: goes over spine1 and spine2, not spine1"),
    ("10.0.20.5: {over: none}",
     "path to 10.0.20.5: goes over spine1 and spine2, and must go over none"),
    ("10.0.20.5: {over: {not: [spine2, edge1]}}",
     "path to 10.0.20.5: goes over spine2, and must not"),
    ("10.0.20.5: {over: {includes: edge1}}",
     "path to 10.0.20.5: goes over spine1 and spine2, and must go over edge1"),
    ("10.0.20.5: {over: {includes: [spine1]}}",
     "path to 10.0.20.5: doesn't go over spine1 on all of its ways"),
    ("10.0.10.9: {over: spine1}", "path to 10.0.10.9: goes over no other device, not spine1"),
    # The last device isn't one that it goes over.
    ("10.0.20.5: {over: {includes: leaf2}}",
     "path to 10.0.20.5: goes over spine1 and spine2, and must go over leaf2"),
    ("where: {vrf: RED}\n10.0.30.7: lost", "path to 10.0.30.7 in VRF RED: arrives at leaf1 (RED), "
                                           "directly connected on Vlan30, and must be lost"),
    ("where: {vrf: BLUE}\n10.0.30.7: lost", "no routes in VRF BLUE"),
])
def test_a_path_that_is_not(made, block, said):
    assert made(block) == ("failed", [said])


def test_a_path_that_ends_in_the_wrong_place(made):
    # spine2 has no route to the servers left, and goes by its default route.
    assert made("10.0.20.5: {arrives: leaf2, ways: 2}", SPINE2_LOST_IT) == ("failed", [
        "path to 10.0.20.5: leaves at edge1, to 203.0.113.1 on Ethernet3, and must arrive"])


NO_DEFAULT = SPINE2_LOST_IT.replace("      0.0.0.0/0    bgp 10.1.8.0 Ethernet9\n", "")
ROUND = FABRIC.replace("static 203.0.113.1 Ethernet3", "static 10.1.9.1 Ethernet1")


def test_a_path_that_is_lost(made):
    # The number of ways and the devices are no news if one of the ways doesn't work.
    assert made("10.0.20.5: {arrives: leaf2, ways: 3, over: leaf1}", NO_DEFAULT) == ("failed", [
        "path to 10.0.20.5: lost at spine2, no route, on some of its ways"])
    assert made("10.0.20.5: {over: {not: spine2}}", NO_DEFAULT)[1] == [
        "path to 10.0.20.5: lost at spine2, no route, on some of its ways"]
    assert made("10.0.20.5: lost", NO_DEFAULT)[1] == [
        "path to 10.0.20.5: arrives at leaf2, directly connected on Vlan20, and must be lost"]
    assert made("198.51.100.7: leaves", ROUND) == ("failed", [
        "path to 198.51.100.7: goes round and round between edge1 and spine1"])
    assert made("198.51.100.7: lost", ROUND) == ("passed", [])
    down = FABRIC.replace("Ethernet1  10.1.1.0/31", "Ethernet1  10.1.1.0/31 down")
    assert made("10.1.1.0: arrives", down) == ("failed", [
        "path to 10.1.1.0: spine1 Ethernet1 is down"])


SILENT = FABRIC.replace(FABRIC[FABRIC.index("    spine2"):FABRIC.index("    leaf2")],
                        "    spine2\n      no answer: it timed out\n")
UNREAD = FABRIC.replace("    spine2\n", "    spine2\n      no routes: it was cut off\n")


BY_SPINE2 = "at leaf1, to 10.1.2.0 on Ethernet2, which may be spine2: it timed out"
BY_EDGE1 = "at edge1, to 203.0.113.1 on Ethernet3, which may be spine2: it timed out"


@pytest.mark.parametrize("block, network, said", [
    # Nobody has the next hop, and there is a device that didn't tell which addresses it has.
    ("10.0.20.5: arrives", SILENT, [BY_SPINE2]),
    ("198.51.100.7: leaves", SILENT, [BY_EDGE1, BY_SPINE2]),
    ("198.51.100.7: lost", SILENT, [BY_EDGE1, BY_SPINE2]),
    ("10.0.20.5: arrives", UNREAD, ["at spine2, its routes aren't known: it was cut off"]),
    # A path that must not go over a device can still turn out to do so.
    ("10.0.20.5: {over: {not: edge1}}", UNREAD, ["at spine2, its routes aren't known: it was cut "
                                                 "off"]),
    ("where: {vrf: RED}\n10.0.20.5: {arrives: leaf2}", FABRIC, [
        "at leaf1 (RED), into a VPN or another VRF on Vxlan1"]),
])
def test_a_path_that_can_not_be_followed_never_passes(made, block, network, said):
    address = block.rpartition("\n")[2].partition(":")[0]
    vrf = " in VRF RED" if "RED" in block else ""
    assert made(block, network) == ("not_checked", [f"path to {address}{vrf}: {one}"
                                                     for one in said])


def test_a_baseline_knows_the_addresses_of_a_device_that_does_not_answer(tmp_path):
    listed = load(tmp_path, "198.51.100.7: {leaves: edge1}", "devices: [leaf1, spine1]")
    planned = {name: listed for name in ("leaf1", "spine1")}

    def outcomes(*snapshots):
        return [(one.outcome, *one.why) for one in checks.make(planned, *map(drawn, snapshots))]

    assert outcomes(SILENT) == [
        ("not_checked", f"path to 198.51.100.7: {BY_EDGE1}", f"path to 198.51.100.7: {BY_SPINE2}"),
        ("not_checked", f"path to 198.51.100.7: {BY_EDGE1}")]
    # The next hop of leaf1 is spine2, and the one of edge1 isn't.
    assert outcomes(SILENT, FABRIC) == [
        ("not_checked", "path to 198.51.100.7: at spine2, its routes aren't known: it timed out"),
        ("passed",)]
    no_routes = "\n".join(line for name in ("leaf1", "spine2") for line in (
        f"    {name}", "      no routes"))
    assert outcomes(SILENT, no_routes)[1] == ("not_checked", f"path to 198.51.100.7: {BY_EDGE1}")


def test_what_is_known_to_be_wrong_is_said_with_a_doubt_beside_it(made):
    assert made("10.0.20.5: {arrives: leaf1, over: {not: spine1}}", UNREAD) == ("failed", [
        "path to 10.0.20.5: arrives at leaf2, directly connected on Vlan20, not leaf1",
        "path to 10.0.20.5: goes over spine1, and must not",
        "path to 10.0.20.5: at spine2, its routes aren't known: it was cut off"])


def test_the_rest_of_a_path_that_can_not_be_followed_is_left_open(made):
    """There are two ways as far as it goes, and one of them could fork."""
    doubt = ["path to 10.0.20.5: at spine2, its routes aren't known: it was cut off"]
    for said in ("ways: 3", "ways: 2", "over: spine1", "over: {includes: spine1}", "over: none"):
        assert made(f"10.0.20.5: {{{said}}}", UNREAD) == ("not_checked", doubt)


def test_the_vrf_has_to_be_on_the_device_itself(tmp_path):
    listed = load(tmp_path, "where: {vrf: RED}\n10.0.30.7: arrives", "devices: [leaf1, spine1]")
    assert [(one.outcome, one.why) for one in checks.run(listed, drawn(FABRIC))] == [
        ("passed", ()), ("failed", ("no routes in VRF RED",))]


def test_the_device_it_starts_from_was_not_read(tmp_path):
    def why(block, network, **change):
        snapshot = drawn(network)
        for name, value in change.items():
            getattr(snapshot.devices["leaf1"], name).update(value)
        (found,) = checks.run(load(tmp_path, block), snapshot)
        return found.outcome, list(found.why)

    start = FABRIC.replace("    leaf1\n", "    leaf1\n      no routes: it timed out\n")
    assert why("10.0.20.5: arrives", start) == ("not_checked", ["not read: it timed out"])
    # A switch that doesn't route sends nothing anywhere.
    switch = FABRIC.replace("    leaf1\n", "    leaf1\n      no routes\n")
    no = {"unsupported": {"routes": "% Invalid command"}}
    assert why("10.0.20.5: lost", switch, **no) == (
        "skipped", ["routes is not supported: % Invalid command"])
    assert why("10.0.20.5: lost\n10.0.20.6: arrives", switch, **no)[0] == "not_checked"


def test_a_snapshot_that_paths_can_not_use(tmp_path):
    snapshot = drawn(FABRIC)
    snapshot.models["routes"] = 9
    (found,) = checks.run(load(tmp_path, "10.0.20.5: arrives"), snapshot)
    assert (found.outcome, found.why) == ("not_checked", (
        "the snapshot holds version 9 of the routes model, and paths need version 1: take a new "
        "one",))


def test_a_path_and_a_table_in_one_check(tmp_path):
    (tmp_path / "checks.yaml").write_text("""checks:
  - name: Leaves
    devices: leaf*
    paths: {10.0.20.5: {arrives: leaf2}, 10.0.10.9: {arrives: leaf1}}
    interfaces: {Ethernet2: {oper_up: true}, Vlan10: {oper_up: true}}
""")
    found = checks.run(checks.load(tmp_path / "checks.yaml"), drawn(FABRIC))
    assert [(one.device, one.outcome, one.why) for one in found] == [
        ("leaf1", "passed", ()), ("leaf2", "failed", (
            "no interface Vlan10", "path to 10.0.10.9: leaves at edge1, to 203.0.113.1 on "
            "Ethernet3, and must arrive"))]


@pytest.mark.parametrize("block, said", [
    ("10.0.20.5: {arrives: leaf3}", "leaf3"),
    ("10.0.20.5: {leaves: [edge1, edge2]}", "edge2"),
    ("10.0.20.5: {over: [spine1, spine3]}", "spine3"),
    ("10.0.20.5: {over: {includes: fw*, not: edge9}}", "fw* or edge9"),
    ("10.0.20.5: {arrives: {not: leaf9}}", "leaf9"),
])
def test_a_device_that_does_not_exist_is_a_slip(tmp_path, block, said):
    with pytest.raises(CheckError, match="no device in the snapshot is called") as exc:
        checks.run(load(tmp_path, block), drawn(FABRIC))
    assert str(exc.value).endswith(f"is called {said}")


@pytest.mark.parametrize("block, said", [
    ("10.0.20.0/24: arrives", "a path goes to one address, and 10.0.20.0/24 is more"),
    ("10.0.20.*: arrives", "a path goes to one address, and 10.0.20.* is more"),
    ("leaf2: arrives", "'leaf2' is not an address"),
    ("were: {vrf: RED}", "'were' is not an address. Did you mean where?"),
    ("arrives: leaf2", "'arrives' is a field, and this doesn't say of which path. Write it as "
                       "10.0.0.1: {arrives: ...}"),
    ("where: {vrf: RED}", "paths says nothing that must be true. Add an address, such as "
                          "10.0.0.1: arrives"),
    ("where: RED\n10.0.0.1: arrives", "where takes the VRF to start in here, such as {vrf: RED}"),
    ("where: {}\n10.0.0.1: arrives", "where takes the VRF to start in here, such as {vrf: RED}"),
    ("where: {device: r1}\n10.0.0.1: arrives", "the start of a path has no 'device'. It has vrf"),
    ("10.0.0.1: there", "the path to 10.0.0.1 takes arrives, leaves, lost or fields such as "
                        "{ways: 2} here, not 'there'"),
    ("10.0.0.1:", "the path to 10.0.0.1 takes arrives, leaves, lost or fields such as {ways: 2} "
                  "here"),
    ("10.0.0.1: {}", "the path to 10.0.0.1 takes arrives, leaves, lost or fields such as "
                     "{ways: 2} here"),
    ("10.0.0.1: {way: 2}", "a path has no 'way'. Did you mean ways?"),
    ("10.0.0.1: {ways: two}", "ways is a number, not 'two'"),
    ("10.0.0.1: {over: 2}", "over takes the names of devices. For the number of equal-cost ways, "
                            "write ways"),
    ("10.0.0.1: {over: {at_least: 1, not: r9}}", "over takes the names of devices. For the number "
                                                 "of equal-cost ways, write ways"),
    ("10.0.0.1: {arrives: r1, leaves: r2}", "a packet that leaves the network doesn't arrive in "
                                            "it. Take one of the two"),
    ("10.0.0.1: {arrives: false}", "arrives is the device where the path ends. For one that must "
                                   "get nowhere, write 10.0.0.1: lost"),
])
def test_a_slip_in_a_file(tmp_path, block, said):
    with pytest.raises(CheckError) as exc:
        load(tmp_path, block)
    (found,) = exc.value.mistakes
    assert found.partition(": ")[2] == said


def test_a_path_can_go_over_any_device(tmp_path):
    (tmp_path / "checks.yaml").write_text("""checks:
  - name: BGP
    devices: spine1
    bgp: {count: 2}
  - name: Path
    devices: leaf1
    paths: {10.0.20.5: arrives}
""")
    listed = checks.load(tmp_path / "checks.yaml")
    devices = {"leaf1": "eos", "spine1": "eos", "leaf2": "eos"}
    planned = checks.plan(listed, devices, "testbed.yaml")
    assert checks.needs(planned, devices) == {
        "leaf1": FEATURES, "spine1": FEATURES | {"bgp"}, "leaf2": FEATURES}
    planned = checks.plan(listed[:1], devices, "testbed.yaml")
    assert checks.needs(planned, devices) == {"spine1": {"bgp"}}


def layered(rng):
    """A network in which each device sends to one or more that come later, as a drawing, and all
    the ways there are from each device to the last one."""
    last = rng.randint(3, 7)
    sends = {n: sorted(rng.sample(range(n + 1, last + 1), rng.randint(1, min(3, last - n))))
             for n in range(1, last)}
    lines = [f"r{last}", "  Vlan99 10.99.0.1/24"]
    for n, to in sends.items():
        lines += [f"r{n}", *(f"  Ethernet{m} 10.{n}.{m}.0/31" for m in to),
                  f"  10.99.0.0/24 ospf {', '.join(f'10.{n}.{m}.1 Ethernet{m}' for m in to)}"]
        lines += [line for m in to for line in (f"r{m}", f"  Ethernet{100 + n} 10.{n}.{m}.1/31")]

    def ways(n):
        return [[m, *rest] for m in sends[n] for rest in ways(m)] if n < last else [[]]
    parts: dict[str, list[str]] = {}
    for line in lines:
        if line.startswith("r"):
            mine = parts.setdefault(line, [])
        else:
            mine.append(line)
    drawing = "\n".join(line for name, mine in parts.items() for line in (name, *mine))
    return drawing, {f"r{n}": [[f"r{m}" for m in way] for way in ways(n)] for n in range(1, last)}


def test_the_devices_on_the_way_are_the_ones_on_every_single_way():
    counted = dict.fromkeys(("includes", "around", "not", "exactly", "ways"), 0)

    def check(network, start, said, passes):
        goal = read_goal(Text("10.99.0.7", 1), parse(said))
        wrong, doubts = judge(Paths((goal,)), start, network)
        assert (not wrong, doubts) == (passes, []), (start, said, wrong)
        return wrong

    for seed in range(150):
        rng = random.Random(seed)
        drawing, every = layered(rng)
        network = Network(Known(drawn(drawing)))
        for start, ways in every.items():
            between = {name for way in ways for name in way[:-1]}
            check(network, start, f"{{ways: {len(ways)}}}", True)
            check(network, start, f"{{ways: {{not: {len(ways)}}}}}", False)
            for name in {*every, *between, "r9"}:
                on_all = name in between and all(name in way for way in ways)
                wrong = check(network, start, f"{{over: {{includes: {name}}}}}", on_all)
                assert ("on all of its ways" in "".join(wrong)) == (name in between and not on_all)
                check(network, start, f"{{over: {{not: {name}}}}}", name not in between)
                counted["includes"] += on_all
                counted["around"] += name in between and not on_all
                counted["not"] += name not in between
            some = {name for name in between if rng.random() < 0.8}
            named = f"[{', '.join(sorted(some))}]" if some else "none"
            check(network, start, f"{{over: {named}}}", some == between)
            counted["exactly"] += some == between
            counted["ways"] += len(ways) > 2
    assert min(counted.values()) > 50, counted

import textwrap
from typing import Any

import pytest

from pynsv import checks
from pynsv.checks import CheckError
from pynsv.checks._yaml import Text
from pynsv.checks.tables import FIELDS, TABLES, called, rows_of
from pynsv.checks.values import INTERFACE
from pynsv.collectors._util import _ABBREVIATIONS
from pynsv.models import MODELS
from pynsv.snapshot import DeviceSnapshot, Snapshot


def port(name, **fields):
    return {"name": name, "admin_up": True, "oper_up": True} | fields


def peer(address, **fields):
    return {"address": address, "remote_as": 65001, "state": "established",
            "admin_up": True} | fields


def table(feature, *rows):
    """A feature as a snapshot holds it. Going through the model proves the rows are real."""
    held = {rows_of(feature)[0]: {str(n): row for n, row in enumerate(rows)}}
    return MODELS[feature].model_validate(held).model_dump(mode="json")


def snap(devices, platform="eos"):
    return Snapshot(models={name: model.schema_version for name, model in MODELS.items()},
                    devices={name: DeviceSnapshot(**({"platform": platform} | entry))
                             for name, entry in devices.items()})


def load(tmp_path, text, name="checks.yaml"):
    (tmp_path / name).write_text(textwrap.dedent(text))
    return checks.load(tmp_path / name)


@pytest.fixture
def judge(tmp_path):
    """What one block of a check says of one table: the outcome, and why."""
    def _judge(feature, block, *rows):
        body = textwrap.indent(textwrap.dedent(block).strip(), "      ")
        found = load(tmp_path, f"checks:\n  - name: it\n    {feature}:\n{body}\n")
        (result,) = checks.run(found, snap({"r1": {"features": {feature: table(feature, *rows)}}}))
        return result.outcome, list(result.why)
    return _judge


@pytest.fixture
def wrong(tmp_path):
    """Everything that is wrong with a file."""
    def _wrong(text):
        with pytest.raises(CheckError) as exc:
            load(tmp_path, text)
        return exc.value.mistakes
    return _wrong


# What a check can say


def test_every_record(judge):
    rows = [peer("10.0.0.1"), peer("10.0.0.2", state="idle", vrf="blue")]
    assert judge("bgp", "every: {state: established}", *rows) == (
        "failed", ["BGP neighbour 10.0.0.2 in VRF blue: state is idle, not established"])
    assert judge("bgp", "every: {state: [established, idle]}", *rows) == ("passed", [])


def test_an_empty_table_only_passes_if_that_is_what_was_asked(judge):
    assert judge("bgp", "every: {state: established}") == ("failed", ["no BGP neighbours"])
    assert judge("bgp", "count: {at_least: 0}\nevery: {state: established}") == ("passed", [])
    assert judge("bgp", "count: 0") == ("passed", [])
    assert judge("interfaces", "where: {name: Vlan*}\nevery: {oper_up: true}", port("Et1")) == (
        "failed", ["no interfaces with name Vlan*"])


def test_a_slip_in_where_does_not_make_something_absent(judge):
    """It would pass for ever: there never is a route in a VRF that doesn't exist."""
    routes = [{"prefix": "10.0.0.0/8", "protocol": "bgp", "vrf": "guest"}]
    block = "where: {vrf: gest}\n10.0.0.0/8: absent"
    assert judge("routes", block, *routes) == ("failed", ["no routes with vrf gest"])
    assert judge("routes", block) == ("failed", ["no routes with vrf gest"])
    assert judge("routes", f"count: {{at_least: 0}}\n{block}", *routes) == ("passed", [])
    # Without where, there is nothing to get wrong. And it is said once.
    assert judge("routes", "10.0.0.0/8: absent") == ("passed", [])
    assert judge("routes", "where: {vrf: gest}\n10.0.0.0/8: present", *routes) == (
        "failed", ["no route 10.0.0.0/8 with vrf gest"])


def test_where_narrows_all_of_the_block(judge):
    rows = [port("Ethernet1", description="uplink to spine1", mtu=9214),
            port("Ethernet2", description="uplink to spine2", mtu=1500),
            port("Ethernet3", description="printer", mtu=1500)]
    where = 'where: {description: "uplink*"}\n'
    assert judge("interfaces", where + "every: {mtu: 9214}", *rows) == (
        "failed", ["interface Ethernet2: mtu is 1500, not 9214"])
    assert judge("interfaces", where + "count: 3", *rows) == (
        "failed", ["2 interfaces with description uplink*, not 3"])
    assert judge("interfaces", where + "Ethernet3: present", *rows) == (
        "failed", ["no interface Ethernet3 with description uplink*"])


@pytest.mark.parametrize(("where", "count", "said"), [
    ("description: {not: x}", 1, "description anything but x"),
    ("mtu: {at_least: 1500, at_most: 9000}", 0, "mtu at least 1500 and at most 9000"),
    ("mtu: [1500, 9214], oper_up: true", 1, "mtu 1500 or 9214 and oper_up true"),
    ("ipv4: {not: 10.0.0.1}", 1, "ipv4 without 10.0.0.1"),
    ("ipv4: {includes: 10.0.0.1}", 1, "ipv4 including 10.0.0.1"),
    ("ipv4: {at_least: 1, not: 10.0.0.2}", 1, "at least 1 ipv4 and ipv4 without 10.0.0.2"),
    ("ipv4: 2", 1, "2 ipv4"),
    ("ipv4: [10.0.0.1, 10.9.0.1]", 1, "ipv4 10.0.0.1 and 10.9.0.1"),
])
def test_any_field_can_narrow(judge, where, count, said):
    rows = PORT, port("Loopback0", description="x")
    assert judge("interfaces", f"where: {{{where}}}\ncount: 7", *rows) == (
        "failed", [f"{TABLES['interfaces'].count(count)} with {said}, not 7"])


@pytest.mark.parametrize(("count", "said"), [
    ("2", None), ("[2, 4]", None), ("{at_least: 2}", None), ("{at_least: 1, at_most: 2}", None),
    ("3", "not 3"), ("[3, 4]", "not 3 or 4"), ("{at_most: 1}", "not at most 1"),
    ("{at_least: 3, at_most: 9}", "not at least 3"), ("{not: 2}", "and must not be")])
def test_count(judge, count, said):
    assert judge("bgp", f"count: {count}", peer("10.0.0.1"), peer("10.0.0.2")) == (
        ("failed", [f"2 BGP neighbours, {said}"]) if said else ("passed", []))


def test_a_record_by_name(judge):
    rows = [peer("10.0.0.1"), peer("2001:db8::1", remote_as=65002)]
    assert judge("bgp", """
        10.0.0.1: present
        2001:DB8:0::1: {remote_as: 65001}
        10.0.0.3: {state: established}
        10.0.0.9: absent
        """, *rows) == ("failed", ["BGP neighbour 2001:db8::1: remote_as is 65002, not 65001",
                                   "no BGP neighbour 10.0.0.3"])
    assert judge("bgp", "10.0.0.1: absent", *rows) == (
        "failed", ["BGP neighbour 10.0.0.1 is there, and must not be"])
    assert judge("bgp", '"10.0.*": {remote_as: 65001}\n"2001:*": absent', *rows) == (
        "failed", ["BGP neighbour 2001:db8::1 is there, and must not be"])
    assert judge("bgp", '"192.*": {remote_as: 65001}', *rows) == (
        "failed", ["no BGP neighbour 192.*"])


def test_a_name_means_the_default_vrf(judge):
    rows = [{"prefix": "0.0.0.0/0", "protocol": "static", "vrf": "mgmt"},
            {"prefix": "10.0.0.0/8", "protocol": "bgp", "vrf": "blue"},
            {"prefix": "10.0.0.0/8", "protocol": "ospf"}]
    assert judge("routes", "0.0.0.0/0: present\n10.0.0.0/8: {protocol: ospf}", *rows) == (
        "failed", ["no route 0.0.0.0/0 in the default VRF, but there is one in VRF mgmt"])
    assert judge("routes", "0.0.0.0/0: absent", *rows) == ("passed", [])
    assert judge("routes", "where: {vrf: blue}\n10.0.0.0/8: {protocol: ospf}", *rows) == (
        "failed", ["route 10.0.0.0/8 in VRF blue: protocol is bgp, not ospf"])
    assert judge("routes", 'where: {vrf: "*"}\n0.0.0.0/0: absent', *rows) == (
        "failed", ["route 0.0.0.0/0 in VRF mgmt is there, and must not be"])


def test_ospf_goes_by_the_neighbour_or_the_interface(judge):
    rows = [{"neighbor_id": "10.255.0.2", "address": "10.0.0.2", "interface": "Ethernet1",
             "state": "full", "area": "0.0.0.0"},
            {"neighbor_id": "10.255.0.3", "address": "10.0.1.2", "interface": "Vlan10",
             "state": "2way", "area": "0.0.0.5"}]
    assert judge("ospf", """
        10.255.0.2: {state: full, area: 0}
        vl10: {state: full, area: 5}
        """, *rows) == ("failed", ["OSPF neighbour 10.255.0.3 on Vlan10: state is 2way, not full"])


def test_every_short_name_of_an_interface():
    """A short name that starts two full ones would have to be spelled out."""
    for names in _ABBREVIATIONS.values():
        for short, full in names.items():
            assert INTERFACE.read(f"{short}1/2") == INTERFACE.read(f"{full}1/2")
            assert short == full.lower() or INTERFACE.read(f"{short}1/2") != f"{short}1/2"
    # Two names for one kind of port, on IOS-XE and IOS-XR.
    assert INTERFACE.read("TenGigE0/0/0/1") == INTERFACE.read("TenGigabitEthernet0/0/0/1") == (
        INTERFACE.read("te0/0/0/1"))
    assert INTERFACE.read("FourHundredGigE0/1") != INTERFACE.read("Fo0/1")
    for name in ("ge-0/0/0", "xe-0/0/1:2", "irb.10", "T1/1", "cpu"):
        assert INTERFACE.read(name) == name.lower()


@pytest.mark.parametrize("written", ["Gi1/0/1", "gig1/0/1", "GigabitEthernet1/0/1"])
def test_an_interface_by_any_of_its_names(judge, written):
    assert judge("interfaces", f"{written}: present", port("GigabitEthernet1/0/1"))[0] == "passed"


# What a field must be, for each kind of field

PORT = port("Ethernet1", description="to spine1, port 3", mtu=9214, speed_mbps=100000,
            mac_address="10:11:22:33:44:55", ipv4=["10.0.0.1/31", "10.9.0.1/24"],
            ipv6=["2001:db8::1/64", "fe80::1/64"], in_errors=4)
NAKED = port("Loopback0")


@pytest.mark.parametrize(("feature", "row", "field", "good", "bad"), [
    ("interfaces", PORT, "oper_up", ["true", "yes", "On", "{not: false}"], ["false", "no", "none"]),
    ("interfaces", PORT, "mtu", ["9214", "{at_least: 9000}", "[1500, 9214]", "{not: 1500}",
                                 "{at_least: 9000, not: 9100}"],
     ["1500", "{at_least: 9215}", "{at_most: 9213}", "{not: [1500, 9214]}", "none"]),
    ("interfaces", PORT, "description", ['"to spine1*"', '"*port 3"', '"to spine1, port 3"',
                                         "{not: none}", '"*"'],
     ["to spine1", "To spine1*", "none", '""']),
    ("interfaces", NAKED, "description", ["none", "~", '""', "{not: x}"], ['"*"', '"none"', "x"]),
    # YAML would read this MAC address as a number in base 60.
    ("interfaces", PORT, "mac_address", ["10:11:22:33:44:55", "1011.2233.4455",
                                         "10-11-22-33-44-55", '"10:11:22:*"'],
     ["10:11:22:33:44:56", "none"]),
    ("interfaces", PORT, "ipv4", ["[10.0.0.1/31, 10.9.0.1/24]", "[10.9.0.1, 10.0.0.1]", "2",
                                  "{includes: 10.0.0.1}", "{at_least: 1, not: 10.0.0.2}",
                                  "{includes: [10.0.0.1/31, 10.9.0.1]}"],
     ["10.0.0.1/31", "[10.0.0.1, 10.9.0.1, 10.8.0.1]", "1", "{includes: 10.0.0.1/24}",
      "{not: 10.0.0.1}", "none"]),
    ("interfaces", NAKED, "ipv4", ["none", "0", "{not: 10.0.0.1}"], ["10.0.0.1", "{at_least: 1}"]),
    ("interfaces", PORT, "ipv6", ["[2001:DB8:0::1/64, fe80::1]", "2", "{includes: 2001:db8::1}"],
     ["2001:db8::1/64", "{includes: 2001:db8::1/48}", "none"]),
    ("interfaces", NAKED, "mtu", ["none", "[none, 1500]"],
     ["1500", "{at_least: 0}", "{at_most: 9000}", "{not: 1500}"]),
    ("bgp", peer("10.0.0.1", remote_as=65546), "remote_as", ["65546", "1.10", "{at_least: 1.0}",
                                                             "{at_most: 1.65535}"],
     ["1.1", "65001"]),
    ("bgp", peer("10.0.0.1"), "state", ["established", "Established"],
     ["idle", "{not: established}"]),
    ("bgp", peer("10.0.0.1", address_families={"ipv4": {"prefixes_received": 12}}),
     "address_families", ["ipv4", "{ipv4: present, ipv6: absent}", "{includes: ipv4}",
                          "{ipv4: {prefixes_received: {at_least: 10}}}"],
     ["ipv6", "[ipv4, ipv6]", "{ipv4: absent}", "{ipv6: present}",
      "{ipv6: {prefixes_received: 3}}",
      "{ipv4: {prefixes_received: 10}}"]),
    ("bgp", peer("10.0.0.1", address_families={"ipv4": {"prefixes_received": 12}}),
     "prefixes_received", ["12", "{at_least: 12}"], ["{at_most: 11}"]),
    ("ospf", {"neighbor_id": "1.1.1.1", "address": "10.0.0.2", "interface": "Et1",
              "state": "full", "area": "0.0.1.1"}, "area", ["257", "0.0.1.1"], ["0", "1"]),
    ("routes", {"prefix": "10.0.0.0/8", "protocol": "ospf",
                "next_hops": [{"address": "10.0.12.2", "interface": "Ethernet1"},
                              {"address": "10.0.13.2", "interface": "Ethernet2"}]}, "next_hops",
     ["[10.0.12.2, 10.0.13.2]", "[Et2, Et1]", "2", "{includes: {address: 10.0.12.2}}",
      "[{address: 10.0.12.2, interface: Et1}, Et2]", "{not: 10.0.14.2}"],
     ["10.0.12.2", "Et1", "{address: 10.0.12.2, interface: Et2}", "{not: Et2}", "1"]),
    ("lldp", {"local_interface": "Ethernet1", "remote_port_id": "Gi1/0/24",
              "remote_chassis_id": "00:1c:73:aa:bb:cc", "management_address": "2001:db8::1"},
     "remote_port_id", ["GigabitEthernet1/0/24", "gi1/0/24", '"*/24"'], ["Gi1/0/2"]),
    ("lldp", {"local_interface": "Ethernet1", "remote_chassis_id": "00:1c:73:aa:bb:cc",
              "management_address": "2001:db8::1"}, "management_address",
     ["2001:DB8:0:0::1"], ["2001:db8::2", "none"]),
    ("lldp", {"local_interface": "Ethernet1", "remote_chassis_id": "00:1c:73:aa:bb:cc"},
     "remote_chassis_id", ["001c.73aa.bbcc", '"00:1c:73:*"'], ["001c.73aa.bbcd"]),
])
def test_values(judge, feature, row, field, good, bad):
    for written in good:
        assert judge(feature, f"every: {{{field}: {written}}}", row) == ("passed", []), written
    for written in bad:
        outcome, why = judge(feature, f"every: {{{field}: {written}}}", row)
        assert outcome == "failed" and why, written


@pytest.mark.parametrize(("written", "said"), [
    ("{ipv4: 10.0.0.1}", "ipv4 is 10.0.0.1/31 and 10.9.0.1/24, not 10.0.0.1"),
    ("{ipv4: 1}", "2 ipv4 (10.0.0.1/31 and 10.9.0.1/24), not 1"),
    ("{ipv4: {includes: [10.0.0.1, 10.8.0.1]}}",
     "ipv4 is 10.0.0.1/31 and 10.9.0.1/24, without 10.8.0.1"),
    ("{ipv4: {not: 10.9.0.1}}", "ipv4 includes 10.9.0.1/24, and must not"),
    ("{mtu: {not: 9214}}", "mtu is 9214, and must not be"),
    ("{mtu: {at_least: 1500, at_most: 9000}}", "mtu is 9214, not at most 9000"),
    ("{out_errors: none, in_errors: none}", "in_errors is 4, not none"),
    ("{oper_up: false}", "oper_up is true, not false"),
])
def test_what_is_said(judge, written, said):
    assert judge("interfaces", f"Et1: {written}", PORT) == (
        "failed", [f"interface Ethernet1: {said}"])


def test_neighbours_can_be_narrowed_by_family(judge):
    rows = [peer("10.0.0.1", address_families={"ipv4": {"prefixes_received": 12}}),
            peer("10.0.0.2", address_families={"ipv4": {}, "ipv6": {"prefixes_received": 3}}),
            peer("10.0.0.3", address_families={"ipv6": {"prefixes_received": 3}})]
    for where, said in (("{ipv4: present, ipv6: absent}", "ipv4 and no ipv6"),
                        ("{ipv4: {prefixes_received: {at_least: 10}}}",
                         "ipv4 (prefixes_received at least 10)"), ("ipv4", "ipv4")):
        assert judge("bgp", f"where: {{address_families: {where}}}\ncount: 3", *rows) == (
            "failed", [f"1 BGP neighbour with address_families {said}, not 3"])


def test_what_is_said_of_next_hops(judge):
    route = {"prefix": "10.0.0.0/8", "protocol": "static", "next_hops": [
        {"address": "10.0.12.2", "interface": "Ethernet1"}, {"interface": "Null0"}, {}]}
    assert judge("routes", "10.0.0.0/8: {next_hops: [10.0.12.2, 10.0.13.2]}", route) == (
        "failed", ["route 10.0.0.0/8: next_hops is 10.0.12.2 on Ethernet1, Null0 and none, "
                   "not 10.0.12.2 and 10.0.13.2"])
    assert judge("routes", "every: {next_hops: {not: {interface: Null0}}}", route) == (
        "failed", ["route 10.0.0.0/8: next_hops includes Null0, and must not"])
    assert judge("routes", "every: {next_hops: 2}", route | {"next_hops": []}) == (
        "failed", ["route 10.0.0.0/8: 0 next_hops, not 2"])


def test_a_long_value_is_cut(judge):
    for length, shown in ((160, "x" * 160), (161, "x" * 157 + "...")):
        assert judge("interfaces", "every: {description: y}",
                     port("Et1", description="x" * length)) == (
            "failed", [f"interface Et1: description is {shown}, not y"])


def test_an_unknown_number_is_not_another_number(judge):
    """The prefixes of a session that is down aren't 'anything but 0'."""
    down = peer("10.0.0.1", state="idle", address_families={"ipv4": {}})
    assert judge("bgp", "every: {prefixes_received: {not: 0}}", down) == (
        "failed", ["BGP neighbour 10.0.0.1: prefixes_received is none, "
                   "not a number other than 0"])
    assert judge("bgp", "every: {address_families: {ipv4: {prefixes_received: {not: 0}}}}",
                 down) == ("failed", ["BGP neighbour 10.0.0.1: prefixes_received of ipv4 is "
                                      "none, not a number other than 0"])
    assert judge("bgp", "every: {prefixes_received: {not: none}}", down) == (
        "failed", ["BGP neighbour 10.0.0.1: prefixes_received is none, and must not be"])
    seen = {"neighbor_id": "1.1.1.1", "address": "10.0.0.1", "interface": "Et1", "state": "full"}
    assert judge("ospf", "every: {area: {not: [1, 2]}}", seen) == (
        "failed", ["OSPF neighbour 1.1.1.1 on Et1: area is none, not an area other than 1 or 2"])
    # Text is different: a port without a description really has another one.
    assert judge("interfaces", 'every: {description: {not: "old*"}}', port("Et1")) == (
        "passed", [])


def test_a_port_without_a_counter_has_no_errors_to_find(judge):
    """A loopback has no error counters. But if no port has any, nothing was looked at."""
    clean = port("Ethernet2", in_errors=0)
    assert judge("interfaces", "every: {in_errors: 0}", NAKED, clean) == ("passed", [])
    assert judge("interfaces", "every: {in_errors: 0}", NAKED, clean, PORT) == (
        "failed", ["interface Ethernet1: in_errors is 4, not 0"])
    assert judge("interfaces", "every: {in_errors: 0, out_errors: 0}", NAKED, clean) == (
        "not_checked", ["no interface has out_errors"])
    assert judge("interfaces", "Loopback0: {in_errors: 0}", NAKED) == (
        "failed", ["interface Loopback0: in_errors is none, not 0"])
    assert judge("interfaces", "count: {at_least: 0}\nevery: {in_errors: 0}") == ("passed", [])
    # No counter can be what was asked for, too.
    assert judge("interfaces", "every: {in_errors: none}", NAKED) == ("passed", [])
    assert judge("interfaces", "every: {in_errors: [none, 4]}", NAKED, PORT) == ("passed", [])


def test_every_field_can_be_checked():
    """A field added to a model has to be readable here, and so has a feature."""
    assert TABLES.keys() == FIELDS.keys() == MODELS.keys()
    for feature, fields in FIELDS.items():
        record = rows_of(feature)[1]
        assert set(record.model_fields) <= fields.keys()
        assert all(name in fields for name, _ in TABLES[feature].names)
        row: dict[str, Any] = dict.fromkeys(record.model_fields, "x")
        assert called(feature, record.model_construct(**row)).startswith(TABLES[feature].noun)
        for name, read in fields.items():
            assert read(name, Text("none", 1)).holds(None)


# What wasn't read


def one(tmp_path, block, entry, **snapshot):
    found = load(tmp_path, f"checks:\n  - name: it\n    {block}\n")
    held = snap({"r1": entry}).model_copy(update=snapshot)
    (result,) = checks.run(found, held)
    return result.outcome, list(result.why)


def test_what_was_not_read_never_passes(tmp_path):
    block = "bgp: {count: {at_least: 0}}"
    assert one(tmp_path, block, {"errors": {"connect": "r1: could not connect:\n  refused"}}) == (
        "not_checked", ["not read: could not connect: refused"])
    assert one(tmp_path, block, {"errors": {"bgp": "r1: 'show bgp' timed out"}}) == (
        "not_checked", ["not read: 'show bgp' timed out"])
    assert one(tmp_path, block, {}) == ("not_checked", ["bgp is not in the snapshot"])
    held = {"features": {"bgp": table("bgp", peer("10.0.0.1"))}}
    assert one(tmp_path, block, held) == ("passed", [])
    outcome, (said,) = one(tmp_path, block, held, models={"bgp": 0})
    assert outcome == "not_checked" and "take a new one" in said
    # The first snapshots didn't say which version they hold.
    old = {"features": {"lldp": table("lldp")}}
    assert one(tmp_path, "lldp: {count: 0}", old, models={}) == ("passed", [])
    held["features"]["bgp"]["neighbors"]["0"]["state"] = "asleep"
    outcome, (said,) = one(tmp_path, block, held)
    assert outcome == "not_checked" and said.startswith("the bgp in the snapshot can't be read")


@pytest.mark.parametrize("block", [
    "every: {ipv6: none}",
    "every: {mtu: 1500, ipv6: {not: none}}",
    "where: {ipv6: 2001:db8::1}\ncount: 0",
    "Ethernet1: {ipv6: 2001:db8::1}",
])
def test_a_field_that_nobody_read_never_passes(judge, block):
    """IOS-XE and NX-OS don't give the IPv6 addresses of an interface."""
    read, unread = port("Ethernet1", mtu=1500, ipv6=[]), port("Ethernet2", mtu=1500)
    assert judge("interfaces", block, read, unread) == (
        "not_checked", ["ipv6 is not in the snapshot"])
    assert judge("interfaces", block, read)[0] in ("passed", "failed")
    # The rest of the table can still be checked, and so can one with no rows in it.
    assert judge("interfaces", "every: {mtu: 1500}", read, unread)[0] == "passed"
    assert judge("interfaces", "where: {ipv6: {not: none}}\ncount: 0")[0] == "passed"


def test_a_device_without_the_feature(tmp_path):
    """It has none of it: fine for a check that allows none, and open for any other."""
    entry = {"unsupported": {"ospf": "% Invalid input"}}
    for block in ("ospf: {count: 0}", "ospf: {1.1.1.1: absent}",
                  "ospf: {count: {at_least: 0}, every: {state: full}}"):
        assert one(tmp_path, block, entry) == (
            "skipped", ["ospf is not supported: % Invalid input"])
    for block in ("ospf: {count: 1}", "ospf: {every: {state: full}}", "ospf: {1.1.1.1: present}"):
        assert one(tmp_path, block, entry)[0] == "not_checked"


def test_one_check_on_two_tables(tmp_path):
    """The worst of them counts, and both are explained."""
    block = "bgp: {count: 1}\n    ospf: {count: 1}"
    good, bad = {"bgp": table("bgp", peer("10.0.0.1"))}, {"bgp": table("bgp")}
    assert one(tmp_path, block, {"features": good}) == (
        "not_checked", ["ospf is not in the snapshot"])
    assert one(tmp_path, block, {"features": bad}) == (
        "failed", ["no BGP neighbours, not 1", "ospf is not in the snapshot"])


# Which devices


def test_which_devices_a_check_is_for(tmp_path):
    found = load(tmp_path, """
        checks:
          - {name: all, bgp: {count: 1}}
          - {name: leaves, devices: leaf*, bgp: {count: 1}}
          - {name: two, devices: [leaf1, spine*], bgp: {count: 1}}
          - {name: others, devices: {not: [leaf1, leaf2]}, bgp: {count: 1}}
          - {name: arista, platform: [eos, nxos], bgp: {count: 1}}
        """)
    devices = {"leaf1": "eos", "leaf2": "iosxe", "spine1": "nxos"}
    planned = checks.plan(found, devices, "lab.yaml")
    assert {name: [check.name for check in mine] for name, mine in planned.items()} == {
        "leaf1": ["all", "leaves", "two", "arista"], "leaf2": ["all", "leaves"],
        "spine1": ["all", "two", "others", "arista"]}


def test_a_check_for_no_device_is_a_mistake(tmp_path):
    """It would never be made, and nobody would know."""
    found = load(tmp_path, """
        checks:
          - {name: gone, devices: leaf9, bgp: {count: 1}}
          - {name: half, devices: [leaf1, "r*"], bgp: {count: 1}}
          - {name: none, devices: leaf1, platform: junos, bgp: {count: 1}}
        """)
    with pytest.raises(CheckError) as exc:
        checks.plan(found, {"leaf1": "eos"}, "lab.yaml")
    assert exc.value.mistakes == [
        "checks.yaml, line 3: no device in lab.yaml is called leaf9",
        "checks.yaml, line 4: no device in lab.yaml is called r*",
        "checks.yaml, line 5: 'none' is for no device in lab.yaml"]


# Files


def test_values_are_kept_the_way_they_are_typed(judge):
    """To YAML these are false, a number and nothing."""
    for text in ("no", "1.10", "0x1F", "1_000", "2026-12-28"):
        assert judge("interfaces", f"every: {{description: {text}}}",
                     port("Et1", description=text)) == ("passed", [])


def test_parts_can_be_shared(tmp_path):
    first, second = load(tmp_path, """
        checks:
          - name: leaves
            devices: leaf*
            bgp: &sessions
              count: 2
              every: {state: established}
          - name: spines
            devices: spine*
            bgp:
              <<: *sessions
              count: 8
        """)
    assert first.tables[0].every == second.tables[0].every
    assert str(second.tables[0].count) == "8"
    # From two at once. What is written in the block itself comes first, then the first of them.
    (check,) = load(tmp_path, """
        checks:
          - name: it
            bgp:
              <<: [&a {count: 1, every: {state: idle}}, &b {count: 2, where: {remote_as: 1}}]
              every: {state: active}
        """)
    (rows,) = check.tables
    assert (str(rows.count), str(rows.every[0][1]), rows.where[0][0]) == (
        "1", "active", "remote_as")


def test_a_folder_of_files(tmp_path):
    for name in ("b.yaml", "a.yml", "notes.txt"):
        (tmp_path / name).write_text(f"checks: [{{name: in {name}, bgp: {{count: 1}}}}]")
    assert [check.name for check in checks.load(tmp_path)] == ["in a.yml", "in b.yaml"]
    (tmp_path / "empty").mkdir()
    with pytest.raises(CheckError, match="no .yaml file in"):
        checks.load(tmp_path / "empty")


def test_every_mistake_is_found_at_once(wrong):
    assert wrong("""
        checks:
          - name: words
            bpg: {count: 1}
          - name: fields
            bgp:
              every: {stat: established, state: establishd, remote_as: many}
              evry: {state: idle}
              state: idle
              10.0.0.300: present
          - name: values
            interfaces:
              Et1: {mtu: ">=1500", oper_up: {at_least: 1}, ipv4: [], description: }
              Et2: up
              Et3:
              1/1: present
            routes:
              10.0.0.1/24: present
              10.0.0.1: present
              0.0.0.0/0: {next_hops: {via: 10.0.0.1}}
          - name: nothing
            bgp: {where: {state: idle}}
          - name: nothing
          - bgp: {count: 1}
        """) == [f"checks.yaml, line {line}: {said}" for line, said in [
            (4, "a check has no 'bpg'. Did you mean bgp?"),
            (7, "a BGP neighbour has no 'stat'. Did you mean state?"),
            (7, "state is idle, connect, active, opensent, openconfirm or established, not "
                "'establishd'. Did you mean established?"),
            (7, "remote_as is an AS number, not 'many'"),
            (8, "there is no 'evry' under bgp. Did you mean every?"),
            (9, "'state' is a field, and this doesn't say whose. For all of them, write "
                "every: {state: ...}"),
            (10, "the name of a BGP neighbour is an address, not '10.0.0.300'"),
            (13, "mtu is a number, not '>=1500'. For a range, write {at_least: 1, at_most: 9}"),
            (13, "at_least is for numbers, and oper_up isn't one"),
            (13, "the list for ipv4 is empty"),
            (13, "description has no value here. If it must not have one, write none"),
            (14, "interface Et2 takes present, absent or fields such as {oper_up: true} here, "
                 "not 'up'"),
            (15, "interface Et3 takes present, absent or fields such as {oper_up: true} here"),
            (16, "the name of an interface is a name such as Gi1/0/1, not '1/1'"),
            (18, "10.0.0.1/24 is an address in 10.0.0.0/24, not a prefix"),
            (19, "a prefix has a length. Is it 10.0.0.1/32?"),
            (20, "next_hops takes at_least, at_most, includes or not here, and 'via' is none of "
                 "them"),
            (22, "bgp says nothing that must be true. Add every, count or the name of a BGP "
                 "neighbour"),
            (23, "'nothing' looks at nothing. Add interfaces, bgp, ospf, ospfv3, routes, lldp, "
                 "vlans, port_channels, spanning_tree, arp, gateways, isis, vxlan, health, "
                 "failover, vpn, "
                 "paths, flows or anta"),
            (24, "this check has no name, and a report goes by the names")]]


@pytest.mark.parametrize(("text", "line", "said"), [
    ("", 1, "a file of checks has 'checks:' and a list under it"),
    ("check:\n  - name: x", 1, "a file of checks has 'checks:' and a list under it"),
    ("# mine\n- name: x", 2, "a file of checks has 'checks:' and a list under it"),
    ("checks: []", 1, "there is no list of checks under 'checks:'"),
    ("checks:\n  - name: a\0b", 1, "this isn't YAML: unacceptable character"),
    ("checks:\n  - name: x\n    bgp:\n      count: >2", 4, "write {at_least: 100}"),
    ("checks:\n  - name: |up", 2, "text that starts with > or | needs quotes"),
    ("checks:\n  - {name: , bgp: {count: 1}}", 2, "the name of a check is a line of text"),
    ("checks:\n  - {name: [x], bgp: {count: 1}}", 2, "the name of a check is a line of text"),
    ("checks:\n", 1, "there is no list of checks under 'checks:'"),
    ("checks:\n  - just text", 2, "a check has a name and says what to look at"),
    ("checks:\n  - name: BGP: up", 2, "text with a colon and a space in it needs quotes"),
    ("checks:\n\t- name: x", 2, "there is a tab here"),
    ("checks:\n  - {name: x, interfaces: {every: {description: *up*}}}", 2, "starts with * needs"),
    ("checks:\n  - {name: x, interfaces: {every: {mtu: >1}}}", 2, "write {at_least: 100}"),
    ("checks:\n  - name: @x", 2, "text that starts with @ needs quotes"),
    ("checks:\n  - name: 'x", 2, "this isn't YAML: while scanning a quoted scalar"),
    ("checks:\n  - {name: x, bgp: {count: 1}, bgp: {count: 2}}", 2, "'bgp' is here twice"),
    ("checks:\n  - &a {name: x, bgp: *a}", 2, "this refers to itself"),
    ("checks:\n  - {name: x, bgp: {<<: 3}}", 2, "<< needs the name of an anchor"),
    ("checks:\n  - {name: x, [a]: 3}", 2, "this can't be the name of something"),
])
def test_a_file_that_is_not_right(wrong, text, line, said):
    (mistake,) = wrong(text)
    assert mistake.startswith(f"checks.yaml, line {line}: ") and said in mistake


@pytest.mark.parametrize(("block", "said"), [
    ("interfaces: {every: {mtu: 1_500}}", "mtu is a number, not '1_500'"),
    ("interfaces: {every: {mtu: 9*}}", "mtu is a number, not '9*'"),
    ("interfaces: {every: {mtu: [[1]]}}", "mtu needs one plain value here"),
    ("interfaces: {every: {mtu: {}}}", "mtu has nothing between its braces"),
    ("interfaces: {every: {mtu: {at_least: none}}}", "at_least needs a number"),
    ("interfaces: {every: {oper_up: up}}", "oper_up is true or false, not 'up'"),
    ('interfaces: {every: {oper_up: ">1"}}', "oper_up is true or false, not '>1'"),
    ("interfaces: {every: {mac_address: 10:11}}", "mac_address is a MAC address, not '10:11'"),
    ("interfaces: {every: {ipv4: 10.0.0.300}}", "ipv4 is an address, not '10.0.0.300'"),
    ("bgp: {every: {remote_as: 1.65536}}", "remote_as is an AS number, not '1.65536'"),
    ('bgp: {every: {remote_as: ">65000"}}', "remote_as is an AS number, not '>65000'. For a "
                                            "range, write {at_least: 1, at_most: 9}"),
    ("bgp: {leaf*: present}", "the name of a BGP neighbour is an address, not 'leaf*'"),
    ("bgp: {none: absent}", "a BGP neighbour can't have the name 'none'"),
    ("bgp: {every: {address_families: {ipv5: present, ipv4: present}}}",
     "address_families takes ipv4 or ipv6 here, not 'ipv5'"),
    ("ospf: {10.0.0.300: present}", "the name of an OSPF neighbour is an address, not "
                                    "'10.0.0.300'"),
    ("ospfv3: {'fe80::g': present}", "the name of an OSPFv3 neighbour is an address, not "
                                     "'fe80::g'"),
    ("ospf: {every: {area: north}}", "area is an area, not 'north'"),
    ("lldp: {every: {colour: red}}", "an LLDP neighbour has no 'colour'. It has "
     "local_interface, remote_system_name, remote_port_id, remote_port_description, "
     "remote_chassis_id and management_address"),
    ("bgp: up", "bgp says nothing that must be true. Add every, count or the name of a BGP "
                "neighbour"),
    ("bgp: {every: up}", "every needs fields after it, such as {state: established}"),
    ("bgp: {where: {}, count: 1}", "where needs fields after it, such as {state: established}"),
    ("bgp: {10.0.0.1: {}}", "BGP neighbour 10.0.0.1 takes present, absent or fields such as "
                            "{state: established} here"),
    ("bgp: {10.0.0.1: [up]}", "BGP neighbour 10.0.0.1 takes present, absent or fields such as "
                              "{state: established} here"),
    ("platform: ios\n    bgp: {count: 1}", "platform is iosxe, nxos, eos, junos, iosxr or asa, "
                                           "not 'ios'. Did you mean iosxe?"),
    ("colour: red\n    bgp: {count: 1}", "a check has no 'colour'. It has name, devices, "
     "platform, interfaces, bgp, ospf, ospfv3, routes, lldp, "
     "vlans, port_channels, spanning_tree, arp, gateways, isis, vxlan, health, failover, vpn, "
     "paths, "
     "firewall, flows or anta"),
    ("bgp:\n      count: 1\n    bgp: {count: 2}", "'bgp' is here twice, first on line 3"),
])
def test_a_value_that_can_not_be(wrong, block, said):
    (found,) = wrong(f"checks:\n  - name: it\n    {block}\n")
    assert found.split(": ", 1)[1] == said


def test_a_mistake_in_a_shared_block_is_told_once(wrong):
    assert wrong("""
        checks:
          - name: leaves
            bgp: &sessions
              every: {stat: established}
          - name: spines
            bgp: {<<: *sessions, count: 8}
          - name: borders
            bgp: *sessions
        """) == ["checks.yaml, line 5: a BGP neighbour has no 'stat'. Did you mean state?"]


def test_a_name_is_used_once(tmp_path):
    for name in ("a.yaml", "b.yaml"):
        (tmp_path / name).write_text("checks: [{name: 'the  same', bgp: {count: 1}}]")
    with pytest.raises(CheckError, match=r"^b.yaml, line 1: 'the same' is the name of another "
                                         r"check too \(a.yaml, line 1\)"):
        checks.load(tmp_path / "a.yaml", tmp_path / "b.yaml")


def test_a_file_can_not_grow_as_it_is_read(wrong):
    """Ten lines, each with ten of the line above: ten thousand million, if each were read."""
    lines = ["a0: &a0 [x]"] + [f"a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 10)}]"
                               for n in range(1, 11)]
    assert "'checks:' and a list under it" in wrong("\n".join(lines))[0]
    assert wrong("[" * 5000 + "]" * 5000) == ["checks.yaml, line 1: this goes too many levels deep"]


def test_not_a_text_file(tmp_path):
    (tmp_path / "x.yaml").write_bytes(b"\xff\xfe\x00c")
    with pytest.raises(CheckError, match="x.yaml, line 1: this isn't a text file"):
        checks.load(tmp_path / "x.yaml")

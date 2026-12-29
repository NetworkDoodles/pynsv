"""VLANs, port-channels, spanning tree, ARP, gateways and IS-IS, beyond the golden cases."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pynsv import checks, collectors
from pynsv.checks import load
from pynsv.cli import main
from pynsv.collectors import ParseError
from pynsv.collectors._util import health_state
from pynsv.inventory import Device, Testbed
from pynsv.models import FEATURES, MODELS, MORE_FEATURES
from pynsv.snapshot import DeviceSnapshot, Snapshot, diff, learn

GOLDEN = Path(__file__).parent / "golden"


def held(platform: str, case: str, *features: str) -> DeviceSnapshot:
    return DeviceSnapshot(platform=platform, features={
        feature: json.loads((GOLDEN / platform / feature / case / "expected.json").read_text())
        for feature in features})


def snapshot(**devices: DeviceSnapshot) -> Snapshot:
    return Snapshot(created="2026-01-01T00:00:00+00:00", devices=devices,
                    models={name: model.schema_version for name, model in MODELS.items()})


@pytest.mark.parametrize("block, outcome", [
    ("vlans: {10: {name: USERS, active: true}, 77: {active: false}, 1000: absent}", "passed"),
    ("vlans: {every: {active: true}}", "failed"),
    ("port_channels: {Po3: {protocol: lacp, bundled: [Et0/2], unbundled: 0}}", "passed"),
    ("port_channels: {every: {protocol: lacp}}", "failed"),
    ("spanning_tree: {where: {role: root}, count: 1, every: {interface: Po3}}", "passed"),
    ("spanning_tree: {where: {instance: VLAN20}, Po3: {state: blocking}}", "failed"),
    ("gateways: {10.20.10.253: {protocol: hsrp, state: active, priority: 200}}", "passed"),
    ("gateways: {where: {protocol: vrrp}, every: {state: standby}}", "failed"),
])
def test_checks_on_a_switch(tmp_path, block, outcome):
    path = tmp_path / "checks.yaml"
    path.write_text(f"checks:\n  - name: it\n    {block}\n")
    found = held("iosxe", "live_iol", "vlans", "port_channels", "spanning_tree")
    found.features["gateways"] = {"gateways": {
        f"Vlan10|{protocol}|{group}|ipv4": {
            "interface": "Vlan10", "protocol": protocol, "group": group,
            "address_family": "ipv4", "virtual_address": address, "state": "active",
            "priority": priority}
        for protocol, group, address, priority in (
            ("hsrp", 1, "10.20.10.253", 200), ("vrrp", 10, "10.20.10.254", 90))}}
    (result,) = checks.run(load(path), snapshot(sw1=found))
    assert result.outcome == outcome, result.why


@pytest.mark.parametrize("block, why", [
    ("vxlan: {10010: {vlan: 10, remote_vteps: [10.255.1.2]}, 50001: {vrf: RED}, 99: absent}", []),
    ("vxlan: {where: {vrf: RED}, count: 1}", []),
    ("vxlan: {10030: {remote_vteps: [10.255.1.2]}}",
     ["VNI 10030: remote_vteps is 10.255.1.2 and 10.255.1.9, not 10.255.1.2"]),
])
def test_checks_on_a_vxlan_switch(tmp_path, block, why):
    """A VNI is not in a VRF, so it is found whether or not it routes for one."""
    path = tmp_path / "checks.yaml"
    path.write_text(f"checks:\n  - name: it\n    {block}\n")
    (result,) = checks.run(load(path), snapshot(leaf1=held("eos", "live_ceos", "vxlan")))
    assert [line.partition("  ")[2] or line for line in result.why] == why


@pytest.mark.parametrize("block, why", [
    ("health: {every: {state: ok}}",
     ["fan PS1 FAN 1: state is critical, not ok", "power 1A: state is critical, not ok"]),
    ("health: {where: {kind: cpu}, every: {percent: {at_most: 80}}}", []),
    ("health: {where: {kind: temperature}, every: {celsius: {at_most: 60}}}",
     ["temperature SYSTEM HOTSPOT 1: celsius is 63, not at most 60"]),
    ("health: {where: {kind: fan}, FAN 1/2: {state: ok}, FAN 1/9: absent}", []),
    ("health: {1A: absent}", ["power 1A is there, and must not be"]),
])
def test_checks_on_a_switch_with_a_dead_power_supply(tmp_path, block, why):
    path = tmp_path / "checks.yaml"
    path.write_text(f"checks:\n  - name: it\n    {block}\n")
    (result,) = checks.run(load(path), snapshot(sw1=held("iosxe", "c9300_17_9_live", "health")))
    assert [line.partition("health reading ")[2] for line in result.why] == why


@pytest.mark.parametrize("platform, case, wanted, outcome", [
    ("iosxe", "c2960x_15_2_live", "state: ok", "passed"),      # its CPU has no state
    ("iosxe", "c2960x_15_2_live", "celsius: {at_most: 40}", "passed"),
    ("iosxe", "c2960x_15_2_live", "percent: {at_most: 30}", "failed"),
    ("eos", "ceos_4_37_clab_live", "state: ok", "not_checked"),     # nothing there has one
])
def test_a_reading_without_a_state_is_not_a_bad_one(tmp_path, platform, case, wanted, outcome):
    path = tmp_path / "checks.yaml"
    path.write_text(f"checks:\n  - name: it\n    health: {{every: {{{wanted}}}}}\n")
    (result,) = checks.run(load(path), snapshot(sw1=held(platform, case, "health")))
    assert result.outcome == outcome, result.why


def test_a_diff_of_health_lists_states_and_not_numbers():
    before, after = (snapshot(sw1=held("iosxe", "c9300_17_9_live", "health")) for _ in "ab")
    now = after.devices["sw1"].features["health"]["readings"]
    now["cpu|Control Processor"]["percent"] = 71
    now["temperature|SYSTEM INLET 1"]["celsius"] = 29
    assert not diff(before, after)
    now["power|1B"]["state"] = "critical"
    (change,) = diff(before, after)
    assert (change.path[-2:], change.before, change.after) == (
        ("power|1B", "state"), "ok", "critical")


@pytest.mark.parametrize("word, state", [
    ("OK", "ok"), ("Not OK", "critical"), ("No Input Power", "critical"), ("FAULTY", "critical"),
    ("Severe Alert", "warning"), ("YELLOW", "warning"), ("Normal", "ok"), ("Disabled", "unknown")])
def test_what_a_device_says_of_a_part(word, state):
    assert health_state(word) == state


@pytest.mark.parametrize("block, outcome", [
    ("isis: {ceos1: {state: up}, nx1: {interface: Et0/3}}", "passed"),
    ("isis: {count: 2}", "failed"),
    ("arp: {10.1.13.3: {interface: Et0/3, mac_address: 0c1d.3800.1b08}}", "passed"),
    ("arp: {10.1.13.9: present}", "failed"),
])
def test_checks_on_a_router(tmp_path, block, outcome):
    path = tmp_path / "checks.yaml"
    path.write_text(f"checks:\n  - name: it\n    {block}\n")
    (result,) = checks.run(load(path), snapshot(r1=held("iosxe", "live_iol", "isis", "arp")))
    assert result.outcome == outcome, result.why


def test_a_port_that_leaves_its_bundle():
    before, after = (snapshot(sw1=held("iosxe", case, "port_channels"))
                     for case in ("live_iol", "live_iol_down"))
    assert [str(change) for change in diff(before, after)] == [
        "sw1  port_channels  ~ port_channels / Port-channel3 / bundled: ['Ethernet0/2'] -> []",
        "sw1  port_channels  ~ port_channels / Port-channel3 / unbundled: [] -> ['Ethernet0/2']"]


def test_a_long_list_of_ports_goes_on_the_next_line():
    output = """\
Number of channel-groups in use: 2
Group  Port-channel  Protocol    Ports
------+-------------+-----------+-----------------------------------------------
1      Po1(SU)         LACP      Gi1/0/1(P)      Gi1/0/2(P)      Gi1/0/3(P)
                                 Gi1/0/4(D)
2      Po2(SD)          PAgP     Gi1/0/5(s)
"""
    found = collectors.get("iosxe", "port_channels").read(output, "").model_dump()["port_channels"]
    assert len(found["Port-channel1"]["bundled"]) == 3
    assert found["Port-channel1"]["unbundled"] == ["GigabitEthernet1/0/4"]
    assert found["Port-channel2"]["protocol"] == "pagp"


@pytest.mark.parametrize("feature", ["vlans", "spanning_tree"])
def test_output_of_something_else_is_not_an_empty_table(feature):
    with pytest.raises(ParseError):
        collectors.get("iosxe", feature).read("Codes: C - connected\n", "")


def test_an_arp_entry_whose_vrf_is_unknown_is_not_put_in_the_default_one():
    case = GOLDEN / "nxos" / "arp" / "live_n9kv"
    with pytest.raises(ParseError, match="which VRF"):
        collectors.get("nxos", "arp").read((case / "input.txt").read_text(), "")


def test_they_are_not_read_unless_asked_for():
    assert not set(FEATURES) & set(MORE_FEATURES)
    assert set(FEATURES) | set(MORE_FEATURES) == set(MODELS)


def test_a_platform_that_has_no_collector_yet():
    class Silent:
        def open(self) -> None: ...
        def close(self) -> None: ...
        def send(self, command: str) -> str:
            raise AssertionError(command)

    testbed = Testbed(devices={"mx1": Device(name="mx1", platform="junos", host="192.0.2.1")})
    found = learn(testbed, lambda device: Silent(), ["vlans"]).devices["mx1"]
    assert found.unsupported == {"vlans": "pyNSV doesn't read 'vlans' on platform 'junos'"}
    assert not found.errors


def test_learn_reads_them_with_also(tmp_path, capsys):
    folder = tmp_path / "rec" / "sw1"
    folder.mkdir(parents=True)
    case = GOLDEN / "eos" / "vlans" / "live_ceos"
    (folder / "show_vlan_json.txt").write_text((case / "input.txt").read_text())
    (tmp_path / "testbed.yaml").write_text(
        "devices:\n  sw1: {host: 192.0.2.1, platform: eos}\n")
    out = tmp_path / "now.json"
    assert main(["learn", "--testbed", str(tmp_path / "testbed.yaml"), "--replay",
                 str(tmp_path / "rec"), "--features", "", "--also", "vlans",
                 "-o", str(out)]) == 0
    assert set(Snapshot.load(out).devices["sw1"].features) == {"vlans"}


def test_a_vxlan_switch_that_drops_out_on_nx_os():
    changes = diff(snapshot(leaf1=held("nxos", "live_n9kv", "vxlan")),
                   snapshot(leaf1=held("nxos", "live_n9kv_peer_gone", "vxlan")))
    assert sorted((c.path, c.before, c.after) for c in changes) == [
        (("vnis", "10010", "remote_vteps"), ["10.255.1.2"], []),
        (("vnis", "10020", "remote_vteps"), ["10.255.1.2"], [])]


def test_a_vni_for_something_unknown_is_refused():
    row = '{"TABLE_nve_vni": {"ROW_nve_vni": {"vni": "10010", "type": "L4 [10]"}}}'
    with pytest.raises(ParseError, match="what VNI 10010 is for"):
        collectors.get("nxos", "vxlan").read(row, "")

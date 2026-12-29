"""What is particular to the Cisco ASA."""
from pathlib import Path

import pytest

from pynsv import checks, collectors
from pynsv.checks import load
from pynsv.gui import words
from pynsv.inventory import Device
from pynsv.models import MODELS, Failover
from pynsv.snapshot import DeviceSnapshot, Snapshot, diff
from pynsv.transport import unknown_command_reply
from pynsv.transport.ssh import _why

GOLDEN = Path(__file__).parent / "golden" / "asa"
NAMEIF = ("Interface                Name                     Security\n"
          "GigabitEthernet0/0       outside                    0\n"
          "GigabitEthernet0/1       inside                   100\n")


def _case(feature, case):
    folder = GOLDEN / feature / case
    context = folder / "context.txt"
    return collectors.get("asa", feature).read(
        (folder / "input.txt").read_text(), context.read_text() if context.exists() else "")


def _said(feature, case="asav_9_24_clab_live"):
    return (GOLDEN / feature / case / "input.txt").read_text()


def test_a_shut_interface_is_down_though_its_line_protocol_is_up():
    port = _case("interfaces", "asav_9_24_clab_live").interfaces["Loopback2"]
    assert (port.admin_up, port.oper_up) == (False, False)
    assert port.mac_address is None         # 0000.0000.0000


@pytest.mark.parametrize("feature", ["ospf", "ospfv3", "routes", "arp", "vpn"])
def test_an_interface_goes_by_its_own_name_and_not_by_its_nameif(feature):
    (table,) = vars(_case(feature, "asav_9_24_clab_live")).values()
    seen = {hop.interface for row in table.values() for hop in row.next_hops} if (
        feature == "routes") else {row.interface for row in table.values()}
    assert "GigabitEthernet0/0" in seen and "outside" not in seen
    # Without that list it keeps the name it has, and nothing is lost.
    text = _said(feature)
    (bare,) = vars(collectors.get("asa", feature).read(text, "")).values()
    assert bare and "outside" in str(bare)


def test_equal_static_routes_are_one_route_with_two_next_hops():
    route = _case("routes", "asav_9_24_clab_live").routes["default|203.0.113.0/24"]
    assert [hop.address for hop in route.next_hops] == ["10.5.0.2", "10.5.0.33"]


def test_route_codes_of_two_words_and_a_time_before_the_interface():
    said = ("O IA     10.1.0.0 255.255.0.0 [110/20] via 192.0.2.1, 00:12:01, outside\n"
            "O*E2     0.0.0.0 0.0.0.0 [110/1] via 192.0.2.1, 1d02h, outside\n"
            "i L1     10.2.0.0 255.255.0.0 [115/20] via 192.0.2.1, 00:12:01, outside\n"
            "V        10.3.0.0 255.255.0.0 connected by VPN (advertised), outside\n")
    ipv6 = "IA  2001:DB8:1::/48 [115/20]\n     via fe80::1, inside\n"
    found = collectors.get("asa", "routes").read(said, f"{ipv6}\n{NAMEIF}").routes
    assert {r.prefix: r.protocol for r in found.values()} == {
        "10.1.0.0/16": "ospf", "0.0.0.0/0": "ospf", "10.2.0.0/16": "isis",
        "10.3.0.0/16": "other", "2001:db8:1::/48": "isis"}
    assert found["default|10.1.0.0/16"].next_hops[0].interface == "GigabitEthernet0/0"
    assert found["default|2001:db8:1::/48"].next_hops[0].interface == "GigabitEthernet0/1"


def test_a_family_that_was_not_agreed_does_not_make_a_session_up():
    """'(NoNeg)' is also what an ASA says for a while of a session that went down."""
    down = _case("bgp", "asav_9_24_down_clab_live").neighbors["default|2001:db8:5::1"]
    assert (down.state, down.prefixes_received) == ("idle", None)
    row = "192.0.2.1  4  65001  9  9  1  0  0 00:01:00  (NoNeg)\n"
    read = collectors.get("asa", "bgp").read
    (peer,) = read(row, "").neighbors.values()
    assert peer.state == "idle"             # nothing says that it is up
    (peer,) = read(row, "BGP neighbor is 192.0.2.1,  context single_vf,  remote AS 65001\n"
                        "  BGP state = Established, up for 00:01:00\n").neighbors.values()
    assert peer.state == "established"


def test_failover_that_is_off_has_no_units():
    assert _case("failover", "asav_9_24_off_clab_live") == Failover()


def test_the_pair_goes_by_primary_and_secondary_whichever_unit_answers():
    states = {case: {name: unit.state for name, unit in _case("failover", case).units.items()}
              for case in ("asav_9_24_clab_live", "asav_9_24_switched_clab_live",
                           "asav_9_24_mate_failed_clab_live")}
    assert list(states.values()) == [
        {"primary": "active", "secondary": "standby"},
        {"primary": "standby", "secondary": "active"},
        {"primary": "failed", "secondary": "active"}]


@pytest.mark.parametrize("said, failed", [
    ("Normal (Monitored)", []), ("Unknown (Waiting)", []), ("Normal (Not-Monitored)", []),
    ("Link Down (Shutdown)", []), ("Failed (Waiting)", ["GigabitEthernet0/0"]),
    ("No Link (Waiting)", ["GigabitEthernet0/0"])])
def test_a_monitored_interface_that_failed_is_named(said, failed):
    text = _said("failover").replace("Interface management", "Interface outside").replace(
        "Unknown (Waiting)", said)
    units = collectors.get("asa", "failover").read(text, NAMEIF).units
    assert units["primary"].failed_interfaces == failed


@pytest.mark.parametrize("said, state", [
    ("Not Detected", "absent"), ("Bulk Sync", "changing"), ("Cold Standby", "changing")])
def test_the_other_states_of_a_unit(said, state):
    text = _said("failover").replace("Standby Ready", said)
    assert collectors.get("asa", "failover").read(text, "").units["secondary"].state == state


def test_two_active_units_are_refused_rather_than_misread():
    text = "Failover On\n\n  This host:    Primary\n  Group 1       State:          Active\n"
    with pytest.raises(collectors.ParseError, match="one per group"):
        collectors.get("asa", "failover").read(text, "")


def test_a_tunnel_without_keys_in_both_directions_is_down():
    text = _said("vpn")
    head, _, _ = text.partition("    outbound esp sas:")
    (tunnel,) = collectors.get("asa", "vpn").read(head, "").tunnels.values()
    assert tunnel.state == "down"


def test_a_tunnel_for_one_port_says_so_and_a_remote_user_is_left_out():
    text = _said("vpn")
    port = text.replace("(10.7.2.0/255.255.255.0/0/0)", "(10.7.2.0/255.255.255.0/6/443)")
    (tunnel,) = collectors.get("asa", "vpn").read(port, "").tunnels.values()
    assert tunnel.remote == "10.7.2.0/24 protocol 6 port 443"
    assert not collectors.get("asa", "vpn").read(text.replace("{L2L,", "{RA,"), "").tunnels


def test_every_table_refuses_what_the_device_refused():
    for one in collectors.available():
        if one.platform == "asa":
            with pytest.raises(collectors.ParseError):
                one.read("ERROR: Command authorization failed\n", "")


def test_a_command_the_asa_does_not_know():
    assert unknown_command_reply("       ^\nERROR: % Invalid input detected at '^' marker.\n")
    assert unknown_command_reply("There are no ipsec sas\n") is None


def test_the_enable_password_is_that_of_the_login_unless_it_is_set(monkeypatch):
    device = Device(name="fw1", host="192.0.2.1", platform="asa")
    monkeypatch.setenv("PYNSV_USERNAME", "u")
    monkeypatch.setenv("PYNSV_PASSWORD", "p")
    monkeypatch.delenv("PYNSV_ENABLE", raising=False)
    assert device.enable_password() == "p"
    monkeypatch.setenv("PYNSV_ENABLE", "e")
    assert device.enable_password() == "e"
    assert "set PYNSV_ENABLE" in _why(device, OSError("readTimeout: operation timeout exceeded"))


PAIR = "failover: {primary: {state: active}, secondary: {state: standby}}"


@pytest.mark.parametrize("case, block, why", [
    ("asav_9_24_clab_live", PAIR, []),
    ("asav_9_24_mate_failed_clab_live", PAIR,
     ["failover unit primary: state is failed, not active",
      "failover unit secondary: state is active, not standby"]),
    ("asav_9_24_off_clab_live", "failover: {primary: present}",
     ["no failover unit primary"]),
    ("asav_9_24_clab_live", "vpn: {10.5.0.2: {state: up, ike: ikev1}}", []),
    ("asav_9_24_clab_live", "vpn: {10.7.2.0/24: {state: up}}", []),
    ("asav_9_24_down_clab_live", "vpn: {10.5.0.2: {state: up}}", ["no VPN tunnel 10.5.0.2"]),
])
def test_checks_on_a_firewall(tmp_path, case, block, why):
    path = tmp_path / "checks.yaml"
    path.write_text(f"checks:\n  - name: it\n    {block}\n")
    feature = block.partition(":")[0]
    (result,) = checks.run(load(path), _snapshot(feature, case))
    assert result.outcome == ("failed" if why else "passed")
    assert [line.partition("  ")[2] or line for line in result.why] == why


def _snapshot(feature, case):
    return Snapshot(
        created="2026-01-01T00:00:00+00:00",
        models={name: model.schema_version for name, model in MODELS.items()},
        devices={"fw1": DeviceSnapshot(platform="asa", features={
            feature: _case(feature, case).model_dump(mode="json")})})


def _words(feature, before, after):
    return [(one.what, one.before, one.after, one.result) for one in map(words.said, diff(
        _snapshot(feature, before), _snapshot(feature, after)))]


def test_changes_of_a_pair_and_of_a_tunnel_in_words():
    good = "asav_9_24_clab_live"
    assert sorted(_words("failover", good, "asav_9_24_switched_clab_live")) == [
        ("Primary unit", "active", "standby", "Changed"),
        ("Secondary unit", "standby", "active", "Changed")]
    assert sorted(_words("failover", good, "asav_9_24_mate_failed_clab_live")) == [
        ("Primary unit", "active", "failed", "Down"),
        ("Secondary unit", "standby", "active", "Changed")]
    assert _words("vpn", good, "asav_9_24_down_clab_live") == [
        ("VPN tunnel to 10.5.0.2 for 10.7.2.0/24", "there", "gone", "Gone")]

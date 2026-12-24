import json
from pathlib import Path

import pytest

from pynsv import genie
from pynsv.cli import main
from pynsv.genie import _schema, _standin, _tabular
from pynsv.genie._schema import Any, ListOf, Optional, Or, SchemaError, Use, validate
from pynsv.inventory import Device
from pynsv.transport import ReadOnlyError, ensure_read_only

GOLDEN = Path("tests/golden")
needs_genie = pytest.mark.skipif(not genie.available(), reason='needs "pynsv[genie]"')

SCHEMA = {
    "interfaces": {
        Any(): {
            "state": str,
            "mtu": int,
            Optional("description"): str,
            Optional("speed"): Or(int, "auto"),
            Optional("tags"): ListOf(str),
            Optional("flags"): hex,
            Optional("vlans"): {int: {"name": str}},
        },
    },
}


def port(**extra):
    return {"interfaces": {"Gi1": {"state": "up", "mtu": 1500, **extra}}}


# --- the schema check

@pytest.mark.parametrize("data", [
    port(),
    port(description="uplink", speed=1000, tags=["a", "b"]),
    port(speed="auto", vlans={10: {"name": "users"}}),
    {"interfaces": {}},
])
def test_output_that_fits_the_schema_passes(data):
    assert validate(SCHEMA, data) == data


@pytest.mark.parametrize("data, complaint", [
    ({"interfaces": {"Gi1": {"state": "up"}}}, "missing key 'mtu'"),
    (port(mtu="1500"), "expected int"),
    (port(colour="red"), "unexpected key 'colour'"),
    (port(speed="fast"), "fits none of the allowed forms"),
    (port(tags="a"), "expected a list"),
    (port(tags=["a", 2]), "expected str"),
    (port(vlans={"ten": {"name": "users"}}), "unexpected key 'ten'"),
    ({}, "missing key 'interfaces'"),
    ({"interfaces": []}, "expected a dict"),
])
def test_output_that_breaks_the_schema_is_refused(data, complaint):
    with pytest.raises(SchemaError, match=complaint):
        validate(SCHEMA, data)


def test_a_function_in_the_schema_converts_the_value():
    assert validate(SCHEMA, port(flags=16512))["interfaces"]["Gi1"]["flags"] == "0x4080"
    assert validate({"n": Use(int)}, {"n": "7"}) == {"n": 7}
    with pytest.raises(SchemaError, match="was refused"):
        validate({"n": Use(int)}, {"n": "seven"})


def test_the_error_says_where():
    with pytest.raises(SchemaError, match="interfaces > Gi1 > mtu"):
        validate(SCHEMA, port(mtu=None))


# --- the stand-in base class and placeholders

class Sample(_standin.MetaParser):
    cli_command = "show sample"
    schema = {"lines": int}
    helper = _standin.Placeholder("genie.parsergen")

    def cli(self, vrf="", output=None):
        text = self.device.execute(self.cli_command) if output is None else output
        if "tabular" in text:
            self.helper.oper_fill_tabular(device_output=text)
        return {"lines": len(text.splitlines())} if text else {}


def test_a_parser_fetches_its_output_from_the_device():
    device = _standin.device(None, "iosxe", {"show  sample": "a\nb\n"})
    assert Sample(device=device).parse(interface="ignored") == {"lines": 2}


def test_empty_output_is_an_error():
    with pytest.raises(_schema.SchemaEmptyParserError):
        Sample(device=_standin.device(None, "iosxe", {"show sample": ""})).parse()


def test_a_parser_that_wants_another_command_needs_a_device():
    with pytest.raises(genie.GenieNeedsDevice, match="asked for the output of 'show sample'"):
        Sample(device=_standin.device(None, "iosxe", {"show other": "x"})).parse()
    device = _standin.device(lambda command: f"sent {command}", "iosxe", {"show other": "x"})
    assert Sample(device=device).parse() == {"lines": 1}


def test_using_the_closed_core_while_parsing_is_an_error_not_a_wrong_answer():
    device = _standin.device(None, "iosxe", {"show sample": "tabular\n"})
    with pytest.raises(genie.GenieNeedsCore, match="genie.parsergen.oper_fill_tabular"):
        Sample(device=device).parse()


def test_a_parser_cannot_reach_past_execute():
    with pytest.raises(genie.GenieNeedsCore, match="device.configure"):
        _standin.device(None, "iosxe").configure("no shutdown")


# --- with the Genie parser package installed

@needs_genie
def test_find():
    assert genie.find("iosxe", "show   ip ospf  neighbor").class_name == "ShowIpOspfNeighbor"
    match = genie.find("iosxe", "show interfaces GigabitEthernet1/0/2")
    assert match.command == "show interfaces {interface}"
    assert match.arguments == {"interface": "GigabitEthernet1/0/2"}
    assert genie.find("nxos", "show version").os == "nxos"
    assert "show version" in genie.commands("junos")


@needs_genie
@pytest.mark.parametrize("platform, command", [
    ("iosxe", "show flux capacitor"), ("eos", "show version"), ("iosxe", "sh ver")])
def test_find_says_when_there_is_no_parser(platform, command):
    with pytest.raises(genie.NoGenieParser):
        genie.find(platform, command)


@needs_genie
@pytest.mark.parametrize("case", ["cat9300_17x", "c2960x_ios15", "c9800_wlc", "iol_17_18_clab_live",
                                  "iosv_15_9_clab_live"])
def test_genie_and_the_collector_agree_on_interfaces(case):
    folder = GOLDEN / "iosxe" / "interfaces" / case
    ours = json.loads((folder / "expected.json").read_text())["interfaces"]
    theirs = genie.parse("iosxe", "show interfaces", (folder / "input.txt").read_text())
    for name, port in ours.items():
        assert theirs[name]["enabled"] == port["admin_up"], name
        assert (theirs[name]["oper_status"] == "up") == port["oper_up"], name
        assert theirs[name]["mtu"] == port["mtu"], name
        assert theirs[name].get("description") == port["description"], name


@needs_genie
@pytest.mark.parametrize("command, case", [
    ("show ip bgp summary", "bgp/iol_17_18_clab_live"),
    ("show ip ospf neighbor", "ospf/iosv_15_9_clab_live"),
    ("show lldp neighbors detail", "lldp/c2960x_four_neighbors"),
    ("show ip route", "routes/cat9300_static_default"),
])
def test_other_real_captures_parse(command, case):
    text = (GOLDEN / "iosxe" / case / "input.txt").read_text()
    assert genie.parse("iosxe", command, text)


@needs_genie
def test_output_the_parser_does_not_recognise():
    with pytest.raises(genie.GenieError, match="found nothing it recognised"):
        genie.parse("iosxe", "show ip ospf neighbor", "% OSPF not enabled\n")


class Recorded:
    def __init__(self, text):
        self.text, self.sent = text, []

    def open(self): ...
    def close(self): ...

    def send(self, command):
        self.sent.append(ensure_read_only(command))
        return self.text


@needs_genie
def test_run_sends_the_command_and_parses_the_reply():
    transport = Recorded((GOLDEN / "iosxe/ospf/iol_17_18_clab_live/input.txt").read_text())
    device = Device(name="r2", host="192.0.2.1", platform="iosxe")
    out = genie.run(device, "show ip ospf neighbor", transport)
    assert transport.sent == ["show ip ospf neighbor"]
    assert "10.255.0.4" in out["interfaces"]["Ethernet0/1"]["neighbors"]


@needs_genie
def test_run_does_not_touch_the_device_when_there_is_no_parser():
    transport = Recorded("")
    with pytest.raises(genie.NoGenieParser):
        genie.run(Device(name="r2", host="192.0.2.1", platform="iosxe"), "show nonsense", transport)
    assert transport.sent == []


def test_only_show_commands_ever_reach_a_device():
    transport = Recorded("")
    device = _standin.device(transport.send, "iosxe")
    with pytest.raises(ReadOnlyError):
        device.execute("clear counters")


@needs_genie
def test_cli(capsys):
    assert main(["genie", "--platform", "iosxe", "--command", "show ip ospf neighbor",
                 str(GOLDEN / "iosxe/ospf/iol_17_18_clab_live/input.txt")]) == 0
    assert "Ethernet0/1" in json.loads(capsys.readouterr().out)["interfaces"]
    assert main(["genie", "--platform", "iosxe", "--list"]) == 0
    assert "show version" in capsys.readouterr().out.splitlines()
    assert main(["genie", "--platform", "eos", "--command", "show version", "README.md"]) == 2
    assert "no parser" in capsys.readouterr().err


@needs_genie
def test_the_genie_fixture_reads_from_a_recording(pytester, example):
    import shutil
    shutil.copytree(example, pytester.path, dirs_exist_ok=True)
    pytester.makepyfile(test_extra="""
        def test_ospf(device, genie):
            if device.platform != "iosxe":
                return
            out = genie(device, "show ip ospf neighbor")
            assert out["interfaces"]
    """)
    result = pytester.runpytest("test_extra.py", "--testbed", "testbed.yaml",
                                "--replay", "recordings/before")
    result.assert_outcomes(passed=2)


# --- the table reader

TABLE = """\
Some text before the table.

Interface              IP-Address      OK? Method Status                Protocol
Ethernet0/0            unassigned      YES unset  administratively down down
Ethernet0/1            10.1.0.2        YES manual up                    up

Interface              IP-Address      OK? Method Status                Protocol
Loopback0              10.255.0.2      YES manual up                    up
"""
HEADERS = ["Interface", "IP-Address", r"OK\?", "Method", "Status", "Protocol"]
LABELS = ["interface", "ip", "ok", "method", "status", "protocol"]


def test_table_rows_are_cut_at_the_header_positions():
    rows = _tabular.oper_fill_tabular(device_output=TABLE, header_fields=HEADERS,
                                      label_fields=LABELS, index=[0]).entries
    assert list(rows) == ["Ethernet0/0", "Ethernet0/1", "Loopback0"]
    assert rows["Ethernet0/0"]["status"] == "administratively down"
    assert rows["Ethernet0/1"] == {"interface": "Ethernet0/1", "ip": "10.1.0.2", "ok": "YES",
                                   "method": "manual", "status": "up", "protocol": "up"}


def test_table_can_stop_at_a_pattern_and_key_on_two_columns():
    rows = _tabular.oper_fill_tabular(device_output=TABLE, header_fields=HEADERS,
                                      label_fields=LABELS, index=[4, 0],
                                      table_terminal_pattern=r"^\n").entries
    assert set(rows) == {"administratively down", "up"}
    assert list(rows["up"]) == ["Ethernet0/1"]


def test_right_justified_columns_end_where_their_headers_end():
    text = ("Switch Ports Model              SW Image              Mode   \n"
            "------ ----- -----              ----------            ----   \n"
            "*    1 41    C9300-24P          CAT9K_IOSXE           BUNDLE \n")
    rows = _tabular.oper_fill_tabular(
        device_output=text, right_justified=True, index=[0],
        header_fields=["Switch", "Ports", "Model             ", "SW Image              ",
                       "Mode   "],
        label_fields=["switch", "ports", "model", "image", "mode"]).entries
    assert rows["*    1"]["image"] == "CAT9K_IOSXE" and rows["*    1"]["mode"] == "BUNDLE"


def test_no_header_means_no_rows():
    assert _tabular.oper_fill_tabular(device_output="nothing", header_fields=HEADERS).entries == {}


@needs_genie
def test_a_parser_that_reads_a_table():
    text = Path("tests/genie_output/iol_show_ip_interface_brief.txt").read_text()
    ports = genie.parse("iosxe", "show ip interface brief", text)["interface"]
    assert ports["Ethernet0/1"] == {"ip_address": "10.1.0.2", "interface_is_ok": "YES",
                                    "method": "manual", "status": "up", "protocol": "up"}

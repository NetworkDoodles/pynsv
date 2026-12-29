"""SolarWinds and ServiceNow, against servers that answer like them."""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from pynsv import servicenow, sources
from pynsv.cli import main
from pynsv.inventory import InventoryError, load_testbed

EXAMPLE = Path(__file__).parent.parent / "examples" / "prepost"
CHECKS = ("--checks", str(EXAMPLE / "checks.yaml"))
CHANGE = "a" * 32

IOSXE = ("Cisco IOS Software [Bengaluru], Catalyst L3 Switch Software (CAT9K_IOSXE), Version "
         "17.6.4, RELEASE SOFTWARE (fc1)\r\nTechnical Support: http://www.cisco.com/techsupport")
NXOS = "Cisco NX-OS(tm) nxos.9.3.8.bin, Software (nxos), Version 9.3(8), RELEASE SOFTWARE"
EOS = "Arista Networks EOS version 4.32.1F running on an Arista Networks DCS-7050SX3-48YC8"
JUNOS = "Juniper Networks, Inc. mx204 internet router, kernel JUNOS 22.4R3.25"
IOSXR = "Cisco IOS XR Software (NCS-5500), Version 7.5.2"
ASA = "Cisco Adaptive Security Appliance Version 9.16(4)"
PANOS = "Palo Alto Networks PA-400 series firewall"


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.asked, self.nodes, self.items = [], [], []
        self.hidden: set[int] = set()       # records this login may not read
        self.fail: dict[str, tuple[int, str]] = {}
        self.url = f"http://127.0.0.1:{self.server_port}"

    def of(self, method):
        return [one for one in self.asked if one[0] == method]


class Handler(BaseHTTPRequestHandler):
    server: Server

    def answer(self):
        parts = urlsplit(self.path)
        query = {name: held[0] for name, held in parse_qs(parts.query).items()}
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.asked.append((self.command, parts.path, query, dict(self.headers), body))
        code, said, more = 200, {}, {}
        for path, refused in self.server.fail.items():
            if f"{self.command} {parts.path}".startswith(path):
                code, said = refused
                break
        else:
            if parts.path.endswith("/Json/Query"):
                said = {"results": self.server.nodes}
            elif parts.path == "/oauth_token.do":
                said = {"access_token": f"t{len(self.server.asked)}", "expires_in": 1799}
            elif parts.path.endswith("/attachment/file"):
                code, said = 201, {"result": {"sys_id": "b" * 32}}
            elif self.command == "PATCH":
                said = {"result": {"sys_id": CHANGE}}
            elif parts.path.endswith(("/change_request", "/change_task")):
                number = query["sysparm_query"].removeprefix("number=")
                said = {"result": [{"sys_id": CHANGE, "number": number}]
                        if number.endswith("0001") else []}
            else:
                start = int(query["sysparm_offset"])
                page = range(start, min(start + int(query["sysparm_limit"]),
                                        len(self.server.items)))
                said = {"result": [self.server.items[n] for n in page
                                   if n not in self.server.hidden]}
                more = {"X-Total-Count": str(len(self.server.items))}
        self.send_response(code)
        for name, value in more.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write((said if isinstance(said, str) else json.dumps(said)).encode())

    do_GET = do_POST = do_PATCH = answer

    def log_message(self, *args):
        pass


@pytest.fixture
def server(monkeypatch):
    sources._answers.clear()
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY", "SERVICENOW_TOKEN",
                 "SERVICENOW_CLIENT_ID", "SERVICENOW_CLIENT_SECRET"):
        monkeypatch.delenv(name, raising=False)
    for product in ("SOLARWINDS", "SERVICENOW"):
        monkeypatch.setenv(f"{product}_USERNAME", "reader")
        monkeypatch.setenv(f"{product}_PASSWORD", "pässword:1")
    with Server() as one:
        threading.Thread(target=one.serve_forever, args=(0.01,), daemon=True).start()
        yield one
        one.shutdown()


@pytest.fixture
def testbed(server, tmp_path):
    def write(product, more="", rest=""):
        path = tmp_path / "testbed.yaml"
        path.write_text(f"{product}:\n  url: {server.url}\n{more}{rest}")
        return path
    return write


def node(name, said=IOSXE, address="192.0.2.1", kind="Catalyst 93xx"):
    return {"NodeID": 7, "Caption": name, "IPAddress": address, "MachineType": kind,
            "NodeDescription": said}


def item(name, said=IOSXE, address="192.0.2.1", model="C9300-48P", **more):
    row = {"sys_id": "c" * 32, "name": name, "ip_address": address, "short_description": said,
           "sys_class_name": "IP Switch", "operational_status": "Operational", **more}
    return {field: {"display_value": value, "value": value} for field, value in row.items()
            } | {"model_id": {"display_value": model, "value": "d" * 32}}


WHAT = [("sw1", IOSXE), ("n1", NXOS), ("leaf1", EOS), ("mx1", JUNOS), ("xr1", IOSXR),
        ("asa1", ASA), ("fw1", PANOS)]
KNOWN = {"sw1": "iosxe", "n1": "nxos", "leaf1": "eos", "mx1": "junos", "xr1": "iosxr",
         "asa1": "asa"}


def platforms(found):
    return {name: one.platform for name, one in found.devices.items()}


def test_solarwinds(server, testbed):
    server.nodes = [node(name, said) for name, said in WHAT] + [
        node("bare", address=""), node("ping", said="", kind="Unknown"), node("", said=EOS),
        node("mute", said="", kind=""), node("twin"), node("twin")]
    found = load_testbed(testbed("solarwinds"))
    assert platforms(found) == KNOWN
    assert found.devices["sw1"].host == "192.0.2.1"
    assert found.skipped == {
        "fw1": "pyNSV doesn't know what runs on Catalyst 93xx",
        "ping": "pyNSV doesn't know what runs on Unknown",
        "mute": "SolarWinds has no description of it", "bare": "it has no address",
        "node 7": "it has no name", "twin": "2 devices have this name"}
    [(method, path, _, headers, body)] = server.asked
    assert (method, path) == ("POST", "/SolarWinds/InformationService/v3/Json/Query")
    scheme, login = headers["Authorization"].split()
    assert (scheme, base64.b64decode(login).decode()) == ("Basic", "reader:pässword:1")
    assert "WHERE" not in json.loads(body)["query"]


def test_solarwinds_filters_and_platforms(server, testbed):
    server.nodes = [node("ap1", said="", kind="Our Switch")]
    found = load_testbed(testbed(
        "solarwinds", "  filters: {Vendor: [Cisco, \"O'Hara\"], CustomProperties.Site: ams}\n"
        "  platforms: {our switch: iosxe}\n"))
    assert platforms(found) == {"ap1": "iosxe"}
    asked = json.loads(server.asked[0][4])
    assert ("WHERE (n.Vendor = @v0 OR n.Vendor = @v1) AND (n.CustomProperties.Site = @v2)"
            in asked["query"])
    assert asked["parameters"] == {"v0": "Cisco", "v1": "O'Hara", "v2": "ams"}


def test_solarwinds_field_names_stay_names(server, testbed):
    with pytest.raises(InventoryError, match="isn't a field"):
        load_testbed(testbed("solarwinds", '  filters: {"Vendor = 1 OR 1": 1}\n'))
    assert not server.asked


def test_solarwinds_has_a_port_of_its_own():
    from pynsv.solarwinds import _address
    assert _address("https://orion.example.com") == "https://orion.example.com:17774"
    assert _address("https://orion.example.com:17778") == "https://orion.example.com:17778"


@pytest.mark.parametrize("product", ["solarwinds", "servicenow"])
def test_a_login_is_needed_and_can_be_refused(server, testbed, monkeypatch, product):
    path = testbed(product, "  table: cmdb_ci_netgear\n" if product == "servicenow" else "")
    server.fail = {"POST": (401, "{}"), "GET": (401, "{}")}
    with pytest.raises(InventoryError, match=r"refused the login \(401\)"):
        load_testbed(path)
    monkeypatch.delenv(f"{product.upper()}_PASSWORD")
    with pytest.raises(InventoryError, match=f"set {product.upper()}_PASSWORD") as raised:
        load_testbed(path)
    assert ("API key" in str(raised.value)) == (product == "servicenow")


def test_servicenow(server, testbed, monkeypatch):
    server.items = [item(name, said) for name, said in WHAT] + [item("bare", address="")]
    monkeypatch.setenv("SERVICENOW_TOKEN", "k3y")
    found = load_testbed(testbed("servicenow", "  table: cmdb_ci_netgear\n"))
    assert platforms(found) == KNOWN
    assert found.skipped["fw1"] == "pyNSV doesn't know what runs on C9300-48P"
    assert found.skipped["bare"] == "it has no address"
    [(_, path, query, headers, _)] = server.asked
    assert path == "/api/now/table/cmdb_ci_netgear"
    assert query["sysparm_query"] == "operational_status=1^ORDERBYsys_id"
    assert {name.lower(): value for name, value in headers.items()}["x-sn-apikey"] == "k3y"
    assert "Authorization" not in headers


def test_servicenow_with_an_oauth_client(server, testbed, monkeypatch):
    server.items = [item("sw1")]
    monkeypatch.setenv("SERVICENOW_CLIENT_ID", "id")
    path = testbed("servicenow", "  table: cmdb_ci_netgear\n")
    with pytest.raises(InventoryError, match="set SERVICENOW_CLIENT_SECRET"):
        load_testbed(path)
    monkeypatch.setenv("SERVICENOW_CLIENT_SECRET", "s&cret")
    assert platforms(load_testbed(path)) == {"sw1": "iosxe"}
    assert platforms(load_testbed(path)) == {"sw1": "iosxe"}
    token, rows = server.asked      # the second time, the answer was still good
    assert (token[1], token[2]) == ("/oauth_token.do", {})
    assert parse_qs(token[4].decode()) == {
        "grant_type": ["client_credentials"], "client_id": ["id"], "client_secret": ["s&cret"]}
    assert rows[3]["Authorization"] == "Bearer t1"
    sources._answers.clear()
    server.fail = {"POST /oauth": (401, '{"error": "access_denied"}')}
    with pytest.raises(InventoryError, match="no token for the OAuth client"):
        load_testbed(path)


def test_servicenow_goes_on_after_a_page_it_may_not_see(server, testbed):
    server.items = [item(f"sw{n}") for n in range(1100)]
    server.hidden = set(range(500, 1000))
    found = load_testbed(testbed("servicenow", "  table: cmdb_ci_ip_switch\n"))
    assert len(found.devices) == 600
    assert [one[2]["sysparm_offset"] for one in server.asked] == ["0", "500", "1000"]


def test_servicenow_filters(server, testbed):
    server.items = [item("sw1", **{"location.name": "Amsterdam"})]
    more = "  table: cmdb_ci_netgear\n  filters: {location.name: [Amsterdam, Utrecht]}\n"
    load_testbed(testbed("servicenow", more))
    assert server.asked[0][2]["sysparm_query"] == (
        "location.nameINAmsterdam,Utrecht^operational_status=1^ORDERBYsys_id")
    with pytest.raises(InventoryError, match="has no field 'sight'"):
        load_testbed(testbed("servicenow", "  table: cmdb_ci_netgear\n  filters: {sight: x}\n"))
    with pytest.raises(InventoryError, match=r"without \^ or a comma"):
        load_testbed(testbed("servicenow",
                             '  table: cmdb_ci_netgear\n  filters: {name: "x^ORname=y"}\n'))
    with pytest.raises(InventoryError, match="Name it"):
        load_testbed(testbed("servicenow", "  filters: {name: x}\n"))


def test_one_device_in_two_places(server, tmp_path):
    server.nodes, server.items = [node("sw1")], [item("sw1")]
    path = tmp_path / "testbed.yaml"
    path.write_text(f"solarwinds: {{url: '{server.url}'}}\n"
                    f"servicenow: {{url: '{server.url}', table: cmdb_ci_netgear}}\n")
    with pytest.raises(InventoryError, match="sw1 is in both SolarWinds and ServiceNow"):
        load_testbed(path)


REST = """devices:
  leaf1: {host: 192.0.2.11, platform: eos}
  r1: {host: 192.0.2.41, platform: iosxe}
"""


@pytest.fixture
def check(testbed):
    def run(*args, after="after", number="CHG0030001"):
        return main(["check", *CHECKS, "--testbed", str(testbed("servicenow", rest=REST)),
                     "--replay", str(EXAMPLE / "recordings" / after), "--change", number, *args])
    return run


def test_results_go_on_a_change(server, check, capsys):
    assert check("--baseline", str(EXAMPLE / "baseline.json")) == 1
    said = capsys.readouterr()
    assert "a work note and a report on CHG0030001" in said.err
    assert [(one[0], one[1]) for one in server.asked] == [
        ("GET", "/api/now/table/change_request"), ("POST", "/api/now/attachment/file"),
        ("PATCH", f"/api/now/table/change_request/{CHANGE}")]
    _, _, query, headers, page = server.asked[1]
    assert (query["table_name"], query["table_sys_id"]) == ("change_request", CHANGE)
    assert headers["Content-Type"] == "text/html"
    assert page.startswith(b"<!doctype html>") or page.startswith(b"<!DOCTYPE html>")
    note = json.loads(server.asked[2][4])
    assert note.keys() == {"work_notes"}
    assert "2 of 4 checks failed" in note["work_notes"]
    assert query["file_name"] in note["work_notes"]


def test_a_change_task(server, check):
    assert check(after="before", number="ctask0010001") == 0
    assert server.of("PATCH")[0][1] == f"/api/now/table/change_task/{CHANGE}"


@pytest.mark.parametrize(("fail", "number", "words", "noted"), [
    ({}, "CHG0039999", "has no CHG0039999", 0),
    ({"GET": (401, "{}")}, "CHG0030001", "refused the login", 0),
    ({"PATCH": (403, "{}")}, "CHG0030001", "refused the login", 1),
    ({"POST": (403, "{}")}, "CHG0030001", "has the work note, but not the report", 1),
    ({"GET": (200, "<html>hibernating")}, "CHG0030001", "didn't answer with JSON", 0)])
def test_results_that_dont_arrive(server, check, capsys, fail, number, words, noted):
    """The answer is still printed, and a run that was fine isn't any more."""
    server.fail = fail
    assert check(after="before", number=number) == 2
    said = capsys.readouterr()
    assert "All 4 checks passed" in said.out
    assert words in said.err
    assert len(server.of("PATCH")) == noted
    if "POST" in fail:
        assert "attached" not in json.loads(server.of("PATCH")[0][4])["work_notes"]


def test_what_change_needs(server, check, capsys):
    assert check(number="INC0010001") == 2
    assert "isn't the number of a change" in capsys.readouterr().err
    assert main(["check", *CHECKS, "--testbed", str(EXAMPLE / "testbed.yaml"),
                 "--change", "CHG0030001", "--replay", "x"]) == 2
    assert "--change needs servicenow:" in capsys.readouterr().err
    assert not server.asked


def test_changes_only_needs_no_login_until_then(server, testbed, monkeypatch):
    monkeypatch.delenv("SERVICENOW_PASSWORD")
    assert load_testbed(testbed("servicenow", rest=REST)).devices.keys() == {"leaf1", "r1"}
    assert not server.asked


def test_a_note_stays_text_and_short():
    note = servicenow.note("[code]<b>x</b>[/CODE] [codec]", "a.html")
    assert "[code]" not in note.lower() and "[/code]" not in note.lower()
    assert "[codec]" in note
    assert len(servicenow.note("line\n" * 5000, "a.html")) < 4000


def test_one_very_long_name_does_not_push_the_list_off_the_screen(server, testbed, capsys):
    server.items = [item("sw1"), item("x" * 200)]
    path = testbed("servicenow", "  table: cmdb_ci_netgear\n")
    assert main(["devices", "--testbed", str(path)]) == 0
    first, second = capsys.readouterr().out.splitlines()
    assert len(first) < 70 and first.startswith("sw1 ")
    assert second.startswith("x" * 200 + "  iosxe")

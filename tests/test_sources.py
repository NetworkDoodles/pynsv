"""Devices from NetBox and Nautobot, against servers that answer like them."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from pynsv import sources
from pynsv.cli import main
from pynsv.inventory import InventoryError, load_testbed

TOKEN = "nbt_abc.s3cret"


def netbox(name, address="192.0.2.1/24", platform="cisco-ios-xe", **more):
    return {"id": 7, "name": name, "display": name or "C9300 (7)",
            "primary_ip": {"id": 1, "address": address, "family": {"value": 4}}
            if address else None,
            "platform": {"id": 2, "name": platform.title(), "slug": platform}
            if platform else None, **more}


def nautobot(name, four="198.51.100.1/32", six=None, driver="arista_eos", platform="Leaf OS"):
    return {"id": "0a1b", "name": name, "display": name,
            "primary_ip4": {"address": four, "host": "x"} if four else None,
            "primary_ip6": {"address": six, "host": "x"} if six else None,
            "platform": {"name": platform, "network_driver": driver} if platform else None}


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.rows, self.asked, self.answer, self.size = [], [], None, 1000
        self.refuse = None
        self.url = f"http://127.0.0.1:{self.server_port}"


class Handler(BaseHTTPRequestHandler):
    server: Server

    def do_POST(self):
        """The plugin, which knows the devices the server has."""
        given = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["results"]
        self.server.asked.append((self.command, self.path, given, dict(self.headers)))
        names = {row["name"] for row in self.server.rows}
        code, body, headers = self.server.refuse or (201, json.dumps({
            "saved": [], "unknown": [one["device"] for one in given
                                     if one["device"] not in names]}), {})
        self.send_response(code)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        self.server.asked.append((self.command, parts.path, query, dict(self.headers)))
        code, body, headers = self.server.answer or (200, None, {})
        if body is None:
            start = int(query["offset"][0])
            end = start + min(int(query["limit"][0]), self.server.size)
            rows = self.server.rows
            body = json.dumps({
                "count": len(rows), "results": rows[start:end], "previous": None,
                "next": "http://192.0.2.99/elsewhere" if end < len(rows) else None})
        self.send_response(code)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


@pytest.fixture
def server(monkeypatch):
    sources._answers.clear()
    monkeypatch.setenv("NETBOX_TOKEN", TOKEN)
    monkeypatch.setenv("NAUTOBOT_TOKEN", "0123abcd")
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    with Server() as one:
        threading.Thread(target=one.serve_forever, args=(0.01,), daemon=True).start()
        yield one
        one.shutdown()


@pytest.fixture
def testbed(server, tmp_path):
    def write(product="netbox", more="", rest=""):
        path = tmp_path / "testbed.yaml"
        path.write_text(f"{product}:\n  url: {server.url}\n{more}{rest}")
        return path
    return write


def test_netbox(server, testbed):
    server.rows = [
        netbox("r1"), netbox("sw1", "2001:db8::5/64", "nx-os"), netbox("old", None),
        netbox("fw1", platform="panos"), netbox("bare", platform=""), netbox(None),
        netbox("twin"), netbox("twin", "192.0.2.9/24")]
    found = load_testbed(testbed())
    assert {name: (one.host, one.platform) for name, one in found.devices.items()} == {
        "r1": ("192.0.2.1", "iosxe"), "sw1": ("2001:db8::5", "nxos")}
    assert found.skipped == {
        "old": "it has no primary address", "fw1": "pyNSV can't read platform panos",
        "bare": "it has no platform", "C9300 (7)": "it has no name",
        "twin": "2 devices have this name"}
    [(method, path, query, headers)] = server.asked
    assert (method, path) == ("GET", "/api/dcim/devices/")
    assert query["status"] == ["active"]
    assert headers["Authorization"] == f"Bearer {TOKEN}"


def test_nautobot(server, testbed):
    server.rows = [nautobot("leaf1"), nautobot("leaf2", None, "2001:db8::1/128", "juniper_junos"),
                   nautobot("leaf3", driver="", platform="Cisco NX-OS"), nautobot("leaf4", None)]
    found = load_testbed(testbed("nautobot"))
    assert {name: (one.host, one.platform) for name, one in found.devices.items()} == {
        "leaf1": ("198.51.100.1", "eos"), "leaf2": ("2001:db8::1", "junos"),
        "leaf3": ("198.51.100.1", "nxos")}
    assert found.skipped == {"leaf4": "it has no primary address"}
    [(_, _, query, headers)] = server.asked
    assert query["status"] == ["Active"]
    assert query["depth"] == ["1"]
    assert headers["Authorization"] == "Token 0123abcd"


def test_nautobot_with_a_token_for_devices_only(server, testbed):
    """The rest of what it asks for comes as a display name."""
    server.rows = [{**nautobot(name), "primary_ip4": {"id": "1", "display": "192.0.2.7/24"},
                    "platform": {"id": "2", "display": platform}}
                   for name, platform in (("leaf1", "Arista EOS"), ("leaf2", "Leaf software"))]
    found = load_testbed(testbed("nautobot"))
    assert {name: (one.host, one.platform) for name, one in found.devices.items()} == {
        "leaf1": ("192.0.2.7", "eos")}
    assert found.skipped == {"leaf2": "the token may not view its platform, Leaf software"}


def test_every_page_is_read_from_the_same_address(server, testbed):
    """Also when a server gives fewer at a time than it was asked for."""
    server.rows = [netbox(f"r{n}", f"192.0.2.{n}/24") for n in range(1, 251)]
    server.size = 100
    assert len(load_testbed(testbed()).devices) == 250
    assert [one[2]["offset"] for one in server.asked] == [["0"], ["100"], ["200"]]


def test_filters(server, testbed):
    load_testbed(testbed(more="  filters: {site: [ams, lon], status: staged, name__ic: leaf,"
                              " has_primary_ip: true, cf_owner: ops}\n"))
    query = server.asked[0][2]
    assert query["site"] == ["ams", "lon"]
    assert query["status"] == ["staged"]
    assert query["has_primary_ip"] == ["true"]
    assert query["cf_owner"] == ["ops"]


def test_names_of_your_own_go_first(server, testbed):
    server.rows = [netbox("r1", platform="campus-switch"), netbox("r2", platform="ios")]
    found = load_testbed(testbed(more="  platforms: {Campus Switch: iosxe, ios: eos}\n"))
    assert {name: one.platform for name, one in found.devices.items()} == {
        "r1": "iosxe", "r2": "eos"}


def test_what_the_testbed_says_goes_first(server, testbed):
    server.rows = [netbox("r1"), netbox("old", None), netbox("r2")]
    found = load_testbed(testbed(rest="""devices:
  r1: {legacy_ssh: true, host: r1.example.com}
  old: {host: 192.0.2.50, platform: iosxe}
  lab: {host: 192.0.2.60, platform: eos}
"""))
    assert set(found.devices) == {"r1", "old", "r2", "lab"}
    assert found.devices["r1"].legacy_ssh
    assert found.devices["r1"].host == "r1.example.com"
    assert found.devices["r1"].platform == "iosxe"
    assert not found.skipped


def test_asked_once_a_minute_at_most(server, testbed, monkeypatch):
    path = testbed()
    server.rows = [netbox("r1")]
    now = 1000.0
    monkeypatch.setattr(sources.time, "monotonic", lambda: now)
    load_testbed(path)
    load_testbed(path)
    assert len(server.asked) == 1
    now += 61
    load_testbed(path)
    assert len(server.asked) == 2
    monkeypatch.setenv("NETBOX_TOKEN", "another")
    load_testbed(path)
    assert len(server.asked) == 3


@pytest.mark.parametrize(("answer", "words"), [
    ((403, '{"detail": "Invalid token"}', {}), "refused the token (403)"),
    ((302, "", {"Location": "http://192.0.2.99/"}), "redirects to another address"),
    ((400, '{"site": ["nowhere is not a choice"]}', {}), "nowhere is not a choice"),
    ((502, "<html>Bad gateway</html>", {}), "answered 502"),
    ((200, "<html>Log in</html>", {}), "didn't answer with JSON"),
    ((404, "<html>No</html>", {}), "answered 404"),
    ((200, "[]", {}), "didn't answer with a list of devices")])
def test_a_server_that_wont(server, testbed, answer, words):
    server.answer = answer
    with pytest.raises(InventoryError) as raised:
        load_testbed(testbed())
    assert words in str(raised.value)
    assert "s3cret" not in str(raised.value)
    assert "<html>" not in str(raised.value)
    assert len(server.asked) == 1


def test_a_server_that_isnt_there(server, tmp_path):
    path = tmp_path / "testbed.yaml"
    path.write_text("netbox: {url: 'http://127.0.0.1:1'}\n")
    with pytest.raises(InventoryError, match="can't be reached"):
        load_testbed(path)


@pytest.mark.parametrize(("more", "words"), [
    ("  filters: {stie: ams}\n", "no filter 'stie'"),
    ("  filters: {limit: 5}\n", "limit"),
    ("  platforms: {x: panos}\n", "unknown platform 'panos'"),
    ("  token: s3cret\n", "token"),
    ("  ca_file: missing.pem\n", "missing.pem can't be read")])
def test_mistakes(server, testbed, more, words):
    with pytest.raises(InventoryError) as raised:
        load_testbed(testbed(more=more))
    assert words in str(raised.value)
    assert not server.asked


@pytest.mark.parametrize("url", ["netbox.example.com", "https://me:pw@netbox.example.com",
                                 "file:///etc/passwd", "https://netbox.example.com/?token=x"])
def test_addresses_that_wont_do(server, tmp_path, url):
    path = tmp_path / "testbed.yaml"
    path.write_text(f"netbox: {{url: '{url}'}}\n")
    with pytest.raises(InventoryError):
        load_testbed(path)


def test_no_token(server, testbed, monkeypatch):
    monkeypatch.delenv("NETBOX_TOKEN")
    with pytest.raises(InventoryError, match="set NETBOX_TOKEN"):
        load_testbed(testbed())
    monkeypatch.setenv("MINE", "abc")
    load_testbed(testbed(more="  token_env: MINE\n"))
    assert server.asked[0][3]["Authorization"] == "Token abc"


def test_a_name_in_both(server, testbed):
    server.rows = [{**netbox("r1"), **{k: v for k, v in nautobot("r1").items() if "ip" in k}}]
    with pytest.raises(InventoryError, match="r1 is in both"):
        load_testbed(testbed(rest=f"nautobot:\n  url: {server.url}\n"))


def test_the_command(server, testbed, capsys):
    server.rows = [netbox("r1"), netbox("old", None)]
    path = str(testbed())
    assert main(["devices", "--testbed", path]) == 0
    said = capsys.readouterr().out
    assert "r1   iosxe   192.0.2.1" in said
    assert "Left out: 1\nold  it has no primary address" in said
    assert main(["devices", "--testbed", path, "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "devices": {"r1": {"host": "192.0.2.1", "platform": "iosxe"}},
        "left_out": {"old": "it has no primary address"}}


def test_learn_says_what_it_leaves_out(server, testbed, tmp_path, capsys):
    server.rows = [netbox("old", None)]
    main(["learn", "--testbed", str(testbed()), "--replay", str(tmp_path),
          "-o", str(tmp_path / "x.json")])
    assert "left out: 1 device(s)" in capsys.readouterr().err


def test_in_the_browser(server, testbed, tmp_path):
    pytest.importorskip("starlette")
    pytest.importorskip("jinja2")
    from starlette.testclient import TestClient

    from pynsv.gui import demo
    from pynsv.gui.app import Gui
    from pynsv.gui.folder import Folder
    server.rows = [netbox("r1"), netbox("<old>", None)]
    testbed()
    gui = Gui(Folder(tmp_path), demo.Reader(0), port=8765, needs_login=False)
    http = TestClient(gui.app, base_url="http://127.0.0.1:8765")
    http.get(f"/?key={gui.keys.key}")
    page = http.get("/devices").text
    assert "192.0.2.1" in page
    assert "<strong>&lt;old&gt;</strong></td><td>it has no primary address" in page
    server.answer = (403, "{}", {})
    sources._answers.clear()
    assert "refused the token" in http.get("/devices").text


EXAMPLE = Path(__file__).parent.parent / "examples" / "prepost"


@pytest.fixture
def check(testbed):
    """``pynsv check --send`` on the recorded example, with its devices in NetBox."""
    def run(*args, after="after", rest="""devices:
  leaf1: {host: 192.0.2.11, platform: eos}
  r1: {host: 192.0.2.41, platform: iosxe}
"""):
        return main(["check", "--testbed", str(testbed(rest=rest)), "--send",
                     "--replay", str(EXAMPLE / "recordings" / after), *args])
    return run


BASELINE = ("--baseline", str(EXAMPLE / "baseline.json"))
CHECKS = ("--checks", str(EXAMPLE / "checks.yaml"))


def test_results_are_sent(server, check, capsys):
    server.rows = [netbox("leaf1", platform="eos")]
    assert check(*BASELINE, *CHECKS) == 1
    said = capsys.readouterr()
    assert "2 of 4 checks failed" in said.out
    assert "1 device(s)" in said.err
    assert "has no single device r1" in said.err
    [(_, path, given, headers)] = [one for one in server.asked if one[0] == "POST"]
    assert path == "/api/plugins/pynsv/reports/"
    assert headers["Authorization"] == f"Bearer {TOKEN}"
    leaf1, r1 = given
    assert (leaf1["device"], leaf1["verdict"], r1["verdict"]) == ("leaf1", "failed", "changed")
    assert leaf1["data"]["change_count"] == len(leaf1["data"]["changes"]) == 4
    assert leaf1["data"]["baseline"]["name"] == "baseline.json"
    assert {row["outcome"] for row in leaf1["data"]["checks"]} == {"failed", "passed"}
    assert "192.0.2" not in json.dumps(given)


def test_a_good_result_is_sent_too(server, check):
    server.rows = [netbox("leaf1", platform="eos"), netbox("r1")]
    assert check(*CHECKS, after="before") == 0
    given = server.asked[-1][2]
    assert {one["verdict"] for one in given} == {"passed"}
    assert {one["data"]["baseline"] for one in given} == {None}


@pytest.mark.parametrize(("answer", "words"), [
    ((404, "<html>", {}), "doesn't have the pyNSV plugin"),
    ((403, "{}", {}), "refused the token"),
    ((400, '{"results": ["This pyNSV and this plugin"]}', {}), "This pyNSV and this plugin"),
    ((302, "", {"Location": "http://192.0.2.99/"}), "redirects"),
    ((200, "{}", {}), "didn't answer the way")])
def test_results_that_dont_arrive(server, check, capsys, answer, words):
    """The answer is still printed, and a run that was fine isn't any more."""
    server.refuse = answer
    assert check(*CHECKS, after="before") == 2
    said = capsys.readouterr()
    assert "All 4 checks passed" in said.out
    assert words in said.err
    assert check(*CHECKS) == 1


def test_nowhere_to_send_to(tmp_path, capsys):
    assert main(["check", *CHECKS, "--testbed", str(EXAMPLE / "testbed.yaml"), "--send",
                 "--replay", str(tmp_path)]) == 2
    assert "--send needs netbox: or nautobot:" in capsys.readouterr().err
    assert main(["check", *CHECKS, "--snapshot", str(EXAMPLE / "baseline.json"), "--send"]) == 2
    assert "--send is for reading devices" in capsys.readouterr().err


def test_many_devices_are_sent_in_parts(server, testbed):
    source = load_testbed(testbed()).sources["netbox"]
    unknown = sources.send("netbox", source, Path(), [{"device": f"r{n}"} for n in range(120)])
    assert len(unknown) == 120
    assert [len(one[2]) for one in server.asked[1:]] == [50, 50, 20]

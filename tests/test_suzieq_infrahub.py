"""SuzieQ and Infrahub, against servers that answer like them."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from pynsv import sources
from pynsv.inventory import InventoryError, load_testbed


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.asked, self.said, self.nodes, self.code = [], None, [], 200
        self.url = f"http://127.0.0.1:{self.server_port}"


class Handler(BaseHTTPRequestHandler):
    server: Server

    def answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.asked.append((self.command, self.path, self.headers, body))
        said = self.server.said
        if said is None:
            asked = json.loads(body)["query"]
            start = int(asked.partition("offset: ")[2].partition(",")[0])
            said = {"data": {"found": {"edges": [
                {"node": node} for node in self.server.nodes[start:start + 200]]}}}
        self.send_response(self.server.code)
        self.end_headers()
        self.wfile.write(json.dumps(said).encode())

    do_GET = do_POST = answer

    def log_message(self, *args):
        pass


@pytest.fixture
def server(monkeypatch):
    sources._answers.clear()
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SUZIEQ_TOKEN", "k3y")
    monkeypatch.setenv("INFRAHUB_TOKEN", "k3y")
    with Server() as one:
        threading.Thread(target=one.serve_forever, args=(0.01,), daemon=True).start()
        yield one
        one.shutdown()


@pytest.fixture
def load(server, tmp_path):
    def read(product, more=""):
        path = tmp_path / "testbed.yaml"
        path.write_text(f"{product}:\n  url: {server.url}\n{more}")
        return load_testbed(path)
    return read


def polled(name, runs, address="192.0.2.1", model="vm"):
    return {"namespace": "ams", "hostname": name, "address": address, "os": runs, "model": model}


def test_suzieq(server, load):
    server.said = [
        polled("leaf1", "eos"), polled("n1", "nxos"), polled("sw1", "ios"), polled("r1", "iosxe"),
        polled("xr1", "iosxr"), polled("mx1", "junos-mx"), polled("q1", "junos-qfx"),
        polled("named", "eos", "leaf9.example.com"), polled("v6", "eos", "2001:db8::1"),
        polled("port", "eos", "lab.example.com:9008"), polled("box", "linux"),
        polled("quiet", "", "192.0.2.9"), polled("bare", "eos", ""),
        polled("odd", "eos", "$(id)"), polled("twin", "eos"), polled("twin", "eos")]
    found = load("suzieq", "  filters: {namespace: [ams, rtm], status: alive}\n")
    assert {name: one.platform for name, one in found.devices.items()} == {
        "leaf1": "eos", "n1": "nxos", "sw1": "iosxe", "r1": "iosxe", "xr1": "iosxr",
        "mx1": "junos", "q1": "junos", "named": "eos", "v6": "eos", "port": "eos"}
    assert found.devices["named"].host == "leaf9.example.com"
    assert found.devices["v6"].host == "2001:db8::1"
    assert (found.devices["port"].host, found.devices["port"].port) == ("lab.example.com", 9008)
    assert found.skipped == {
        "box": "pyNSV can't read platform linux", "quiet": "SuzieQ doesn't say what runs on it",
        "bare": "it has no address", "odd": "it has no address",
        "twin": "2 devices have this name"}
    [(method, path, headers, _)] = server.asked
    asked = parse_qs(urlsplit(path).query)
    assert (method, urlsplit(path).path) == ("GET", "/api/v2/device/show")
    assert (asked["namespace"], asked["status"]) == (["ams", "rtm"], ["alive"])
    assert headers["access_token"] == "k3y" and "k3y" not in path


def test_suzieq_platforms_and_wrong_answers(server, load):
    server.said = [polled("a", "ouros"), polled("b", "other", model="Box 9")]
    found = load("suzieq", "  platforms: {OurOS: eos, box-9: nxos}\n")
    assert {name: one.platform for name, one in found.devices.items()} == {"a": "eos", "b": "nxos"}
    with pytest.raises(InventoryError, match="no filter 'site'"):
        load("suzieq", "  filters: {site: ams}\n")
    sources._answers.clear()
    server.said = [{"error": "no such table"}]
    with pytest.raises(InventoryError, match="table of devices"):
        load("suzieq")
    sources._answers.clear()
    server.code = 401
    with pytest.raises(InventoryError, match=r"refused the token \(401\)"):
        load("suzieq")


def node(name, platform="Arista EOS", address="192.0.2.1/32"):
    def there(value):
        return {"node": None if value is None else {"name": {"value": value}}}
    return {"id": "17a", "name_": {"value": name}, "platform_": there(platform),
            "address_": {"node": None if address is None else {"address": {"value": address}}}}


def test_infrahub(server, load):
    server.nodes = [
        node("leaf1"), node("xr1", "Cisco IOS-XR"), node("mx1", "Juniper Junos", "2001:db8::1/64"),
        node("fw1", "Palo Alto PAN-OS"), node("none", None), node("bare", address=None),
        node(None), node("twin"), node("twin")]
    found = load("infrahub", "  branch: new/site\n"
                 "  filters: {status__value: active, role__value: [leaf, 'a\"b'], "
                 "spare__value: no}\n")
    assert {name: (one.platform, one.host) for name, one in found.devices.items()} == {
        "leaf1": ("eos", "192.0.2.1"), "xr1": ("iosxr", "192.0.2.1"),
        "mx1": ("junos", "2001:db8::1")}
    assert found.skipped == {
        "fw1": "pyNSV can't read platform Palo Alto PAN-OS", "none": "it has no platform",
        "bare": "it has no address", "device 17a": "it has no name",
        "twin": "2 devices have this name"}
    [(method, path, headers, body)] = server.asked
    assert (method, path) == ("POST", "/graphql/new%2Fsite")
    assert headers["X-INFRAHUB-KEY"] == "k3y"
    assert json.loads(body)["query"] == (
        'query { found: DcimDevice(offset: 0, limit: 200, status__value: "active", '
        'role__values: ["leaf", "a\\"b"], spare__value: false) { edges { node { id '
        "name_: name { value } address_: primary_address { node { address { value } } } "
        "platform_: platform { node { name { value } } } } } } }")


def test_infrahub_with_a_schema_of_your_own(server, load):
    server.nodes = [{"id": "1", "name_": {"value": "sw1"}, "address_": {"value": "192.0.2.7"},
                     "platform_": {"value": "campus"}}]
    found = load("infrahub", "  kind: InfraDevice\n  address: mgmt_ip__value\n"
                 "  platform: os__value\n  platforms: {Campus: iosxe}\n")
    assert found.devices["sw1"].platform == "iosxe" and found.devices["sw1"].host == "192.0.2.7"
    asked = json.loads(server.asked[0][3])["query"]
    assert "InfraDevice(" in asked and "address_: mgmt_ip { value }" in asked


def test_infrahub_has_pages(server, load):
    server.nodes = [node(f"sw{n}") for n in range(450)]
    assert len(load("infrahub").devices) == 450
    assert len(server.asked) == 3


@pytest.mark.parametrize("more", [
    "  kind: 'X { id } }'\n", "  address: 'a { b }__value'\n", "  platform: platform\n",
    "  filters: {'x: 1) { id } } #': 1}\n", "  filters: {limit: 5}\n"])
def test_infrahub_names_stay_names(server, load, more):
    with pytest.raises(InventoryError):
        load("infrahub", more)
    assert not server.asked


def test_infrahub_says_what_is_wrong(server, load):
    server.said = {"data": None, "errors": [{"message": "Cannot query field 'DcimDevice'"}]}
    with pytest.raises(InventoryError, match="Infrahub says: Cannot query field 'DcimDevice'"):
        load("infrahub")
    sources._answers.clear()
    server.said = {"data": {"found": None}}
    with pytest.raises(InventoryError, match="list of devices"):
        load("infrahub")


@pytest.mark.parametrize("product", ["suzieq", "infrahub"])
def test_a_token_is_needed(server, load, monkeypatch, product):
    monkeypatch.delenv(f"{product.upper()}_TOKEN")
    with pytest.raises(InventoryError, match=f"set {product.upper()}_TOKEN"):
        load(product)
    assert not server.asked

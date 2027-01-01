"""The pages of ``pynsv gui``, asked for the way a browser does."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

pytest.importorskip("starlette")
pytest.importorskip("jinja2")

from starlette.datastructures import URL  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from pynsv import checks, cli, sources  # noqa: E402
from pynsv.compare import compare  # noqa: E402
from pynsv.gui import connect, demo, ideas, reader  # noqa: E402
from pynsv.gui.app import Gui  # noqa: E402
from pynsv.gui.folder import Folder, Problem  # noqa: E402
from pynsv.inventory import load_testbed, named_sources  # noqa: E402
from pynsv.snapshot import Snapshot  # noqa: E402

HOST = "http://127.0.0.1:8765"
PAGES = ["/", "/compare", "/checks", "/devices", "/device?name=leaf2", "/paths",
         "/paths?from=leaf1&to=10.0.21.5", "/firewall",
         "/snapshots", "/integrations", "/login"]


class Browser:
    def __init__(self, root, needs_login=False, read=None):
        self.root = root
        self.gui = Gui(Folder(root), read or demo.Reader(0), port=8765, needs_login=needs_login)
        self.http = TestClient(self.gui.app, base_url=HOST, follow_redirects=False,
                               raise_server_exceptions=False)
        assert self.http.get(f"/?key={self.gui.keys.key}").status_code == 200

    def get(self, path, status=200):
        answer = self.http.get(path)
        assert answer.status_code == status, answer.text
        return answer.text

    def post(self, path, **form):
        answer = self.http.post(path, data=form, headers={"Origin": HOST})
        assert answer.status_code == 303, answer.text
        return answer.headers["location"]

    def wait(self):
        for _ in range(500):
            if self.gui.jobs.last and self.gui.jobs.last.over:
                return self.gui.jobs.last
            time.sleep(0.01)
        raise AssertionError("the snapshot isn't done")


@pytest.fixture
def network(tmp_path):
    demo.fill(tmp_path)
    return Browser(tmp_path)


@pytest.fixture
def empty(tmp_path):
    return Browser(tmp_path)


# Who gets in

def test_nothing_without_the_key(network):
    stranger = TestClient(network.gui.app, base_url=HOST)
    for path in [*PAGES, "/job", "/report", "/?key=guess"]:
        answer = stranger.get(path)
        assert answer.status_code == 403, path
        assert "leaf1" not in answer.text


def test_another_site_cannot_use_the_pages(network):
    before = sorted(network.root.rglob("*"))
    for headers in ({"Origin": "http://evil.example"}, {"Origin": "null"},
                    {"Origin": "http://127.0.0.1:9999"}):
        answer = network.http.post("/snapshot", headers=headers)
        assert answer.status_code == 403, headers
    assert network.gui.jobs.last is None
    assert sorted(network.root.rglob("*")) == before


def test_the_host_does_not_change_the_page_that_is_asked_for(network, monkeypatch):
    """Older versions of Starlette put the address together from what the browser sent."""
    monkeypatch.setattr("starlette.requests.HTTPConnection.url", property(
        lambda self: URL(f"http://{self.headers['host']}{self.scope['path']}")))
    stranger = TestClient(network.gui.app, base_url=HOST)
    for host in ("127.0.0.1/static/?x=", "localhost/static/#"):
        assert stranger.get("/report", headers={"Host": host}).status_code == 403


def test_a_name_that_was_pointed_at_this_machine_is_refused(network):
    assert network.http.get("/", headers={"Host": "evil.example:8765"}).status_code == 421


def test_a_page_runs_no_script_but_its_own(network):
    answer = network.http.get("/")
    policy = answer.headers["content-security-policy"]
    assert "unsafe" not in policy
    assert "default-src 'none'" in policy or "default-src 'self'" in policy
    for path in PAGES:
        text = network.get(path)
        assert not re.search(r"<script(?! src=\"/static/)|\son\w+=|\sstyle=", text), path


def test_the_key_for_the_browser_works_once(network):
    once = network.gui.keys.once()
    first, second = (TestClient(network.gui.app, base_url=HOST) for _ in range(2))
    assert first.get(f"/?key={once}").status_code == 200
    assert second.get(f"/?key={once}").status_code == 403


# What the pages say

@pytest.mark.parametrize("path", PAGES)
def test_every_page_opens(network, path):
    network.get(path)


@pytest.mark.parametrize("path", PAGES)
def test_every_page_opens_in_an_empty_folder(empty, path):
    empty.get(path, 400 if path.startswith("/device?") else 200)


def test_the_dashboard_says_what_happened(network):
    text = network.get("/")
    assert "4 of 6 checks failed, 48 changes on 7 devices" in text
    assert "Vlan21 on leaf2 is gone" in text


def test_a_network_that_leaks_out_is_not_called_arrived(network):
    text = network.get("/paths?from=leaf1&to=10.0.21.5")
    assert "Used to arrive" in text
    assert "Check this from now on" not in text
    assert "Check this from now on" in network.get("/paths?from=leaf1&to=10.0.20.5")


def test_filters(network):
    text = network.get("/compare?device=edge1&feature=interfaces")
    assert "1 change of 48 shown" in text
    assert "13 of 13 rows" in network.get("/device?name=leaf2&feature=routes")
    assert "1 of 13 rows" in network.get("/device?name=leaf2&feature=routes&find=0.0.0.0/0")


@pytest.mark.parametrize("kind", ["html", "markdown", "junit", "json", "text"])
def test_reports(network, kind):
    answer = network.http.get(f"/report?format={kind}")
    assert answer.status_code == 200
    assert answer.headers["content-disposition"].startswith("attachment")
    assert "Vlan21" in answer.text


def test_what_a_device_says_stays_text(network):
    bad = "<img src=x onerror=alert(1)>\"'"
    path = next((network.root / "snapshots").glob("*.json"))
    data = json.loads(path.read_text())
    entry = data["devices"]["leaf1"]
    neighbours = next(iter(entry["features"]["lldp"].values()))
    next(iter(neighbours.values()))["remote_system"] = bad
    port = next(iter(entry["features"]["interfaces"]["interfaces"].values()))
    port["description"] = bad
    data["devices"]["leaf3"]["features"].pop("bgp")
    data["devices"]["leaf3"]["errors"]["bgp"] = bad
    path.write_text(json.dumps(data))
    for page in [*PAGES, "/device?name=leaf1&feature=lldp", "/device?name=leaf1",
                 "/device?name=leaf3&feature=bgp"]:
        assert "<img src=x" not in network.get(page), page
    assert "&lt;img src=x" in network.get("/device?name=leaf1&feature=lldp")


@pytest.mark.parametrize("name", ["../../etc/passwd", "/etc/passwd", "testbed.yaml", "nothing"])
def test_only_snapshots_of_the_folder_open(network, name):
    network.get(f"/compare?after={name}", 400)
    assert network.post("/baseline", name=name) == "/snapshots"
    assert "There is no snapshot" in network.get("/snapshots")


def test_other_pages(network):
    network.get("/nothing", 404)
    network.get("/device?name=nobody", 400)
    network.get("/paths?from=leaf1&to=nonsense", 400)
    network.get("/static/../app.py", 404)


def test_snapshots_without_routes(network):
    for path in [network.root / "baseline.json", *(network.root / "snapshots").glob("*.json")]:
        data = json.loads(path.read_text())
        for entry in data["devices"].values():
            entry["features"].pop("routes")
        path.write_text(json.dumps(data))
    network.get("/")
    assert "rout" in network.get("/paths", 400)


def test_a_form_that_is_too_long(network):
    answer = network.http.post("/checks", data={"text": "x" * 200_000}, headers={"Origin": HOST})
    assert answer.status_code == 413


# What the pages do

def test_from_nothing_to_a_comparison(empty):
    for device in load_demo_devices():
        assert empty.post("/devices", **device) == "/devices"
        assert "is in the testbed" in empty.get("/devices")
    assert len(load_testbed(empty.root / "testbed.yaml").devices) == 7
    assert empty.post("/snapshot") == "/snapshot"
    assert all(row.state == "read" for row in empty.wait().rows.values())
    first = empty.gui.folder.snapshots()[0]
    assert empty.post("/baseline", name=first.name) == "/snapshots"
    assert empty.post("/snapshot") == "/snapshot"
    empty.wait()
    assert "changes on" in empty.get("/")
    assert empty.http.get("/job").json()["over"]


def load_demo_devices():
    return [{"name": name, "host": f"192.0.2.{number}", "platform": entry.platform}
            for number, (name, entry) in enumerate(
                demo.snapshot(demo.GOOD, demo.datetime.now(demo.UTC)).devices.items(), 1)]


@pytest.mark.parametrize("form", [
    {"name": "leaf1", "host": "192.0.2.9", "platform": "eos"},
    {"name": "", "host": "192.0.2.9", "platform": "eos"},
    {"name": "new", "host": "", "platform": "eos"},
    {"name": "new", "host": "192.0.2.9", "platform": "windows"}])
def test_a_wrong_device_changes_nothing(network, form):
    before = (network.root / "testbed.yaml").read_text()
    network.post("/devices", **form)
    assert 'class="notice red"' in network.get("/devices")
    assert (network.root / "testbed.yaml").read_text() == before


def test_a_device_name_cannot_write_other_lines(network):
    network.post("/devices", name="x: {host: h}\n  y", host="a\nb: c", platform="eos")
    assert len(load_testbed(network.root / "testbed.yaml").devices) <= 8


def test_every_ready_check_can_be_added(network, tmp_path_factory):
    for number, text in enumerate(ideas._READY):
        file = tmp_path_factory.mktemp("idea") / f"{number}.yaml"
        file.write_text("checks:\n" + "".join(f"  {line}\n" for line in text.splitlines()))
        assert len(checks.load(file)) == 1
    network.post("/checks", text=ideas._READY[4])
    assert len(checks.load(network.root / "checks.yaml")) == 7


def test_a_wrong_check_changes_nothing(network):
    before = (network.root / "checks.yaml").read_text()
    network.post("/checks", text="- name: no\n  bgpp: {}\n")
    assert 'class="notice red"' in network.get("/checks")
    assert (network.root / "checks.yaml").read_text() == before


def test_integrations_are_added_once(network):
    links = connect.links(network.gui.folder)
    whole = [link for link in links if link.whole]
    assert whole
    for link in whole:
        network.post("/integration", key=link.key)
        written = (network.root / link.file).read_text()
        assert written == link.text
        (network.root / link.file).write_text("mine")
        network.post("/integration", key=link.key)
        assert (network.root / link.file).read_text() == "mine"


def test_the_lines_for_a_testbed_work(tmp_path):
    kinds = []
    for link in connect.links(Folder(tmp_path)):
        if link.source:
            path = tmp_path / "some.yaml"
            path.write_text(link.text)
            assert list(named_sources(path)) == [link.source]
            kinds.append(link.source)
            with pytest.raises(Problem):
                connect.add(Folder(tmp_path), link.key)
    assert set(kinds) == set(sources.KINDS)


def test_the_playbook_is_one(network):
    [link] = [link for link in connect.links(network.gui.folder) if link.key == "ansible"]
    [play] = yaml.safe_load(link.text)
    assert play["tasks"][0]["networkdoodles.pynsv.check"] == {
        "baseline": "baseline.json", "checks": ["checks.yaml"], "reports": ["report.html"]}


def test_the_login_stays_in_memory(tmp_path, monkeypatch):
    monkeypatch.delenv("PYNSV_USERNAME", raising=False)
    monkeypatch.delenv("PYNSV_PASSWORD", raising=False)
    demo.fill(tmp_path)
    browser = Browser(tmp_path, needs_login=True)
    assert browser.post("/snapshot") == "/login"
    assert "PYNSV_PASSWORD" in browser.get("/login")
    assert browser.post("/login", PYNSV_USERNAME="me", PYNSV_PASSWORD="",
                        PATH="/nowhere") == "/login"
    assert browser.post("/login", PYNSV_USERNAME="me", PYNSV_PASSWORD="hunter22",
                        PATH="/nowhere") == "/snapshot"
    browser.wait()
    assert os.environ["PATH"] != "/nowhere"
    assert os.environ["PYNSV_PASSWORD"] == "hunter22"
    assert not any("hunter22" in path.read_text() for path in tmp_path.rglob("*")
                   if path.is_file())
    assert not any("hunter22" in browser.get(path) for path in PAGES)
    browser.post("/logout")
    assert "PYNSV_PASSWORD" not in os.environ


def test_a_snapshot_that_fails_says_so(tmp_path):
    def read(testbed, job):
        raise ValueError("no such thing")
    demo.fill(tmp_path)
    browser = Browser(tmp_path, read=read)
    browser.post("/snapshot")
    assert browser.wait().error
    assert "no such thing" in browser.get("/snapshot")


def test_the_reader_for_devices(tmp_path):
    """The recorded change of the example, as the pages and as the commands see it."""
    example = Path(__file__).parent.parent / "examples" / "prepost"
    for name in ("testbed.yaml", "baseline.json"):
        shutil.copy(example / name, tmp_path)
    folder = Folder(tmp_path)
    recordings = str(example / "recordings" / "after")
    browser = Browser(tmp_path, read=reader(folder, recordings, None, 4))
    assert browser.post("/snapshot") == "/snapshot"
    job = browser.wait()
    assert not job.error
    assert {row.state for row in job.rows.values()} <= {"read", "partly"}
    before, after = folder.pair()
    assert before and after
    found = compare(Snapshot.load(before.path), Snapshot.load(after.path), names=("a", "b"),
                    baseline=True)
    assert found.changes
    assert f"{len(found.changes)} change" in browser.get("/compare")


# The command

def test_the_command_says_what_is_missing(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    assert cli.main(["gui", "--demo", "--no-browser"]) == 2
    assert 'pip install "pynsv[gui]"' in capsys.readouterr().err


def test_the_command_without_a_folder(capsys, tmp_path):
    assert cli.main(["gui", str(tmp_path / "no"), "--no-browser"]) == 2
    assert "there is no folder" in capsys.readouterr().err


def test_the_other_commands_need_none_of_it():
    done = subprocess.run([sys.executable, "-c", (
        "import sys, pynsv.cli; "
        "print([m for m in ('starlette', 'uvicorn', 'jinja2') if m in sys.modules])")],
        capture_output=True, text=True, check=True)
    assert done.stdout.strip() == "[]"


def test_a_check_on_a_firewall_has_no_device_page(network):
    shutil.copy("examples/firewall/edge.cfg", network.root / "edge.cfg")
    with (network.root / "checks.yaml").open("a") as file:
        file.write("\n  - name: Guests stay out\n    firewall: edge.cfg\n"
                   "    flows: {allowed: 10.0.10.20 to 10.0.0.20 tcp/445}\n")
    page = network.get("/checks")
    assert "Guests stay out" in page
    assert "blocked, not allowed" in page
    assert 'href="/device?name=edge"' not in page
    assert "Guests stay out" in network.get("/")
    (network.root / "edge.cfg").unlink()
    assert "edge.cfg can&#39;t be read" in network.get("/checks")

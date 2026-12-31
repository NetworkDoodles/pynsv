"""Pages for what is read or asked besides the usual: firewalls, more tables, ANTA's tests, an
ASA's enable password, and results for NetBox and Nautobot."""
from __future__ import annotations

import json
import os
import re
import shutil
from html import unescape
from urllib.parse import urlencode

import pytest

pytest.importorskip("starlette")
pytest.importorskip("jinja2")

from pynsv import checks, sources  # noqa: E402
from pynsv.checks import Result  # noqa: E402
from pynsv.gui import connect, demo, ideas, reader  # noqa: E402
from pynsv.gui.folder import Folder  # noqa: E402
from pynsv.models import MORE_FEATURES  # noqa: E402
from pynsv.snapshot import DeviceSnapshot, Snapshot  # noqa: E402
from pynsv.vault import Vault
from test_gui import Browser  # noqa: E402

WEB = {"config": "firewalls/fw1.cfg", "from": "198.51.100.7", "to": "203.0.113.20",
       "service": "tcp/443"}


@pytest.fixture
def network(tmp_path):
    demo.fill(tmp_path)
    return Browser(tmp_path)


def ask(browser, status=200, **given):
    return unescape(browser.get(f"/firewall?{urlencode(WEB | given)}", status))


# The firewall

def test_what_a_firewall_does_with_a_connection(network):
    text = ask(network)
    assert "is allowed" in text and "OUTSIDE_IN line 1" in text and "leaves by dmz" in text
    assert "is blocked" in ask(network, service="tcp/22")
    assert "is not a service" in ask(network, service="web")
    assert "up to 65535" in ask(network, source_port="70000")
    ask(network, 400, config="../elsewhere.cfg")


def test_an_answer_can_be_kept_as_a_check(network):
    found = re.search(r'name="text" value="([^"]+)"', network.get(f"/firewall?{urlencode(WEB)}"))
    network.post("/checks", text=unescape(found[1]))
    check = network.gui.folder.listed()[-1]
    assert check.flows and check.flows.config == "firewalls/fw1.cfg"
    [result] = checks.on_configs([check])
    assert (result.device, result.outcome) == ("fw1", "passed")


def test_a_check_finds_the_config_from_where_the_checks_are(network):
    (network.root / "checks").mkdir()
    (network.root / "checks.yaml").rename(network.root / "checks" / "checks.yaml")
    text = ask(network)
    assert "firewall: \"../firewalls/fw1.cfg\"" in text or "firewall: ../firewalls/fw1.cfg" in text


def test_the_rules_that_do_nothing_and_what_a_change_does(network):
    text = unescape(network.get("/firewall"))
    assert "Rules that do nothing <small>2 of 6" in text
    assert "DMZ_IN line 2" in text and "Doesn't happen" in text
    text = ask(network, **{"with": "firewalls/fw1.proposed.cfg"})
    assert "Now allowed" in text and "to 10.0.20.30" in text


def test_without_a_config_the_page_says_what_to_do(tmp_path):
    (tmp_path / "notes.txt").write_text("buy milk\n")
    assert "No firewall config yet" in Browser(tmp_path).get("/firewall")


# More tables

def fabric(tmp_path, *platforms):
    (tmp_path / "testbed.yaml").write_text("devices:\n" + "".join(
        f"  {name}:\n    host: 192.0.2.{number}\n    platform: {name}\n"
        for number, name in enumerate(platforms, 1)))


def test_only_tables_a_device_can_have_are_offered(tmp_path):
    fabric(tmp_path, "junos")
    assert "Read more tables" not in Browser(tmp_path).get("/snapshots")
    fabric(tmp_path, "asa")
    text = Browser(tmp_path).get("/snapshots")
    assert 'name="failover"' in text and 'name="vpn"' in text and 'name="vlans"' not in text


def test_the_chosen_tables_are_read_and_stay_chosen(tmp_path):
    fabric(tmp_path, "eos")
    seen = []

    def read(testbed, job):
        seen.append(job.more)
        return Snapshot(created="2026-12-29T10:00:00+00:00",
                        devices={"eos": DeviceSnapshot(platform="eos")})

    browser = Browser(tmp_path, read=read)
    browser.post("/snapshot", tables="chosen", vlans="yes", health="yes", made_up="yes")
    browser.wait()
    assert re.search(r'name="vlans" value="yes" checked', browser.get("/snapshots"))
    browser.post("/snapshot")           # from a page without the choice
    browser.wait()
    browser.post("/snapshot", tables="chosen")
    browser.wait()
    assert seen == [("vlans", "health"), ("vlans", "health"), ()]


def test_what_a_check_is_about_is_read(example, tmp_path, monkeypatch):
    shutil.copy(example / "testbed.yaml", tmp_path)
    (tmp_path / "checks.yaml").write_text("checks:\n  - name: VLAN 10\n    platform: eos\n"
                                          "    vlans:\n      10: present\n")
    folder = Folder(tmp_path)
    browser = Browser(tmp_path, read=reader(folder, str(example / "recordings/before"), None, 1))
    browser.post("/snapshot")
    job = browser.wait()
    assert "vlans" in folder.load(folder.find(job.saved)).models


def test_every_extra_table_has_a_name():
    from pynsv.gui import words
    assert set(MORE_FEATURES) <= words.FEATURES.keys()


# The enable password of an ASA

@pytest.fixture
def asa(tmp_path, monkeypatch):
    for name in ("PYNSV_USERNAME", "PYNSV_PASSWORD", "PYNSV_ENABLE"):
        monkeypatch.delenv(name, raising=False)
    fabric(tmp_path, "asa", "eos")
    yield Browser(tmp_path, needs_login=True, read=lambda testbed, job: Snapshot(
        created="2026-12-29T10:00:00+00:00"))
    for name in ("PYNSV_USERNAME", "PYNSV_PASSWORD", "PYNSV_ENABLE"):
        os.environ.pop(name, None)


def test_the_login_page_asks_for_the_enable_password_of_an_asa(asa):
    text = asa.get("/login")
    assert 'type="password" name="PYNSV_ENABLE"' in text
    asa.post("/login", PYNSV_USERNAME="u", PYNSV_PASSWORD="p", PYNSV_ENABLE="secret-e")
    asa.wait()
    assert os.environ["PYNSV_ENABLE"] == "secret-e"
    assert not any("secret-e" in path.read_text() for path in asa.root.rglob("*")
                   if path.is_file())
    asa.post("/logout")
    assert "PYNSV_ENABLE" not in os.environ


def test_it_can_be_left_empty_and_others_are_not_asked(asa, tmp_path):
    assert asa.post("/login", PYNSV_USERNAME="u", PYNSV_PASSWORD="p", PYNSV_ENABLE="") == (
        "/snapshot")
    assert "PYNSV_ENABLE" not in os.environ
    asa.wait()
    asa.post("/logout")
    fabric(tmp_path, "eos")
    assert "PYNSV_ENABLE" not in asa.get("/login")


def test_a_login_from_the_vault_is_not_asked_for(asa, tmp_path, monkeypatch):
    for name in ("vault", "keys"):
        (tmp_path / name).mkdir()
    vault = Vault.create(tmp_path / "vault" / "v.json", tmp_path / "keys" / "v.key")
    vault.set({"PYNSV_USERNAME": "netops", "PYNSV_PASSWORD": "from-the-vault"})
    assert asa.post("/snapshot") == "/login"
    monkeypatch.setenv("PYNSV_VAULT", str(vault.path))
    monkeypatch.setenv("PYNSV_VAULT_KEY_FILE", str(vault.key_file))
    assert "from-the-vault" not in asa.get("/login")
    assert asa.post("/snapshot") == "/snapshot"
    vault.path.write_text("{}", encoding="utf-8")
    assert "or it is damaged" in asa.get("/login", 500)


def test_the_login_page_has_room_for_the_login_to_a_jump_host(asa):
    assert "jump host" not in asa.get("/login")
    file = asa.root / "testbed.yaml"
    file.write_text("jump: {host: bastion.example.net, username_env: HOP_U, password_env: HOP_P}\n"
                    + file.read_text())
    text = asa.get("/login")
    assert "jump host bastion.example.net" in text and text.count('name="HOP_P"') == 1
    asa.post("/login", PYNSV_USERNAME="u", PYNSV_PASSWORD="p", HOP_U="ann", HOP_P="secret-h")
    asa.wait()
    assert (os.environ["HOP_U"], os.environ["HOP_P"]) == ("ann", "secret-h")
    asa.post("/logout")
    assert "HOP_U" not in os.environ and "HOP_P" not in os.environ


# ANTA's tests

ANTA = "checks:\n  - name: Arista's own\n    anta: anta.yaml\n"


def made_with(outcome, name):
    def read(testbed, job):
        [check] = checks.load(name)
        from dataclasses import replace
        job.anta = [Result(replace(check, name="Arista's own: VerifyNTP"), "eos", outcome,
                           ("not in sync",) if outcome == "failed" else ())]
        return Snapshot(created="2026-12-29T10:00:00+00:00",
                        devices={"eos": DeviceSnapshot(platform="eos")})
    return read


def test_antas_results_are_kept_with_the_snapshot(tmp_path):
    fabric(tmp_path, "eos")
    (tmp_path / "checks.yaml").write_text(ANTA)
    browser = Browser(tmp_path, read=made_with("failed", tmp_path / "checks.yaml"))
    browser.post("/snapshot")
    job = browser.wait()
    text = unescape(browser.get("/checks"))
    assert "Arista's own: VerifyNTP" in text and "not in sync" in text
    assert "can't answer" not in text
    browser.post("/baseline", name=job.saved)
    base = next(one for one in browser.gui.folder.snapshots()
                if browser.gui.folder.is_baseline(one))
    assert browser.gui.folder.check(base).verdict == "failed"
    # Results that can't be read, or are of a check that is gone, are left out.
    (tmp_path / job.saved).with_suffix(".anta").write_text("{}")
    assert "can't answer" in unescape(browser.get("/checks"))


def test_antas_tests_are_made_while_the_snapshot_is_taken(example, tmp_path):
    pytest.importorskip("anta")
    shutil.copy(example / "testbed.yaml", tmp_path)
    (tmp_path / "checks.yaml").write_text(ANTA)
    (tmp_path / "anta.yaml").write_text("anta.tests.system:\n  - VerifyNTP:\n")
    folder = Folder(tmp_path)
    browser = Browser(tmp_path, read=reader(folder, str(example / "recordings/before"), None, 1))
    browser.post("/snapshot")
    assert not browser.wait().error
    [saved] = (tmp_path / "snapshots").glob("*.anta")
    [row] = json.loads(saved.read_text())["results"]
    assert (row["of"], row["check"]) == ("Arista's own", "Arista's own: VerifyNTP")
    (tmp_path / "anta.yaml").write_text("nonsense: [")     # doesn't stop a snapshot
    browser.post("/snapshot")
    assert not browser.wait().error


# Ideas for checks

def snapshot(**devices):
    from pynsv.models import MODELS
    return Snapshot(models={name: MODELS[name].schema_version for name in MODELS}, devices={
        name: DeviceSnapshot(platform=platform, features=tables)
        for name, (platform, tables) in devices.items()})


def test_an_idea_is_narrowed_to_the_platforms_that_have_the_table():
    tunnel = {"peer": "192.0.2.1", "local": "10.1.0.0/24", "remote": "10.2.0.0/24", "state": "up"}
    now = snapshot(fw=("asa", {"vpn": {"tunnels": {"a": tunnel}}}), sw=("eos", {}))
    [idea] = ideas.ready(now, [])
    assert idea.name == "Every VPN tunnel is up" and "platform: [asa]" in idea.text
    alone = snapshot(fw=("asa", {"vpn": {"tunnels": {"a": tunnel}}}))
    assert "platform" not in ideas.ready(alone, [])[0].text
    down = snapshot(fw=("asa", {"vpn": {"tunnels": {"a": tunnel | {"state": "down"}}}}))
    assert ideas.ready(down, []) == []


# NetBox and Nautobot

@pytest.fixture
def netbox(tmp_path, monkeypatch):
    demo.fill(tmp_path)
    # The devices stay in the file: only where the results go is under test here.
    monkeypatch.setenv("NETBOX_TOKEN", "t")
    sent = []
    browser = Browser(tmp_path)
    source = sources.Source(url="https://netbox.example.com")
    monkeypatch.setattr(Folder, "sources", lambda self: {"netbox": source})
    monkeypatch.setattr(sources, "send", lambda product, source, base, entries: (
        sent.append((product, entries)), ["leaf3"])[1])
    return browser, sent


def test_results_are_shown_and_then_sent_once(netbox):
    browser, sent = netbox
    assert "Send it to NetBox" in browser.get("/compare")
    text = browser.get("/send?product=netbox")
    assert "What each device gets" in text and "leaf2" in text and not sent
    key = re.search(r'name="key" value="([^"]+)"', text)[1]
    assert browser.post("/send", key=key).startswith("/compare?")
    text = browser.get("/compare")
    assert "6 devices" in text and "no single device called leaf3" in text
    browser.post("/send", key=key)
    assert "This was sent already" in browser.get("/compare")
    [(product, entries)] = sent
    assert product == "netbox" and len(entries) == 7


def test_without_a_token_nothing_can_be_sent(netbox, monkeypatch):
    monkeypatch.delenv("NETBOX_TOKEN")
    text = netbox[0].get("/send?product=netbox")
    assert "needs a login" in text and 'action="/send"' not in text
    netbox[0].get("/send?product=nautobot", 400)


def test_the_demo_sends_nothing(network):
    assert "Send it to" not in network.get("/compare")


# The MCP client

def test_the_mcp_client_gets_the_checks_and_the_firewalls(tmp_path):
    def env():
        link = next(one for one in connect.links(Folder(tmp_path)) if one.key == "mcp")
        return json.loads(link.text)["mcpServers"]["pynsv"]["env"]
    assert not {"PYNSV_CHECKS", "PYNSV_FIREWALL_DIR"} & env().keys()
    demo.fill(tmp_path)
    found = env()
    assert found["PYNSV_CHECKS"].endswith("checks.yaml")
    assert found["PYNSV_FIREWALL_DIR"].endswith("firewalls")

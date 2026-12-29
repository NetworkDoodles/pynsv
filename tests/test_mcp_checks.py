"""The operator's checks and the saved firewall configs, through the MCP server's service."""
import json
import os
import shutil
from pathlib import Path

import pytest

from pynsv.cli import main
from pynsv.mcp import config, service
from pynsv.mcp.config import Settings
from pynsv.mcp.service import Service

FIREWALL = Path("examples/firewall")
WEB = ("203.0.113.50", "198.51.100.10", "tcp/443")


@pytest.fixture
def folder(example, tmp_path) -> Path:
    root = tmp_path / "work"
    (root / "snapshots").mkdir(parents=True)
    shutil.copy(example / "baseline.json", root / "snapshots")
    shutil.copy(example / "checks.yaml", root)
    shutil.copytree(FIREWALL, root / "firewalls", ignore=shutil.ignore_patterns("*.yaml"))
    return root


def serve(example, folder, recording="after", **other) -> Service:
    given = {"testbed": example / "testbed.yaml", "snapshot_dir": folder / "snapshots",
             "replay": example / "recordings" / recording, "checks": folder / "checks.yaml",
             "firewall_dir": folder / "firewalls"}
    return Service(Settings(**(given | other)))


def refused(answer) -> str:
    assert answer["status"] == "refused", answer
    return answer["error"]["code"]


# --- the settings

def test_the_two_settings_come_from_the_environment_or_the_command_line(tmp_path):
    found = config.parse([], {"PYNSV_CHECKS": "a.yaml", "PYNSV_FIREWALL_DIR": "b"})
    assert (found.checks, found.firewall_dir) == (Path("a.yaml"), Path("b"))
    found = config.parse(["--checks", "c.yaml", "--firewall-dir", "d"], {"PYNSV_CHECKS": "a"})
    assert (found.checks, found.firewall_dir) == (Path("c.yaml"), Path("d"))


def test_list_devices_says_what_else_there_is(example, folder):
    found = serve(example, folder).list_devices()
    assert (found["checks"], found["firewall_configs"]) == ("available", "available")
    found = serve(example, folder, checks=None, firewall_dir=None).list_devices()
    assert (found["checks"], found["firewall_configs"]) == ("not configured", "not configured")


# --- the checks

def test_the_checks_on_the_devices_failed_ones_first(example, folder):
    before = sorted(folder.rglob("*"))
    found = serve(example, folder).run_checks()
    assert (found["status"], found["verdict"], found["source"]) == ("ok", "failed", "replay")
    assert found["summary"] == {"checks": 4, "devices": 2, "failed": 2, "not_checked": 0,
                                "passed": 4, "skipped": 0}
    first = found["results"][0]
    assert (first["device"], first["outcome"]) == ("leaf1", "failed")
    assert "state is idle, not established" in first["why"][0]
    assert sorted(folder.rglob("*")) == before


def test_the_checks_pass_before_the_change_and_in_a_snapshot(example, folder):
    assert serve(example, folder, "before").run_checks()["verdict"] == "passed"
    found = serve(example, folder).run_checks("baseline")
    assert (found["verdict"], found["snapshot"]) == ("passed", "baseline")


def test_the_results_are_paged(example, folder):
    does = serve(example, folder)
    first = does.run_checks(limit=2)
    assert first["count"] == 2 and first["has_more"]
    assert does.run_checks(limit=2, offset=first["next_offset"])["results"][0][
        "outcome"] == "passed"
    assert does.run_checks(limit=0)["results"] == []


def test_a_device_that_was_not_read_is_never_passed(example, folder, tmp_path):
    recordings = tmp_path / "recordings"
    shutil.copytree(example / "recordings" / "before", recordings)
    shutil.rmtree(recordings / "r1")
    found = serve(example, folder, replay=recordings).run_checks()
    assert (found["status"], found["verdict"]) == ("partial", "incomplete")
    assert {row["device"] for row in found["results"] if row["outcome"] == "not_checked"} == {"r1"}


def test_only_what_the_checks_need_is_read(example, folder, monkeypatch):
    asked = []
    real = service.learn

    def learn(testbed, factory, features, **more):
        asked.append(features)
        return real(testbed, factory, features, **more)

    monkeypatch.setattr(service, "learn", learn)
    (folder / "checks.yaml").write_text("checks:\n  - name: Up\n    devices: r1\n"
                                        "    ospf:\n      every: {state: full}\n")
    assert serve(example, folder).run_checks()["summary"]["devices"] == 1
    assert asked == [{"r1": ["ospf"]}]


def test_checks_on_a_saved_config_need_no_testbed(example, folder):
    found = serve(example, folder, testbed=None, checks=FIREWALL / "checks.yaml").run_checks()
    assert (found["verdict"], found["source"]) == ("passed", "saved configs")
    assert found["results"][0]["device"] == "edge"


def test_a_test_of_anta_is_not_checked_in_a_snapshot(example, folder):
    (folder / "checks.yaml").write_text("checks:\n  - name: Arista's own\n    anta: anta.yaml\n")
    found = serve(example, folder).run_checks("baseline")
    assert found["verdict"] == "incomplete"
    assert "can't answer them" in found["results"][0]["why"][0]


def test_tests_of_anta_are_made_on_the_devices(example, folder):
    pytest.importorskip("anta")
    (folder / "checks.yaml").write_text("checks:\n  - name: Arista's own\n    anta: anta.yaml\n")
    (folder / "anta.yaml").write_text("anta.tests.system:\n  - VerifyNTP:\n")
    [row] = serve(example, folder).run_checks()["results"]
    assert (row["check"], row["device"]) == ("Arista's own: VerifyNTP", "leaf1")


def test_without_checks_or_with_a_mistake_in_them_it_says_so(example, folder):
    assert refused(serve(example, folder, checks=None).run_checks()) == "checks_not_configured"
    missing = serve(example, folder, checks=folder / "none.yaml").run_checks()
    assert refused(missing) == "checks_invalid"
    (folder / "checks.yaml").write_text("checks:\n  - name: Slip\n    bpg:\n      every: {}\n")
    wrong = serve(example, folder).run_checks()
    assert refused(wrong) == "checks_invalid" and "line 3" in wrong["error"]["message"]
    for answer in (missing, wrong):
        assert str(folder) not in json.dumps(answer)


def test_the_server_and_the_command_line_agree(example, folder, capsys):
    assert main(["check", "--testbed", str(example / "testbed.yaml"), "--replay",
                 str(example / "recordings" / "after"), "--checks", str(folder / "checks.yaml"),
                 "--format", "json"]) == 1
    said = json.loads(capsys.readouterr().out)["checks"]
    found = serve(example, folder).run_checks()
    assert found["verdict"] == said["verdict"]
    assert {(row["check"], row["device"], row["outcome"]) for row in found["results"]} == {
        (row["check"], row["device"], row["outcome"]) for row in said["results"]}


# --- the firewall

def test_what_the_firewall_does_with_a_connection(example, folder):
    does = serve(example, folder)
    found = does.firewall_flow("edge.cfg", *WEB)
    assert (found["verdict"], found["arrives"], found["leaves"]) == ("allowed", "outside", "dmz")
    assert "OUTSIDE_IN line 2" in found["reason"]
    assert does.firewall_flow("edge.cfg", *WEB[:2], "tcp/22")["verdict"] == "blocked"


def test_the_configs_are_listed_and_only_those_can_be_named(example, folder):
    (folder / "secret.cfg").write_text("hostname other\n")
    os.symlink(folder / "secret.cfg", folder / "firewalls" / "link.cfg")
    does = serve(example, folder)
    assert does.firewall_rules()["configs"] == ["edge.cfg", "edge.new.cfg"]
    for name in ("../secret.cfg", "link.cfg", str(folder / "secret.cfg"), "none.cfg", ""):
        assert refused(does.firewall_flow(name, *WEB)) == "unknown_config"


@pytest.mark.parametrize("asked", [
    {"source": "somewhere"}, {"service": "web"}, {"service": "tcp"}, {"interface": "moon"},
    {"source_port": 70000}, {"source": "2001:db8::1"}])
def test_a_connection_that_makes_no_sense_is_refused(example, folder, asked):
    given = dict(zip(("source", "destination", "service"), WEB, strict=True)) | asked
    assert refused(serve(example, folder).firewall_flow("edge.cfg", **given)) == "invalid_flow"


def test_the_rules_that_do_nothing(example, folder):
    found = serve(example, folder).firewall_rules("edge.cfg")
    assert found["summary"] == {"rules": 10, "by_why": {"never_matches": 1, "not_needed": 1},
                                "not_hit": 0}
    assert found["rules_that_do_nothing"][0]["rule"].startswith("DMZ_IN line 4")


def test_what_a_change_of_rules_does(example, folder):
    does = serve(example, folder)
    found = does.firewall_rules("edge.cfg", "edge.new.cfg")
    assert (found["status"], found["verdict"]) == ("ok", "changed")
    [change] = found["changes"]
    assert (change["now"], change["destination"]) == ("allowed", "10.0.0.30")
    assert does.firewall_rules("edge.cfg", "edge.cfg")["verdict"] == "unchanged"
    assert refused(does.firewall_rules(None, "edge.cfg")) == "config_missing"


def test_a_file_that_is_no_config_and_no_folder_at_all(example, folder):
    (folder / "firewalls" / "notes.txt").write_text("buy milk\n")
    assert refused(serve(example, folder).firewall_rules("notes.txt")) == "invalid_config"
    assert refused(serve(example, folder, firewall_dir=None).firewall_rules()) == (
        "firewall_configs_not_configured")

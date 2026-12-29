"""Checks on the saved config of a firewall."""
import json
import os
import shutil
from pathlib import Path

import pytest

from pynsv import checks
from pynsv.checks import CheckError
from pynsv.cli import main
from pynsv.gui.folder import Folder
from pynsv.snapshot import Snapshot

EXAMPLES = Path("examples/firewall")


@pytest.fixture
def folder(tmp_path) -> Path:
    for file in EXAMPLES.iterdir():
        shutil.copy(file, tmp_path)
    return tmp_path


def write(folder: Path, flows: str, about: str = "firewall: edge.cfg") -> Path:
    path = folder / "mine.yaml"
    path.write_text(f"checks:\n  - name: it\n    {about}\n    flows: {flows}\n")
    return path


def made(folder: Path, flows: str, config: str = "edge.cfg"):
    (result,) = checks.on_configs(checks.load(write(folder, flows, f"firewall: {config}")))
    return result


def mistakes(path: Path) -> list[str]:
    with pytest.raises(CheckError) as caught:
        checks.on_configs(checks.load(path))
    return caught.value.mistakes


def test_the_example_holds_without_a_testbed(folder, capsys):
    assert main(["check", "--checks", str(folder / "checks.yaml")]) == 0
    assert "All 3 checks passed" in capsys.readouterr().out


def test_a_change_of_rules_fails_it(folder, capsys):
    shutil.copy(folder / "edge.new.cfg", folder / "edge.cfg")
    report = folder / "report.json"
    assert main(["check", "--checks", str(folder / "checks.yaml"), "--report", str(report)]) == 1
    out = capsys.readouterr().out
    assert "failed  The DMZ doesn't reach the backup server" in out
    assert "edge  10.0.5.10 to 10.0.0.30 tcp/445: allowed, not blocked: DMZ_IN line 3" in out
    found = json.loads(report.read_text())["checks"]
    assert [one["outcome"] for one in found["results"]] == ["passed", "passed", "failed"]
    assert found["read"]["name"] == "edge.cfg"


def test_allowed_and_blocked_are_both_judged(folder):
    assert made(folder, "{allowed: 203.0.113.50 to 198.51.100.10 tcp/443}").outcome == "passed"
    result = made(folder, "{allowed: [203.0.113.50 to 198.51.100.10 tcp/22]}")
    assert (result.outcome, result.device) == ("failed", "edge")
    assert "blocked, not allowed" in result.why[0]


def test_a_connection_can_say_more(folder):
    flow = "{from: 10.0.0.20, to: inside, service: tcp/22, interface: inside, source_port: 4000}"
    (check,) = checks.load(write(folder, f"{{blocked: [{flow}]}}"))
    assert check.flows
    asked = check.flows.asked[0].flow
    assert (asked.source_port, asked.interface, asked.destination) == (4000, "inside", "inside")
    checks.on_configs([check])


@pytest.mark.parametrize("wanted", ["allowed", "blocked"])
def test_what_cant_be_told_is_never_passed(folder, wanted):
    # The way out isn't known without a default route or "show route".
    config = (folder / "edge.cfg").read_text()
    kept = [line for line in config.splitlines() if not line.startswith("route ")]
    (folder / "edge.cfg").write_text("\n".join(kept))
    result = made(folder, f"{{{wanted}: 203.0.113.50 to 198.51.100.10 tcp/443}}")
    assert result.outcome == "not_checked"
    assert "not sure" in result.why[0]
    assert main(["check", "--checks", str(folder / "mine.yaml")]) == 2


@pytest.mark.parametrize("flows, said", [
    ("{alowed: 10.0.0.1 to 10.0.0.2 tcp/443}", "Did you mean allowed?"),
    ("{allowed: 10.0.0.1 > 10.0.0.2}", "is not a connection"),
    ("{allowed: 10.0.0.1 to 10.0.0.2 tcp}", "needs a port"),
    ("{allowed: 10.0.0.300 to 10.0.0.2 tcp/443}", "10.0.0.300"),
    ("{allowed: 10.0.0.1 to 2001:db8::1 tcp/443}", "not both IPv4 or both IPv6"),
    ("{allowed: []}", "no connection under allowed"),
    ("{allowed: [[a]]}", "a connection is one line"),
    ("{allowed: {from: 10.0.0.1, to: 10.0.0.2}}", "has no service"),
    ("{allowed: {from: 10.0.0.1, to: 10.0.0.2, service: tcp/1, port: 3}}", "has no 'port'"),
    ("{allowed: {from: 10.0.0.1, to: 10.0.0.2, service: tcp/1, source_port: 70000}}", "65535"),
    ("{allowed: {from: 10.0.0.1, to: 10.0.0.2, service: tcp/1, interface: insid}}",
     "no interface 'insid'"),
    ("{allowed: 10.0.0.1 to insid tcp/443}", "Did you mean inside?"),
    ("none", "flows needs allowed or blocked"),
])
def test_a_mistake_is_told_with_its_line(folder, flows, said):
    (found,) = mistakes(write(folder, flows))
    assert found.startswith("mine.yaml, line 4: ")
    assert said in found


def test_every_mistake_is_told(folder):
    assert len(mistakes(write(folder, "{alowed: 1, blocked: [a, b]}"))) == 3


@pytest.mark.parametrize("about, said", [
    ("devices: leaf1", "goes with firewall"),
    ("firewall: edge.cfg\n    devices: leaf1", "has no 'devices'"),
    ("firewall: edge.cfg\n    bgp: {count: 1}", "has no 'bgp'"),
    ("firewall: [edge.cfg]", "one file"),
    ("firewall: gone.cfg", "gone.cfg can't be read"),
    ("firewall: checks.yaml", "not the config of an ASA or FTD"),
])
def test_what_it_goes_with(folder, about, said):
    (found,) = mistakes(write(folder, "{allowed: 10.0.0.1 to 10.0.0.2 tcp/443}", about))
    assert said in found


def test_a_firewall_without_flows(folder):
    (folder / "mine.yaml").write_text("checks:\n  - name: it\n    firewall: edge.cfg\n")
    assert "firewall goes with flows" in mistakes(folder / "mine.yaml")[0]


def test_other_checks_still_need_devices(folder, capsys):
    path = folder / "mixed.yaml"
    path.write_text((folder / "checks.yaml").read_text()
                    + "\n  - name: Up\n    bgp: {every: {state: established}}\n")
    assert main(["check", "--checks", str(path)]) == 2
    assert "--testbed or --snapshot" in capsys.readouterr().err
    assert main(["check", "--checks", str(folder / "checks.yaml"), "--send"]) == 2
    assert "--send needs --testbed" in capsys.readouterr().err


def test_beside_checks_on_devices(folder, capsys):
    snapshot = Path("examples/paths/before.json").resolve()
    path = folder / "mixed.yaml"
    path.write_text((folder / "checks.yaml").read_text()
                    + "\n  - name: Routed\n    routes: {count: {at_least: 1}}\n")
    assert main(["check", "--checks", str(path), "--snapshot", str(snapshot)]) == 0
    assert "All 4 checks passed" in capsys.readouterr().out
    results = checks.run(checks.load(path), Snapshot.load(snapshot))
    assert {result.device for result in results} >= {"edge", "leaf1"}


def test_the_gui_sees_a_config_change(folder):
    pytest.importorskip("starlette")
    shutil.copy("examples/paths/before.json", folder / "baseline.json")
    there = Folder(folder)
    (saved,) = there.snapshots()
    first = there.check(saved)
    assert first and first.verdict == "passed"
    shutil.copy(folder / "edge.new.cfg", folder / "edge.cfg")
    os.utime(folder / "edge.cfg", ns=(1, 1))
    second = there.check(saved)
    assert second and second.verdict == "failed"

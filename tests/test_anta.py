"""Arista's own tests over pyNSV's transports. All the answers here are made up."""
import json
import shutil
import threading
from pathlib import Path

import pytest

from pynsv import checks
from pynsv.checks import CheckError
from pynsv.cli import main
from pynsv.inventory import load_testbed
from pynsv.replay import ReplayTransport
from pynsv.snapshot import Snapshot
from pynsv.transport import CommandNotSupported, TransportError

anta = pytest.importorskip("pynsv.anta")
needs_anta = pytest.mark.skipif(not anta.available(), reason='needs "pynsv[anta]"')
VERSION = json.dumps({"modelName": "DCS-7050SX3-48YC8", "version": "4.32.2F"})


@pytest.fixture
def folder(tmp_path, monkeypatch) -> Path:
    monkeypatch.setenv("PYNSV_USERNAME", "canary-user")
    monkeypatch.setenv("PYNSV_PASSWORD", "canary-pass")
    shutil.copytree("examples/anta", tmp_path / "anta")
    return tmp_path / "anta"


class Says:
    """A device that gives these answers, and doesn't know any other command."""

    def __init__(self, answers):
        self.answers, self.sent, self.closed = {"show version | json": VERSION, **answers}, [], 0

    def open(self):
        if "open" in self.answers:
            raise TransportError(self.answers["open"])

    def send(self, command):
        self.sent.append(command)
        if command not in self.answers:
            raise CommandNotSupported("% Invalid input\n")
        return self.answers[command]

    def close(self):
        self.closed += 1


def catalog(folder: Path, text: str, block: str = "anta.yaml", devices: str = "leaf1") -> Path:
    (folder / "anta.yaml").write_text(text)
    path = folder / "mine.yaml"
    path.write_text(f"checks:\n  - name: A\n    devices: {devices}\n    anta: {block}\n")
    return path


def prepared(folder: Path, path: Path):
    testbed = load_testbed(folder / "testbed.yaml")
    listed = checks.load(path)
    platforms = {name: one.platform for name, one in testbed.devices.items()}
    return anta.prepare(listed, checks.plan(listed, platforms, "here")), testbed


def ask(folder: Path, text: str, answers: dict, **about):
    plan, testbed = prepared(folder, catalog(folder, text, **about))
    device = Says(answers)
    return anta.run(plan, testbed, lambda _: device), device


def command(folder: Path, *more: str) -> list[str]:
    return ["check", "--testbed", str(folder / "testbed.yaml"),
            "--replay", str(folder / "recordings"), *more]


UPTIME = "anta.tests.system: [{VerifyUptime: {minimum: 100}}]"
ASKED = "show uptime | json revision 1"


@needs_anta
def test_the_example(folder, capsys):
    report = folder / "report.json"
    assert main(command(folder, "--checks", str(folder / "checks.yaml"),
                        "--report", str(report))) == 1
    out = capsys.readouterr().out
    assert "passed       ANTA: VerifyUptime" in out
    assert "failed       ANTA: VerifyInterfacesStatus (1 of 2 devices)" in out
    assert "leaf2  Interface: Ethernet2 - Status mismatch" in out
    assert "only show commands are sent" in out
    found = json.loads(report.read_text())["checks"]
    assert found["summary"] == {"failed": 1, "not_checked": 2, "passed": 5, "skipped": 0}


@needs_anta
def test_beside_other_checks(folder, capsys):
    shutil.copytree("examples/prepost/recordings/before/leaf1", folder / "recordings/leaf1",
                    dirs_exist_ok=True)
    path = catalog(folder, UPTIME)
    path.write_text(path.read_text() + "  - name: Ports\n    devices: leaf1\n"
                                       "    interfaces: {count: {at_least: 1}}\n")
    assert main(command(folder, "--checks", str(path))) == 0
    assert "All 2 checks passed" in capsys.readouterr().out


@needs_anta
def test_the_revision_a_test_is_for_is_asked_for(folder):
    (result,), device = ask(folder, UPTIME, {ASKED: '{"upTime": 5000.0}'})
    assert (result.outcome, result.why) == ("passed", ())
    assert device.sent == ["show version | json", ASKED]
    assert device.closed == 1


@needs_anta
def test_another_revision_is_never_judged(folder):
    # The switch knows the command, and not the revision. Its plain answer would pass.
    (result,), _ = ask(folder, UPTIME, {"show uptime | json": '{"upTime": 5000.0}'})
    assert result.outcome == "not_checked"
    assert "doesn't take '| json revision 1'" in result.why[0]


@needs_anta
@pytest.mark.parametrize("answers, said", [
    ({}, "Invalid input"),
    ({ASKED: "% This is an unconverted command"}, "didn't answer in JSON"),
    ({ASKED: "[1]"}, "isn't what ANTA goes by"),
    ({ASKED: "{}"}, "KeyError"),
    ({"open": "leaf1: could not connect: canary-pass was refused"}, "could not connect"),
    ({"show version | json": "what?"}, "didn't answer in JSON"),
])
def test_what_wasnt_read_doesnt_pass(folder, answers, said):
    (result,), device = ask(folder, UPTIME, answers)
    assert result.outcome == "not_checked"
    assert said in result.why[0]
    assert "canary" not in result.why[0]
    assert device.closed == 1


@needs_anta
def test_eos_says_in_json_that_a_protocol_is_off(folder):
    # What cEOS 4.37 answers without BGP. ANTA knows this one, and fails the test for it.
    text = ("anta.tests.routing.bgp: [{VerifyBGPPeerCount: {address_families: [{afi: ipv4, "
            "safi: unicast, vrf: default, num_peers: 1}]}}]")
    off = '{"errors": ["BGP inactive"]}'
    plan, _ = prepared(folder, catalog(folder, text))
    sent = plan.parts["leaf1"][0].definition.test.commands
    (result,), _ = ask(folder, text, {
        f"{one.command} | json revision {one.revision}": off for one in sent})
    assert result.outcome == "failed"


@needs_anta
def test_nothing_but_show_is_sent(folder):
    text = ("anta.tests.connectivity: [{VerifyReachability: {hosts: [{source: Loopback0, "
            "destination: 192.0.2.1}]}}]\n"
            "anta.tests.logging: [{VerifyLoggingLogsGeneration: }]")
    results, device = ask(folder, text, {})
    assert {result.outcome for result in results} == {"not_checked"}
    assert all(one.startswith("show ") for one in device.sent)


@needs_anta
def test_a_test_for_another_model_is_skipped(folder):
    (result,), _ = ask(folder, "anta.tests.hardware: [{VerifyTemperature: }]", {
        "show version | json": '{"modelName": "cEOSLab"}'})
    assert result.outcome == "skipped"


@needs_anta
def test_a_security_advisory_goes_by_the_version(folder):
    results, _ = ask(folder, "anta.tests.advisories.sa_153: [{SA153: }]", {})
    assert results[0].outcome == "failed"
    assert "4.32.2F" in results[0].why[0]
    results, _ = ask(folder, "anta.tests.advisories.sa_153: [{SA153: }]",
                     {"show version | json": '{"modelName": "DCS-7050SX3-48YC8"}'})
    assert results[0].outcome == "not_checked"


@needs_anta
def test_the_same_test_twice_has_two_names(folder):
    text = "anta.tests.system: [{VerifyUptime: {minimum: 1}}, {VerifyUptime: {minimum: 9000}}]"
    results, _ = ask(folder, text, {ASKED: '{"upTime": 5000.0}'})
    assert [(one.check.name, one.outcome) for one in results] == [
        ("A: VerifyUptime", "passed"), ("A: VerifyUptime (2)", "failed")]


TAGGED = """anta.tests.system:
  - VerifyUptime: {minimum: 1, filters: {tags: [leaf]}}
  - VerifyNTP: {filters: {tags: [spine]}}
  - VerifyCoredump: {filters: {tags: [leaf2]}}
"""


@needs_anta
def test_tags(folder, capsys):
    path = catalog(folder, TAGGED, "{catalog: anta.yaml, tags: [leaf]}", devices="leaf*")
    plan, _ = prepared(folder, path)
    assert {device: [part.check.name for part in parts] for device, parts in plan.parts.items()} \
        == {"leaf1": ["A: VerifyUptime"], "leaf2": ["A: VerifyUptime", "A: VerifyCoredump"]}
    assert plan.left_out == ["A: VerifyNTP"]
    main(command(folder, "--checks", str(path)))
    assert "left out: 1 test(s) of ANTA" in capsys.readouterr().err


@needs_anta
@pytest.mark.parametrize("text, said", [
    ("anta.tests.system: [{VerifyNope: }]", "VerifyNope is not defined"),
    ("anta.tests.system: [{VerifyUptime: {minimum: abc}}]", "valid integer"),
    ("anta.tests.nope: [{VerifyUptime: }]", "cannot be imported"),
    ("a: b: c", "not a catalog"),
    ("{}", "no test in anta.yaml"),
    ("anta.tests.system: [{VerifyNTP: {filters: {tags: [spine]}}}]", "The tests have tags"),
])
def test_a_catalog_that_cant_be_used(folder, text, said):
    with pytest.raises(CheckError) as caught:
        prepared(folder, catalog(folder, text))
    (mistake,) = caught.value.mistakes
    assert mistake.startswith("mine.yaml, line 4: ")
    assert said in mistake
    assert "errors.pydantic.dev" not in mistake


@pytest.mark.parametrize("block, said", [
    ("[a, b]", "name of an ANTA catalog"),
    ("{tags: [leaf]}", "name of an ANTA catalog"),
    ("{catalog: anta.yaml, tag: leaf}", "has no 'tag'"),
    ("{catalog: anta.yaml, tags: []}", "tags is a list"),
    ("anta.yaml\n    bgp: {count: 1}", "has no 'bgp'"),
    ("anta.yaml\n    firewall: edge.cfg\n    flows: {allowed: 1.1.1.1 to 2.2.2.2 tcp/1}",
     "has no 'devices'"),
])
def test_a_check_that_cant_be(folder, block, said):
    with pytest.raises(CheckError, match=said):
        checks.load(catalog(folder, UPTIME, block))


def test_it_is_for_arista_only(folder):
    listed = checks.load(catalog(folder, UPTIME, devices="'*'"))
    assert checks.plan(listed, {"r1": "iosxe", "leaf1": "eos"}, "here").keys() == {"leaf1"}
    with pytest.raises(CheckError, match="is for no Arista EOS device"):
        checks.plan(listed, {"r1": "iosxe"}, "here")


def test_a_snapshot_cant_tell(folder, capsys):
    path = catalog(folder, UPTIME)
    snapshot = "examples/prepost/baseline.json"
    assert main(["check", "--checks", str(path), "--snapshot", snapshot]) == 2
    assert "a snapshot can't answer them" in capsys.readouterr().out
    (result,) = checks.run(checks.load(path), Snapshot.load(snapshot))
    assert result.outcome == "not_checked"


def test_without_the_package(folder, monkeypatch, capsys):
    monkeypatch.setattr(anta, "available", lambda: False)
    monkeypatch.setattr("pynsv.cli.learn", lambda *a: pytest.fail("a device was read"))
    assert main(command(folder, "--checks", str(folder / "checks.yaml"))) == 2
    assert 'pip install "pynsv[anta]"' in capsys.readouterr().err


@needs_anta
def test_devices_are_asked_at_once(folder):
    plan, testbed = prepared(folder, folder / "checks.yaml")
    both = threading.Barrier(2, timeout=20)

    def factory(device):
        both.wait()
        return ReplayTransport(folder / "recordings", device.name)

    results = anta.run(plan, testbed, factory, workers=2)
    assert list(dict.fromkeys(one.device for one in results)) == ["leaf1", "leaf2"]
    assert sum(one.outcome == "passed" for one in results) == 5

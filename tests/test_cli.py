import json
import shutil
from pathlib import Path

import pytest

from pynsv import cli
from pynsv.cli import main
from pynsv.collectors._util import load_json_documents
from pynsv.models import FEATURES
from pynsv.snapshot import DeviceSnapshot, Snapshot
from pynsv.transport import TransportError

GOLDEN = "tests/golden"


def test_collectors_lists_every_pair(capsys):
    assert main(["collectors"]) == 0
    lines = capsys.readouterr().out.splitlines()
    pairs = [line for line in lines if not line.startswith(" ")]
    assert len(pairs) == 5 * 6 + 3 * 6 + 4 + 2 + 4 + 9      # the last nine are for the ASA
    extra = [line.strip() for line in lines if line.startswith(" ")]
    assert "with: show vrf" in extra
    assert "with: show ipv6 route vrf all | json" in extra
    # A collector with two extra commands lists both, in the order they are sent.
    at = extra.index("with: show ipv6 bgp summary vrf all | json")
    assert extra[at + 1] == "with: show bgp neighbors vrf all | json"
    assert "or, where that isn't known: show ip route" in extra


def test_parse(capsys):
    assert main(["parse", "--platform", "nxos", "--feature", "bgp",
                 f"{GOLDEN}/nxos/bgp/basic/input.txt"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["neighbors"]["default|10.0.12.2"]["state"] == "established"


def test_parse_takes_the_output_of_each_extra_command(tmp_path, capsys):
    case = Path(GOLDEN) / "eos" / "bgp" / "ceos_4_37_evpn_only_clab_live"
    files = []
    for n, document in enumerate(
            load_json_documents((case / "context.txt").read_text(), "context.txt")):
        files.append(tmp_path / f"{n}.json")
        files[-1].write_text(json.dumps(document))
    assert len(files) == 2
    assert main(["parse", "--platform", "eos", "--feature", "bgp", str(case / "input.txt"),
                 "--context", str(files[0]), "--context", str(files[1])]) == 0
    assert json.loads(capsys.readouterr().out) == json.loads((case / "expected.json").read_text())


def test_parse_reports_output_it_cannot_read(tmp_path, capsys):
    bad = tmp_path / "bad.txt"
    bad.write_text("% Invalid input detected at '^' marker.\n")
    assert main(["parse", "--platform", "eos", "--feature", "bgp", str(bad)]) == 2
    assert "did not return JSON" in capsys.readouterr().err


def test_learn_then_diff(example, tmp_path, capsys):
    before, after = str(tmp_path / "before.json"), str(tmp_path / "after.json")
    for when, out in (("before", before), ("after", after)):
        assert main(["learn", "--testbed", str(example / "testbed.yaml"),
                     "--replay", str(example / "recordings" / when), "-o", out]) == 0
    capsys.readouterr()
    assert main(["diff", before, before]) == 0
    assert main(["diff", before, after]) == 1
    out = capsys.readouterr().out
    assert "state: 'established' -> 'idle'" in out
    assert "r1  interfaces  ^ interfaces / GigabitEthernet1 / in_errors: 3 -> 9" in out
    assert out.rstrip().endswith("5 changes.")


def test_learn_exits_2_when_something_could_not_be_read(example, tmp_path, capsys):
    code = main(["learn", "--testbed", str(example / "testbed.yaml"),
                 "--replay", str(tmp_path), "-o", str(tmp_path / "s.json")])
    assert code == 2
    assert "not read: leaf1 connect" in capsys.readouterr().err


def test_the_committed_example_baseline_is_current(example, tmp_path):
    """examples/prepost/baseline.json is what `learn` produces from the before recording."""
    fresh = tmp_path / "fresh.json"
    main(["learn", "--testbed", str(example / "testbed.yaml"),
          "--replay", str(example / "recordings" / "before"), "-o", str(fresh)])
    kept = ("devices", "models")
    strip = lambda p: {k: v for k, v in json.loads(p.read_text()).items() if k in kept}  # noqa: E731
    assert strip(fresh) == strip(example / "baseline.json")


def check(example, when, *more):
    return main(["check", "--testbed", str(example / "testbed.yaml"),
                 "--baseline", str(example / "baseline.json"),
                 "--replay", str(example / "recordings" / when), *map(str, more)])


def test_check_exits_1_on_a_change_and_writes_each_report(example, tmp_path, capsys):
    names = ("net.xml", "net.html", "net.md", "out/net.json")
    assert check(example, "after", *(arg for name in names
                                     for arg in ("--report", tmp_path / name))) == 1
    assert capsys.readouterr().out.rstrip().endswith("5 changes.")
    assert all((tmp_path / name).stat().st_size > 300 for name in names)
    answer = json.loads((tmp_path / "out" / "net.json").read_text())
    assert (answer["verdict"], answer["summary"]["changes"]) == ("changed", 5)
    assert answer["after"]["live"] and answer["after"]["name"] == "testbed.yaml"


def test_check_exits_0_when_nothing_changed(example, capsys):
    assert check(example, "before") == 0
    assert capsys.readouterr().out == "No changes.\n"


def test_check_exits_2_when_a_device_could_not_be_read(example, tmp_path, capsys):
    shutil.copytree(example / "recordings" / "before" / "leaf1", tmp_path / "leaf1")
    code = main(["check", "--testbed", str(example / "testbed.yaml"),
                 "--baseline", str(example / "baseline.json"), "--replay", str(tmp_path)])
    assert code == 2
    out = capsys.readouterr().out
    assert out.startswith("No changes in what was compared.\n\nNot compared:\nr1: not read now: ")


def checked(example, tmp_path, *more, text=None, when="before", source=()):
    """pynsv check with checks: the example's, or the ones in ``text``."""
    listed = example / "checks.yaml"
    if text:
        listed = tmp_path / "mine.yaml"
        listed.write_text(text)
    source = source or ("--testbed", example / "testbed.yaml",
                        "--replay", example / "recordings" / when)
    return main(["check", "--checks", *map(str, (listed, *source, *more))])


def test_checks_alone(example, tmp_path, capsys):
    assert checked(example, tmp_path) == 0
    assert capsys.readouterr().out.endswith("\n\nAll 4 checks passed.\n")
    assert checked(example, tmp_path, "--report", tmp_path / "net.xml", when="after") == 1
    assert capsys.readouterr().out == """\
failed  leaf1 gets its routes from spine1
    leaf1  BGP neighbour 10.0.12.2: state is idle, not established
    leaf1  BGP neighbour 10.0.12.2: prefixes_received is none, not at least 10
failed  The uplink of leaf1 is up and goes to spine1
    leaf1  interface Ethernet1: oper_up is false, not true
passed  Every OSPF neighbour is up
passed  Every device has a default route

2 of 4 checks failed.
"""
    assert 'tests="6" failures="2"' in (tmp_path / "net.xml").read_text()


def test_checks_beside_a_baseline(example, tmp_path, capsys):
    """Either of them can be what is wrong."""
    baseline = ("--baseline", example / "baseline.json")
    assert checked(example, tmp_path, *baseline) == 0
    assert capsys.readouterr().out.endswith(
        "All 4 checks passed.\n\nCompared with baseline.json:\n\nNo changes.\n")
    fine = "checks: [{name: there, bgp: {10.0.12.2: present}}]"
    assert checked(example, tmp_path, *baseline, text=fine, when="after") == 1
    assert capsys.readouterr().out.endswith("5 changes.\n")
    broken = "checks: [{name: there, bgp: {10.0.12.9: present}}]"
    assert checked(example, tmp_path, *baseline, "--format", "json", text=broken) == 1
    answer = json.loads(capsys.readouterr().out)
    assert (answer["verdict"], answer["checks"]["verdict"]) == ("unchanged", "failed")


def test_checks_exit_2_when_a_device_could_not_be_read(example, tmp_path, capsys):
    source = ("--testbed", example / "testbed.yaml", "--replay", tmp_path)
    assert checked(example, tmp_path, source=source) == 2
    out = capsys.readouterr().out
    assert out.count("no recording at") == 2        # once for each device, not for each check
    assert "\nleaf1  4 checks: not read: no recording at " in out
    assert out.endswith("4 of 4 checks could not be completed.\n")
    # What did fail counts for more than what wasn't read.
    shutil.copytree(example / "recordings" / "after" / "leaf1", tmp_path / "leaf1")
    assert checked(example, tmp_path, source=source) == 1


def test_only_what_the_checks_need_is_read(example, tmp_path, monkeypatch):
    """A check on one device's sessions must not read every device's routing table."""
    held = tmp_path / "held.json"
    assert main(["learn", "--testbed", str(example / "testbed.yaml"), "--features", "ospf",
                 "--replay", str(example / "recordings" / "before"), "-o", str(held)]) == 0
    asked = []
    real = cli.learn

    def learn(testbed, factory, features, commands, workers):
        asked.append({name: features[name] for name in testbed.devices})
        return real(testbed, factory, features, commands, workers)

    monkeypatch.setattr(cli, "learn", learn)
    text = """
checks:
  - {name: one, devices: leaf1, bgp: {count: 2}, lldp: {count: 2}}
  - {name: two, devices: leaf1, bgp: {10.0.12.2: present}}
"""
    saved = tmp_path / "now.json"
    assert checked(example, tmp_path, "--save", saved, text=text) == 0
    assert asked == [{"leaf1": ["bgp", "lldp"]}]
    assert list(json.loads(saved.read_text())["devices"]) == ["leaf1"]
    assert checked(example, tmp_path, "--baseline", held, text=text) == 0
    assert asked[1:] == [{"leaf1": ["bgp", "ospf", "lldp"], "r1": ["ospf"]}]


def test_a_path_needs_every_device_and_what_the_baseline_knows(example, tmp_path, monkeypatch,
                                                               capsys):
    asked = []
    real = cli.learn

    def learn(testbed, factory, features, commands, workers):
        asked.append({name: features[name] for name in testbed.devices})
        return real(testbed, factory, features, commands, workers)

    monkeypatch.setattr(cli, "learn", learn)
    text = """
checks:
  - {name: BGP, devices: leaf1, bgp: {count: 2}}
  - {name: way out, devices: r1, paths: {198.51.100.7: {leaves: r1}}}
"""
    for_paths = ["interfaces", "ospf", "ospfv3", "routes", "lldp"]
    assert checked(example, tmp_path, text=text) == 0
    assert asked == [{"leaf1": sorted([*for_paths, "bgp"], key=FEATURES.index), "r1": for_paths}]
    # leaf1 doesn't answer, so the way out of r1 could be leaf1. The baseline knows better.
    shutil.copytree(example / "recordings" / "before" / "r1", tmp_path / "r1")
    source = ("--testbed", example / "testbed.yaml", "--replay", tmp_path)
    only = "checks: [{name: way out, devices: r1, paths: {198.51.100.7: {leaves: r1}}}]"
    capsys.readouterr()
    assert checked(example, tmp_path, text=only, source=source) == 2
    assert "which may be leaf1: no recording at " in capsys.readouterr().out
    assert checked(example, tmp_path, "--baseline", example / "baseline.json", text=only,
                   source=source) == 2        # leaf1 can't be compared, and the check passes
    assert capsys.readouterr().out.startswith("passed  way out\n")


def test_check_a_snapshot(example, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "learn", lambda *a: pytest.fail("a device was read"))
    source = ("--snapshot", example / "baseline.json")
    assert checked(example, tmp_path, source=source) == 0
    assert checked(example, tmp_path, "--baseline", example / "baseline.json", source=source) == 0
    text = "checks: [{name: x, devices: r9, bgp: {count: 1}}]"
    capsys.readouterr()
    assert checked(example, tmp_path, text=text, source=source) == 2
    assert capsys.readouterr().err == (
        "pynsv: mine.yaml, line 1: no device in baseline.json is called r9\n")
    for option in ("--replay", "--save", "--known-hosts"):
        assert checked(example, tmp_path, option, "x", source=source) == 2
        assert f"{option} is for reading devices" in capsys.readouterr().err


def test_a_baseline_with_nothing_in_it_is_no_baseline(example, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "learn", lambda *a: pytest.fail("a device was read"))
    for n, empty in enumerate((Snapshot(models={"bgp": 2}),
                               Snapshot(devices={"leaf1": DeviceSnapshot(platform="eos")}))):
        empty.save(tmp_path / f"{n}.json")
        assert checked(example, tmp_path, "--baseline", tmp_path / f"{n}.json") == 2
        assert f"{n}.json holds nothing to check against" in capsys.readouterr().err


def test_what_is_wrong_counts_for_more_than_what_is_unknown(example, tmp_path):
    """A failed check next to a comparison with a gap, and a change next to a check left open."""
    shutil.copytree(example / "recordings" / "after" / "leaf1", tmp_path / "leaf1")
    source = ("--testbed", example / "testbed.yaml", "--replay", tmp_path)
    baseline = ("--baseline", example / "baseline.json")
    fails = "checks: [{name: x, devices: leaf1, bgp: {count: 9}}]"
    opened = "checks: [{name: x, devices: r1, bgp: {count: 1}}]"
    assert checked(example, tmp_path, source=source, text=opened) == 2
    assert checked(example, tmp_path, *baseline, source=source, text=opened) == 1
    assert checked(example, tmp_path, *baseline, source=source, text=fails) == 1


def test_check_needs_something_to_go_by(example, monkeypatch, capsys):
    monkeypatch.setattr(cli, "learn", lambda *a: pytest.fail("a device was read"))
    where = ["--testbed", str(example / "testbed.yaml")]
    assert main(["check", *where]) == 2
    assert "--baseline, --checks or both" in capsys.readouterr().err
    assert main(["check", "--checks", str(example / "checks.yaml")]) == 2
    assert "something to look at: --testbed or --snapshot" in capsys.readouterr().err


def test_a_mistake_in_the_checks_is_found_before_a_device_is_read(
        example, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "learn", lambda *a: pytest.fail("a device was read"))
    assert checked(example, tmp_path, text="checks: [{name: x, bpg: {count: 1}}]") == 2
    assert capsys.readouterr().err == (
        "pynsv: mine.yaml, line 1: a check has no 'bpg'. Did you mean bgp?\n")


@pytest.mark.parametrize("name", ["nothing-here", ""])
def test_check_needs_the_known_hosts_file_it_was_given(example, name, monkeypatch, capsys):
    monkeypatch.setattr("pynsv.cli.learn", lambda *a: pytest.fail("a device was read"))
    code = main(["check", "--testbed", str(example / "testbed.yaml"),
                 "--baseline", str(example / "baseline.json"), "--known-hosts", name])
    assert code == 2
    assert f"no file '{name}' with the devices' SSH keys" in capsys.readouterr().err


@pytest.mark.parametrize(("command", "add_keys"), [("learn", True), ("check", False)])
def test_only_learn_adds_to_the_known_hosts_file(example, tmp_path, monkeypatch, command, add_keys):
    seen = []

    class Login:
        def __init__(self, device, known_hosts, add_keys):
            seen.append((device.name, known_hosts, add_keys))

        def open(self):
            raise TransportError("not today")

    monkeypatch.setattr("pynsv.transport.ssh.ssh_transport", Login)
    keys = tmp_path / "known_hosts"
    if command == "check":
        keys.touch()
    where = {"learn": ["-o", str(tmp_path / "s.json")],
             "check": ["--baseline", str(example / "baseline.json")]}[command]
    assert main([command, "--testbed", str(example / "testbed.yaml"),
                 "--known-hosts", str(keys), *where]) == 2
    assert sorted(seen) == [("leaf1", str(keys), add_keys), ("r1", str(keys), add_keys)]
    assert keys.is_file()


def test_check_can_keep_what_it_read_as_the_next_baseline(example, tmp_path):
    kept = tmp_path / "kept.json"
    assert check(example, "after", "--save", kept) == 1
    assert main(["check", "--testbed", str(example / "testbed.yaml"), "--baseline", str(kept),
                 "--replay", str(example / "recordings" / "after")]) == 0


def test_check_reads_only_what_the_baseline_holds(example, tmp_path, monkeypatch):
    small, now = tmp_path / "small.json", tmp_path / "now.json"
    testbed, replay = str(example / "testbed.yaml"), str(example / "recordings" / "after")
    main(["learn", "--testbed", testbed, "--replay", replay, "--features", "lldp",
          "-o", str(small)])
    assert main(["check", "--testbed", testbed, "--baseline", str(small), "--replay", replay,
                 "--save", str(now)]) == 0
    assert {tuple(d["features"]) for d in json.loads(now.read_text())["devices"].values()} == {
        ("lldp",)}


def test_check_refuses_a_baseline_with_nothing_in_it(example, tmp_path, capsys):
    empty = tmp_path / "empty.json"
    empty.write_text("{}")
    assert main(["check", "--testbed", str(example / "testbed.yaml"),
                 "--baseline", str(empty), "--replay", "x"]) == 2
    assert "holds nothing to check against" in capsys.readouterr().err


@pytest.mark.parametrize(("option", "value", "complaint"), [
    ("--report", "net.pdf", "End its name in .xml"),
    ("--workers", "0", "'0' is not a number of devices"),
    ("--format", "pdf", "invalid choice"),
])
def test_a_wrong_option_is_refused_before_anything_is_read(example, capsys, option, value,
                                                           complaint):
    with pytest.raises(SystemExit) as stopped:
        check(example, "nowhere", option, value)
    assert stopped.value.code == 2
    assert complaint in capsys.readouterr().err


def test_a_report_that_can_not_be_written_is_an_error(example, tmp_path, capsys):
    (tmp_path / "taken").write_text("a file, not a folder")
    assert check(example, "before", "--report", tmp_path / "taken" / "net.xml") == 2
    assert "taken" in capsys.readouterr().err


def test_diff_prints_the_format_asked_for(example, tmp_path, capsys):
    after = str(tmp_path / "after.json")
    assert check(example, "after", "--save", after) == 1
    capsys.readouterr()
    assert main(["diff", str(example / "baseline.json"), after, "--format", "markdown"]) == 1
    assert capsys.readouterr().out.startswith("## pyNSV: 5 changes on 2 devices\n")


def test_two_snapshots_of_nothing_are_not_the_same_network(example, tmp_path, capsys):
    """They used to be: 'No changes.', exit 0, for a network nobody had read."""
    unread = str(tmp_path / "unread.json")
    main(["learn", "--testbed", str(example / "testbed.yaml"),
          "--replay", str(tmp_path), "-o", unread])
    capsys.readouterr()
    assert main(["diff", unread, unread]) == 2
    assert capsys.readouterr().out.startswith("Nothing was compared.\n\nNot compared:\nleaf1: ")

import json
import shutil
from pathlib import Path

import pytest

from pynsv.cli import main
from pynsv.collectors._util import load_json_documents
from pynsv.transport import TransportError

GOLDEN = "tests/golden"


def test_collectors_lists_every_pair(capsys):
    assert main(["collectors"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len([line for line in lines if not line.startswith(" ")]) == 24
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

    monkeypatch.setattr("pynsv.transport.ssh.SshTransport", Login)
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

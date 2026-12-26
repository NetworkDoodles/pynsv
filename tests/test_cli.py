import json
from pathlib import Path

from pynsv.cli import main
from pynsv.collectors._util import load_json_documents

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

import json

from pynsv.cli import main

GOLDEN = "tests/golden"


def test_collectors_lists_all_twenty(capsys):
    assert main(["collectors"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len([line for line in lines if not line.startswith(" ")]) == 20
    assert [line.strip() for line in lines if line.startswith(" ")] == [
        "with: show ip bgp all neighbors | include ^BGP neighbor is|^For address family",
        "with: show vrf",
        "or, where that isn't known: show ip route",
    ]


def test_parse(capsys):
    assert main(["parse", "--platform", "nxos", "--feature", "bgp",
                 f"{GOLDEN}/nxos/bgp/basic/input.txt"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["neighbors"]["default|10.0.12.2"]["state"] == "established"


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
    assert "state: 'established' -> 'idle'" in out and "in_errors" not in out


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
    strip = lambda p: {k: v for k, v in json.loads(p.read_text()).items() if k == "devices"}  # noqa: E731
    assert strip(fresh) == strip(example / "baseline.json")

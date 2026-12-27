"""What counts as compared, as a gap and as a change. The verdict of every report rests on it."""
import pytest

from pynsv.compare import compare
from pynsv.pytest_plugin import make_factory
from pynsv.snapshot import DeviceSnapshot, Snapshot, diff, learn

UP = {"neighbors": {"default|10.0.0.2": {"state": "established"}}}
DOWN = {"neighbors": {"default|10.0.0.2": {"state": "idle"}}}


def snap(**devices):
    return Snapshot(created="2026-12-27T09:00:00+00:00", devices={
        name: DeviceSnapshot(platform="eos", **fields) for name, fields in devices.items()})


def one_gap(found):
    (gap,) = found.gaps
    return gap.device, gap.name, gap.before, gap.after


def test_everything_read_and_nothing_different():
    found = compare(snap(a={"features": {"bgp": UP}}), snap(a={"features": {"bgp": UP}}))
    assert (found.verdict, found.complete, found.compared) == ("unchanged", True, 1)


def test_a_change_counts_even_when_something_else_could_not_be_read():
    found = compare(snap(a={"features": {"bgp": UP}}, b={"features": {"bgp": UP}}),
                    snap(a={"features": {"bgp": DOWN}}, b={"errors": {"connect": "b: timed out"}}))
    assert (found.verdict, found.complete, len(found.changes)) == ("changed", False, 1)
    assert one_gap(found) == ("b", "", "read", "unreachable")
    assert found.gaps[0].detail == "b: timed out"


def test_nothing_read_is_never_unchanged():
    dead = snap(a={"errors": {"connect": "a: timed out"}})
    found = compare(dead, dead)
    assert (found.verdict, found.complete, found.compared) == ("incomplete", False, 0)
    assert compare(snap(), snap()).verdict == "incomplete"


@pytest.mark.parametrize(("before", "after", "gap"), [
    (("a", "b"), ("a",), ("b", "", "read", "absent")),
    (("a",), ("a", "b"), ("b", "", "absent", "read")),
])
def test_a_device_on_one_side_only_is_a_gap(before, after, gap):
    bgp = {"features": {"bgp": UP}}
    found = compare(snap(**dict.fromkeys(before, bgp)), snap(**dict.fromkeys(after, bgp)))
    assert found.verdict == "incomplete"
    assert one_gap(found) == gap


def test_a_feature_the_device_has_never_had_is_not_a_gap():
    never = {"features": {"bgp": UP}, "unsupported": {"ospf": "% Invalid input"}}
    found = compare(snap(a=never), snap(a=never))
    assert found.verdict == "unchanged" and found.gaps == []


@pytest.mark.parametrize(("now", "state"), [
    ({"unsupported": {"bgp": "% Invalid input"}}, "not_supported"),     # switched off since
    ({"errors": {"bgp": "a: did not return JSON"}}, "read_error"),
    ({}, "not_collected"),
])
def test_a_table_only_one_side_has_is_a_gap_not_a_list_of_removals(now, state):
    found = compare(snap(a={"features": {"bgp": UP}}), snap(a=now))
    assert (found.verdict, found.changes) == ("incomplete", [])
    assert one_gap(found) == ("a", "bgp", "read", state)


def test_two_versions_of_a_model_are_a_gap():
    before, after = snap(a={"features": {"bgp": UP}}), snap(a={"features": {"bgp": DOWN}})
    before.models, after.models = {"bgp": 1}, {"bgp": 2}
    found = compare(before, after)
    assert (found.verdict, found.changes) == ("incomplete", [])
    assert found.gaps[0].model_changed and "take a new baseline" in found.gaps[0].detail


def test_a_baseline_decides_what_is_compared():
    held = snap(a={"features": {"bgp": UP}})
    more = snap(a={"features": {"bgp": UP, "lldp": {"neighbors": {}}}})
    assert compare(held, more, baseline=True).verdict == "unchanged"
    assert one_gap(compare(held, more)) == ("a", "lldp", "not_collected", "read")


def test_it_finds_what_diff_finds_in_the_same_order(example, example_testbed):
    before, after = (learn(example_testbed, make_factory(replay=str(example / "recordings" / when)))
                     for when in ("before", "after"))
    assert compare(before, after).changes == diff(before, after)
    everything = compare(before, after, include_volatile=True)
    assert everything.changes == diff(before, after, include_volatile=True)

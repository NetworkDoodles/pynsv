import shutil
import threading
from pathlib import Path

import pytest

from pynsv import collectors
from pynsv.models import FEATURES, MODELS
from pynsv.pytest_plugin import make_factory
from pynsv.redact import MARK
from pynsv.replay import ReplayTransport
from pynsv.snapshot import MODEL_CHANGED, DeviceSnapshot, Snapshot, diff, learn, render

GOLDEN = Path(__file__).parent / "golden"


def _learn(example, testbed, when, **kwargs):
    return learn(testbed, make_factory(replay=str(example / "recordings" / when)), **kwargs)


@pytest.mark.parametrize("workers", [1, 4])
def test_each_device_can_have_features_of_its_own(example, example_testbed, workers):
    snapshot = _learn(example, example_testbed, "before", workers=workers,
                      features={"leaf1": ("bgp", "lldp"), "nobody": ("routes",)})
    assert {name: list(entry.features) for name, entry in snapshot.devices.items()} == {
        "leaf1": ["bgp", "lldp"], "r1": []}
    assert list(snapshot.models) == ["bgp", "lldp"]


def test_learn_reads_every_feature(example, example_testbed):
    snapshot = _learn(example, example_testbed, "before")
    assert snapshot.error_count == 0
    assert set(snapshot.devices) == {"leaf1", "r1"}
    assert set(snapshot.devices["r1"].features) == set(FEATURES)


def test_snapshot_round_trips_through_a_file(example, example_testbed, tmp_path):
    snapshot = _learn(example, example_testbed, "before")
    snapshot.save(tmp_path / "s.json")
    assert Snapshot.load(tmp_path / "s.json") == snapshot


def test_diff_of_a_snapshot_with_itself_is_empty(example, example_testbed):
    snapshot = _learn(example, example_testbed, "before")
    assert diff(snapshot, snapshot) == []
    assert render([]) == "No changes."


def test_diff_finds_the_change_and_the_error_counters_that_rose(example, example_testbed):
    changes = diff(_learn(example, example_testbed, "before"),
                   _learn(example, example_testbed, "after"))
    found = {(c.device, c.feature, c.path[-1]): (c.kind, c.before, c.after) for c in changes}
    assert found == {
        ("leaf1", "bgp", "state"): ("changed", "established", "idle"),
        ("leaf1", "bgp", "prefixes_received"): ("changed", 12, None),
        ("leaf1", "interfaces", "oper_up"): ("changed", True, False),
        ("leaf1", "interfaces", "in_errors"): ("rose", 0, 17),
        ("r1", "interfaces", "in_errors"): ("rose", 3, 9),
    }
    assert str(changes[-1]) == "r1  interfaces  ^ interfaces / GigabitEthernet1 / in_errors: 3 -> 9"


def _with_errors(snapshot, count):
    later = snapshot.model_copy(deep=True)
    ports = later.devices["r1"].features["interfaces"]["interfaces"]
    ports["GigabitEthernet1"]["in_errors"] = count
    return later


def test_an_error_counter_is_listed_only_when_it_went_up(example, example_testbed):
    before = _learn(example, example_testbed, "before", features=["interfaces"])

    def with_errors(count):
        return _with_errors(before, count)

    assert [(c.kind, c.before, c.after) for c in diff(before, with_errors(4))] == [("rose", 3, 4)]
    # Asking for the volatile fields doesn't turn a rise into something else.
    assert [c.kind for c in diff(before, with_errors(4), include_volatile=True)] == ["rose"]
    # Cleared counters, a reload, or a device that stopped reporting the counter.
    for now in (3, 1, 0, None):
        left_out: dict[str, set[str]] = {}
        assert diff(before, with_errors(now), left_out=left_out) == []
        assert left_out == ({} if now == 3 else {"interfaces": {"in_errors"}})
    asked = diff(before, with_errors(1), include_volatile=True)
    assert [(c.kind, c.before, c.after) for c in asked] == [("changed", 3, 1)]
    # A counter the device didn't report before has nothing to rise from.
    assert diff(with_errors(None), with_errors(40)) == []


def test_a_number_too_high_to_be_a_count_is_never_a_rise(example, example_testbed):
    # What a virtual Nexus 9000v showed for one port, two days apart. A snapshot saved
    # by 0.3.0 or earlier can hold such a number.
    saved = _learn(example, example_testbed, "before", features=["interfaces"])
    first, later = 18380339021772034049, 18380396874981511169
    for before, after in ((first, later), (first, None), (first, 9), (3, first)):
        left_out: dict[str, set[str]] = {}
        assert diff(
            _with_errors(saved, before), _with_errors(saved, after), left_out=left_out) == []
        assert left_out == {"interfaces": {"in_errors"}}


def _bgp_on_r2(case):
    folder = GOLDEN / "iosxe" / "bgp" / case
    model = collectors.get("iosxe", "bgp").read(
        (folder / "input.txt").read_text(), (folder / "context.txt").read_text())
    return Snapshot(models={"bgp": MODELS["bgp"].schema_version}, devices={
        "r2": DeviceSnapshot(platform="iosxe", features={"bgp": model.model_dump(mode="json")})})


def test_a_bgp_neighbour_shut_down_between_two_snapshots():
    """Two captures of one router: every family is a line, and so is the reason."""
    changes = diff(_bgp_on_r2("iol_17_18_both_families_clab_live"),
                   _bgp_on_r2("iol_17_18_neighbor_shut_clab_live"))
    assert render(changes).splitlines()[:-2] == [
        "r2  bgp  ~ neighbors / default|10.1.0.1 / address_families / ipv4 / prefixes_received: "
        "2 -> None",
        "r2  bgp  ~ neighbors / default|10.1.0.1 / address_families / ipv6 / prefixes_received: "
        "3 -> None",
        "r2  bgp  ~ neighbors / default|10.1.0.1 / admin_up: True -> False",
        "r2  bgp  ~ neighbors / default|10.1.0.1 / state: 'established' -> 'idle'",
        "r2  bgp  ~ neighbors / default|10.1.0.4 / address_families / ipv4 / prefixes_received: "
        "3 -> 2",
        "r2  bgp  ~ neighbors / default|10.1.0.4 / address_families / ipv6 / prefixes_received: "
        "5 -> 2",
    ]


def _one_neighbour(feature, table, **fields):
    return Snapshot(models={feature: MODELS[feature].schema_version}, devices={
        "r1": DeviceSnapshot(platform="iosxe", features={feature: {table: {"k": fields}}})})


def test_a_bgp_session_that_is_down_before_and_after_is_not_a_change():
    """A session that is down moves between idle, connect and active by itself."""
    def bgp(state, admin_up=True):
        return _one_neighbour("bgp", "neighbors", state=state, admin_up=admin_up)

    for was, now in (("active", "idle"), ("idle", "connect"), ("connect", "opensent"),
                     ("openconfirm", "active")):
        left_out: dict[str, set[str]] = {}
        assert diff(bgp(was), bgp(now), left_out=left_out) == []
        assert left_out == {"bgp": {"state"}}
        moved = diff(bgp(was), bgp(now), include_volatile=True)
        assert [(c.path[-1], c.before, c.after) for c in moved] == [("state", was, now)]
    # Going down and coming up are changes, from and to any of them.
    for was, now in (("established", "idle"), ("established", "active"), ("idle", "established"),
                     ("opensent", "established")):
        assert [(c.before, c.after) for c in diff(bgp(was), bgp(now))] == [(was, now)]
    # Shutting a session that was already down still shows, as the reason it is down.
    assert [(c.path[-1], c.before, c.after) for c in diff(bgp("active"), bgp("idle", False))] == [
        ("admin_up", True, False)]


def test_only_bgp_treats_its_down_states_as_one():
    def ospf(state):
        return _one_neighbour("ospf", "neighbors", state=state)

    assert [(c.before, c.after) for c in diff(ospf("init"), ospf("exstart"))] == [
        ("init", "exstart")]
    assert MODELS["bgp"].alike["state"] == {"idle", "connect", "active", "opensent", "openconfirm"}
    assert all(not model.alike for name, model in MODELS.items() if name != "bgp")


def test_a_field_that_was_not_read_in_one_of_the_two_is_not_a_change():
    """IOS-XE doesn't give the IPv6 addresses of an interface, and neither did pynsv 0.4."""
    def port(**fields):
        return _one_neighbour("interfaces", "interfaces", oper_up=True, **fields)

    one, other = port(ipv6=["2001:db8::1/64"]), port(ipv6=[])
    for unread in (port(), port(ipv6=None)):
        for was, now in ((unread, one), (one, unread), (other, unread), (unread, unread)):
            left_out: dict[str, set[str]] = {}
            assert diff(was, now, include_volatile=True) == []
            assert diff(was, now, left_out=left_out) == []
            assert left_out == {}
    assert [(c.path[-1], c.before, c.after) for c in diff(one, other)] == [
        ("ipv6", ["2001:db8::1/64"], [])]
    # That is only so for a field that says so. None is a value for any other.
    assert [(c.path[-1], c.before, c.after) for c in diff(
        port(description=None), port(description="to r2"))] == [("description", None, "to r2")]


def test_a_snapshot_records_the_version_of_each_model_it_holds(example, example_testbed):
    snapshot = _learn(example, example_testbed, "before", features=["bgp", "lldp"])
    assert snapshot.models == {"bgp": MODELS["bgp"].schema_version,
                               "lldp": MODELS["lldp"].schema_version}


def test_a_diff_across_two_versions_of_a_model_says_so_instead_of_listing_every_row(
        example, example_testbed):
    now = _learn(example, example_testbed, "before", features=["bgp", "lldp"])
    # As an earlier release saved it: no model versions, and the BGP rows in their old shape.
    earlier = now.model_copy(deep=True)
    earlier.models = {}
    for device in earlier.devices.values():
        for peer in device.features["bgp"]["neighbors"].values():
            peer["prefixes_received"] = None
            del peer["address_families"], peer["admin_up"]
    changes = diff(earlier, now)
    assert [(c.device, c.feature, c.path, c.before, c.after) for c in changes] == [
        (name, "bgp", (MODEL_CHANGED,), 1, MODELS["bgp"].schema_version)
        for name in ("leaf1", "r1")]
    assert str(changes[0]) == f"leaf1  bgp  ~ {MODEL_CHANGED}: 1 -> 2"
    # LLDP is the same model in both, and so is a feature whose rows did not change shape.
    earlier.models, earlier.devices = {"bgp": 1, "lldp": 0}, now.model_copy(deep=True).devices
    assert diff(earlier, now) == []


def test_diff_includes_counters_when_asked(example, example_testbed):
    changes = diff(_learn(example, example_testbed, "before"),
                   _learn(example, example_testbed, "after"), include_volatile=True)
    counters = {(c.device, c.path[-2]) for c in changes if c.path[-1] == "in_errors"}
    assert counters == {("leaf1", "Management1"), ("r1", "GigabitEthernet1")}


def test_a_neighbour_that_disappears_is_one_removal(example, example_testbed):
    before = _learn(example, example_testbed, "before", features=["lldp"])
    after = before.model_copy(deep=True)
    gone = next(iter(after.devices["leaf1"].features["lldp"]["neighbors"]))
    del after.devices["leaf1"].features["lldp"]["neighbors"][gone]
    (change,) = diff(before, after)
    assert (change.kind, change.path) == ("removed", ("neighbors", gone))
    assert str(change).startswith("leaf1  lldp  - neighbors / ")


def test_a_command_that_was_not_recorded_is_an_error_not_an_empty_result(
        example, example_testbed, tmp_path):
    shutil.copytree(example / "recordings" / "before", tmp_path / "rec")
    (tmp_path / "rec" / "r1" / "show_ip_bgp_all_summary.txt").unlink()
    snapshot = learn(example_testbed, make_factory(replay=str(tmp_path / "rec")))
    assert "bgp" not in snapshot.devices["r1"].features
    assert "was not recorded" in snapshot.devices["r1"].errors["bgp"]
    # ...and a diff against a full snapshot says the feature wasn't read, not that BGP is gone.
    full = _learn(example, example_testbed, "before")
    (change,) = diff(full, snapshot)
    assert change.path == ("(not collected on one side)",)


def test_a_device_that_cannot_be_reached_is_recorded(example_testbed, tmp_path):
    snapshot = learn(example_testbed, make_factory(replay=str(tmp_path / "nothing-here")))
    assert all("connect" in d.errors and not d.features for d in snapshot.devices.values())


def test_reading_in_parallel_gives_the_same_snapshot(example, example_testbed):
    one, several = (_learn(example, example_testbed, "after", workers=n) for n in (1, 8))
    assert several.devices == one.devices
    assert list(several.devices) == list(one.devices) == list(example_testbed.devices)


def test_workers_really_read_at_the_same_time(example, example_testbed):
    both = threading.Barrier(len(example_testbed.devices), timeout=10)

    class Meeting(ReplayTransport):
        def open(self):
            both.wait()         # gets past here only while the other devices are here too
            super().open()

    snapshot = learn(example_testbed,
                     lambda device: Meeting(example / "recordings" / "before", device.name),
                     workers=2)
    assert snapshot.error_count == 0


def test_one_device_going_wrong_does_not_lose_the_others(example, example_testbed, monkeypatch):
    """Nor does a login quoted in somebody else's error end up in the file."""
    monkeypatch.setenv("PYNSV_PASSWORD", "s3cret-for-the-lab")

    class Broken(ReplayTransport):
        def open(self):
            if self.device_name == "leaf1":
                raise RuntimeError("login as ci with s3cret-for-the-lab failed")
            super().open()

        def send(self, command):
            if "lldp" in command:
                raise KeyError("a bug")
            return super().send(command)

        def close(self):
            raise OSError("already gone")

    snapshot = learn(example_testbed,
                     lambda device: Broken(example / "recordings" / "before", device.name),
                     workers=2)
    leaf1, r1 = snapshot.devices["leaf1"], snapshot.devices["r1"]
    assert leaf1.errors == {"connect": f"unexpected RuntimeError: login as ci with {MARK} failed"}
    assert r1.errors == {"lldp": "unexpected KeyError: 'a bug'"}
    assert set(r1.features) == set(FEATURES) - {"lldp"}

"""What the MCP tools do, driven directly. None of this needs the MCP SDK or a network."""
import json
import logging
import shutil
import socket
import stat
import sys
from pathlib import Path

import pytest

from pynsv.cli import main
from pynsv.inventory import Device
from pynsv.mcp import config, service
from pynsv.mcp.config import Settings
from pynsv.mcp.service import Service, SnapshotStore
from pynsv.redact import MARK, RedactingFormatter, Redactor
from pynsv.replay import ReplayTransport
from pynsv.snapshot import Snapshot, learn
from pynsv.transport import TransportError
from pynsv.vault import Vault

USERNAME, PASSWORD = "canary-user-7f3a", "canary-pass-9c1e"
GOLDEN = Path("tests/golden")


@pytest.fixture
def login(monkeypatch):
    """A login no test data contains, so finding it anywhere means it leaked."""
    monkeypatch.setenv("PYNSV_USERNAME", USERNAME)
    monkeypatch.setenv("PYNSV_PASSWORD", PASSWORD)


@pytest.fixture
def snapshots(example, tmp_path) -> Path:
    folder = tmp_path / "snapshots"
    folder.mkdir()
    shutil.copy(example / "baseline.json", folder / "baseline.json")
    return folder


@pytest.fixture
def after(example, snapshots) -> Service:
    """The example network after its change, with the baseline taken before it."""
    return Service(Settings(testbed=example / "testbed.yaml", snapshot_dir=snapshots,
                            replay=example / "recordings" / "after"))


@pytest.fixture
def before(example, snapshots) -> Service:
    return Service(Settings(testbed=example / "testbed.yaml", snapshot_dir=snapshots,
                            replay=example / "recordings" / "before"))


def recording(example, tmp_path, **replaced: str) -> Path:
    """A copy of the after recording with some of leaf1's files replaced."""
    root = tmp_path / "recordings"
    shutil.copytree(example / "recordings" / "after", root)
    for name, text in replaced.items():
        (root / "leaf1" / f"{name}.txt").write_text(text)
    return root


class Failing:
    """A transport that can't connect and, like some SSH libraries, says who as."""

    def __init__(self, device: Device) -> None:
        self.device = device

    def open(self) -> None:
        username, password = self.device.credentials()
        raise TransportError(f"{self.device.name}: could not connect: authentication failed "
                             f"for {username}:{password}@{self.device.host}")

    def send(self, command: str) -> str:
        raise AssertionError("never opened")

    def close(self) -> None:
        pass


def live(example, snapshots, broken: tuple[str, ...] = ("r1",), **more) -> Service:
    """A service that thinks it is live: leaf1 answers from the recording, r1 can't connect."""
    def factory(device: Device):
        if device.name in broken:
            return Failing(device)
        return ReplayTransport(example / "recordings" / "after", device.name)
    settings = Settings(testbed=example / "testbed.yaml", snapshot_dir=snapshots, **more)
    return Service(settings, factory)


def refused(answer: dict, code: str) -> dict:
    assert answer["status"] == "refused" and answer["error"]["code"] == code, answer
    return answer["error"]


def size(answer: dict) -> int:
    """How many characters an answer is on the wire."""
    return len(json.dumps(answer, separators=(",", ":")))


# --- settings

def test_settings_come_from_the_environment(tmp_path):
    env = {"PYNSV_TESTBED": "~/lab/testbed.yaml", "PYNSV_SNAPSHOT_DIR": str(tmp_path),
           "PYNSV_REPLAY": "recordings", "PYNSV_MCP_WORKERS": "2",
           "PYNSV_MCP_LOG_LEVEL": "debug", "PYNSV_TESTBED_FORMAT": "pyats"}
    found = config.parse([], env)
    assert found == Settings(Path.home() / "lab/testbed.yaml", "pyats", tmp_path,
                             Path("recordings"), 2, "DEBUG")


def test_the_command_line_wins_and_nothing_set_is_fine(tmp_path):
    assert config.parse([], {}) == Settings()
    found = config.parse(["--testbed", "b.yaml", "--workers", "8"],
                         {"PYNSV_TESTBED": "a.yaml", "PYNSV_MCP_WORKERS": "2"})
    assert (found.testbed, found.workers) == (Path("b.yaml"), 8)


@pytest.mark.parametrize("argv, env", [
    (["--workers", "0"], {}), (["--workers", "many"], {}), ([], {"PYNSV_MCP_WORKERS": "99"}),
    ([], {"PYNSV_TESTBED_FORMAT": "csv"}), ([], {"PYNSV_MCP_LOG_LEVEL": "LOUD"}),
    (["--testbed-format", "nornir"], {}),
])
def test_a_setting_that_makes_no_sense_stops_the_server_starting(argv, env, capsys):
    with pytest.raises(SystemExit) as stopped:
        config.parse(argv, env)
    assert stopped.value.code == 2


# --- keeping logins out

def test_redactor_hides_every_login_the_testbed_names(example_testbed):
    example_testbed.devices["r1"].password_env = "R1_PASSWORD"
    hide = Redactor({"PYNSV_USERNAME": "netops", "PYNSV_PASSWORD": "netops-secret",
                     "R1_PASSWORD": "only-r1", "UNRELATED": "stays"})
    assert hide("only-r1") == "only-r1"     # not known until a testbed names it
    hide.watch(example_testbed)
    assert hide("netops-secret / netops / only-r1 / stays") == f"{MARK} / {MARK} / {MARK} / stays"


def test_redactor_ignores_a_login_that_is_not_set():
    assert Redactor({})("nothing to hide") == "nothing to hide"


def test_log_lines_are_redacted_traceback_and_all():
    formatter = RedactingFormatter(Redactor({"PYNSV_PASSWORD": PASSWORD}), "%(message)s")
    try:
        raise RuntimeError(f"login with {PASSWORD} failed")
    except RuntimeError:
        import sys
        record = logging.LogRecord("x", logging.ERROR, __file__, 1, "tried %s", (PASSWORD,),
                                   sys.exc_info())
    line = formatter.format(record)
    assert PASSWORD not in line and line.startswith(f"tried {MARK}") and "RuntimeError" in line


# --- snapshot names and files

@pytest.mark.parametrize("name", [
    "", " ", "../baseline", "..", "a/b", "/etc/passwd", ".hidden", "a b", "x" * 65, "a\nb",
    "~root", "baseline.json/..", "C:\\temp\\x", "caf\u00e9",
])
def test_a_snapshot_name_cannot_leave_the_directory(snapshots, name):
    store = SnapshotStore(snapshots)
    with pytest.raises(service.Refusal) as raised:
        store.path(name)
    assert raised.value.code == "invalid_snapshot_name"


@pytest.mark.parametrize("name", ["before-change-1234", "v1.2_pre", "A", "x" * 64])
def test_ordinary_snapshot_names_are_fine(snapshots, name):
    assert SnapshotStore(snapshots).path(name) == (name, snapshots / f"{name}.json")


def test_the_json_suffix_is_optional(snapshots):
    assert SnapshotStore(snapshots).path("baseline.json")[0] == "baseline"


def test_a_link_in_the_directory_is_not_followed(snapshots, tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text(Snapshot().model_dump_json())
    (snapshots / "escape.json").symlink_to(outside)
    store = SnapshotStore(snapshots)
    assert "escape" not in store.names()
    for use in (store.load, lambda name: store.save(name, Snapshot())):
        with pytest.raises(service.Refusal) as raised:
            use("escape")
        assert raised.value.code == "invalid_snapshot_name"
    assert json.loads(outside.read_text())["devices"] == {}


def test_a_snapshot_is_written_once_and_privately(tmp_path):
    store = SnapshotStore(tmp_path / "new" / "snapshots")
    store.save("first", Snapshot(created="2026-01-01T00:00:00+00:00"))
    path = tmp_path / "new" / "snapshots" / "first.json"
    if sys.platform != "win32":     # there, it is as private as the folder it is in
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    with pytest.raises(service.Refusal) as raised:
        store.save("first", Snapshot(created="2027-01-01T00:00:00+00:00"))
    assert raised.value.code == "snapshot_exists"
    assert Snapshot.load(path).created.startswith("2026")
    assert [p.name for p in path.parent.iterdir()] == ["first.json"]    # no scratch file left


def test_the_listing_leaves_out_files_that_are_not_snapshots(snapshots):
    (snapshots / "notes.json").write_text('["not a snapshot"]')
    (snapshots / "broken.json").write_text("{")
    (snapshots / "readme.txt").write_text("hello")
    assert [s["name"] for s in SnapshotStore(snapshots).listing()] == ["baseline"]


def test_a_file_that_is_not_a_snapshot_is_refused_by_name(snapshots, after):
    (snapshots / "notes.json").write_text('["not a snapshot"]')
    refused(after.diff_snapshots("baseline", "notes"), "invalid_snapshot")


# --- the tools, on the example recordings

def test_list_devices(after):
    answer = after.list_devices()
    assert (answer["status"], answer["format"], answer["source"]) == ("ok", "pynsv", "replay")
    assert answer["devices"] == [
        {"name": "leaf1", "platform": "eos", "host": "192.0.2.11", "port": 22, "recorded": True},
        {"name": "r1", "platform": "iosxe", "host": "192.0.2.41", "port": 22, "recorded": True},
    ]
    assert [d["name"] for d in after.list_devices(platform="iosxe")["devices"]] == ["r1"]
    refused(after.list_devices(platform="ios"), "unknown_platform")


def test_list_devices_knows_what_the_vault_has(example, snapshots, monkeypatch, tmp_path):
    for name in ("data", "keys"):
        (tmp_path / name).mkdir()
    vault = Vault.create(tmp_path / "data" / "v.json", tmp_path / "keys" / "v.key")
    vault.set({"PYNSV_USERNAME": "netops", "PYNSV_PASSWORD": PASSWORD})
    for name in ("PYNSV_USERNAME", "PYNSV_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PYNSV_VAULT", str(vault.path))
    monkeypatch.setenv("PYNSV_VAULT_KEY_FILE", str(vault.key_file))
    answer = live(example, snapshots).list_devices()
    assert all(d["login_ready"] for d in answer["devices"]) and PASSWORD not in str(answer)


def test_list_devices_says_which_login_variables_are_missing(example, snapshots, monkeypatch):
    monkeypatch.delenv("PYNSV_USERNAME", raising=False)
    monkeypatch.setenv("PYNSV_PASSWORD", PASSWORD)
    answer = live(example, snapshots).list_devices()
    assert answer["login_variables_not_set"] == ["PYNSV_USERNAME"]
    assert not any(d["login_ready"] for d in answer["devices"])
    assert PASSWORD not in json.dumps(answer)


def test_list_features_describes_them_all_for_every_platform(after):
    answer = after.list_features()
    assert list(answer["features"]) == [
        "interfaces", "bgp", "ospf", "ospfv3", "routes", "lldp",
        "vlans", "port_channels", "spanning_tree", "arp",
        "gateways", "isis", "vxlan", "health", "failover", "vpn"]
    assert answer["features"]["vlans"]["not_supported_on"] == ["junos", "iosxr", "asa"]
    routes = answer["features"]["routes"]
    assert routes["key"] == "vrf|prefix" and routes["not_supported_on"] == []
    assert routes["commands"]["eos"][0] == "show ip route vrf all | json"
    assert routes["fields"]["next_hops"] == (
        "list of {address: string | null, interface: string | null}")
    assert answer["features"]["interfaces"]["not_compared_by_default"] == []
    assert answer["features"]["interfaces"]["listed_when_higher"] == ["in_errors", "out_errors"]
    assert "listed_when_higher" not in routes
    one = after.list_features(feature="bgp", platform="junos")
    assert list(one["features"]) == ["bgp"]
    assert list(one["features"]["bgp"]["commands"]) == ["junos"]
    assert one["features"]["bgp"]["fields"]["address_families"] == (
        "{ipv4 | ipv6: {prefixes_received: integer | null}}")
    refused(after.list_features(feature="eigrp"), "unknown_feature")


def test_get_state_counts_per_device_and_returns_the_records(after):
    answer = after.get_state("bgp")
    assert answer["status"] == "ok" and answer["source"] == "replay"
    assert answer["devices"]["leaf1"] == {
        "status": "ok", "platform": "eos", "total": 2, "matched": 2,
        "summary": {"state": {"active": 1, "idle": 1}, "vrf": {"default": 2},
                    "admin_up": {"true": 2}}}
    # The session is down, so the family it is configured for has no count.
    assert answer["records"][0] == {"device": "leaf1", "key": "default|10.0.12.2",
                                    "vrf": "default", "address": "10.0.12.2",
                                    "remote_as": 65002, "state": "idle", "admin_up": True,
                                    "address_families": {"ipv4": {}}}
    assert (answer["matched"], answer["count"], answer["has_more"]) == (4, 4, False)


@pytest.mark.parametrize("feature, filters, keys", [
    ("bgp", {"state": "established"}, ["leaf1 default|10.0.12.2", "r1 default|10.0.12.2"]),
    ("bgp", {"neighbor": "10.0.13.2", "devices": "leaf1"}, ["leaf1 default|10.0.13.2"]),
    ("bgp", {"vrf": "CUSTOMER"}, []),
    ("interfaces", {"state": "admin_down"}, ["leaf1 Ethernet2"]),
    ("interfaces", {"interface": "et1", "devices": ["leaf1"]}, ["leaf1 Ethernet1"]),
    ("interfaces", {"interface": "Gi1"}, ["r1 GigabitEthernet1"]),
    ("routes", {"prefix": "203.0.113.0/24", "devices": "leaf1"}, ["leaf1 default|203.0.113.0/24"]),
    ("routes", {"prefix": "10.255.0.2"}, ["leaf1 default|10.255.0.2/32",
                                           "r1 default|10.255.0.2/32"]),
    ("routes", {"prefix": "10.255.0.9"}, ["leaf1 default|0.0.0.0/0", "r1 default|0.0.0.0/0"]),
    ("routes", {"prefix": "10.0.0.0/8", "devices": "r1"}, [
        "r1 default|10.0.12.0/30", "r1 default|10.0.12.1/32", "r1 default|10.255.0.1/32",
        "r1 default|10.255.0.2/32"]),
    ("routes", {"prefix": "2001:db8::1"}, []),
    ("routes", {"protocol": "bgp", "devices": "leaf1"}, ["leaf1 default|203.0.113.0/24"]),
    ("routes", {"interface": "Ethernet2", "devices": "leaf1"}, ["leaf1 default|10.255.0.2/32"]),
    ("lldp", {"neighbor": "spine1", "devices": "leaf1"}, ["leaf1 Ethernet1|00:1c:73:cc:dd:01"]),
])
def test_get_state_filters(before, feature, filters, keys):
    answer = before.get_state(feature, **filters)
    assert answer["status"] == "ok"
    assert [f"{r['device']} {r['key']}" for r in answer["records"]] == keys


def test_get_state_refuses_a_filter_that_cannot_apply(after):
    error = refused(after.get_state("lldp", vrf="default"), "filter_not_applicable")
    assert error["hint"] == "filters for lldp: neighbor, interface"
    assert "up, down, admin_down" in refused(after.get_state("interfaces", state="idle"),
                                             "invalid_filter")["hint"]
    refused(after.get_state("routes", protocol="ospfv3"), "invalid_filter")
    refused(after.get_state("routes", prefix="ten-dot"), "invalid_filter")


def test_get_state_pages(after):
    first = after.get_state("routes", limit=4)
    assert (first["matched"], first["count"], first["next_offset"]) == (11, 4, 4)
    rest = after.get_state("routes", limit=200, offset=first["next_offset"])
    assert rest["count"] == 7 and rest["has_more"] is False and rest["next_offset"] is None
    keys = [(r["device"], r["key"]) for r in first["records"] + rest["records"]]
    assert len(set(keys)) == 11
    summary = after.get_state("routes", limit=0)
    assert summary["records"] == [] and summary["devices"]["r1"]["total"] == 7


def test_get_state_reads_a_saved_snapshot(after):
    answer = after.get_state("bgp", snapshot="baseline", state="established")
    assert (answer["source"], answer["snapshot"]) == ("snapshot", "baseline")
    assert [r["device"] for r in answer["records"]] == ["leaf1", "r1"]    # before the change
    refused(after.get_state("bgp", snapshot="baseline", devices="spine9"), "unknown_device")


def test_take_snapshot_saves_what_learn_would(after, example, example_testbed, snapshots):
    answer = after.take_snapshot("after-change")
    assert answer["status"] == "ok" and answer["saved"] is True
    assert answer["devices"]["leaf1"] == {"platform": "eos", "status": "ok", "records": {
        "interfaces": 4, "bgp": 2, "ospf": 2, "ospfv3": 0, "routes": 4, "lldp": 2}}
    saved = Snapshot.load(snapshots / "after-change.json")
    learned = learn(example_testbed,
                    lambda d: ReplayTransport(example / "recordings" / "after", d.name))
    assert saved.devices == learned.devices and saved.models == learned.models
    assert [s["name"] for s in after.list_snapshots()["snapshots"]] == ["after-change", "baseline"]


def test_take_snapshot_never_overwrites(after, snapshots):
    was = (snapshots / "baseline.json").read_text()
    refused(after.take_snapshot("baseline"), "snapshot_exists")
    assert (snapshots / "baseline.json").read_text() == was


def test_take_snapshot_can_be_narrowed(after, snapshots):
    answer = after.take_snapshot("just-bgp", devices=["r1"], features="bgp")
    assert answer["features"] == ["bgp"] and list(answer["devices"]) == ["r1"]
    saved = Snapshot.load(snapshots / "just-bgp.json")
    assert list(saved.devices) == ["r1"] and list(saved.devices["r1"].features) == ["bgp"]


def test_nothing_is_saved_when_the_request_is_wrong(after, snapshots):
    refused(after.take_snapshot("x", devices=["leaf1", "spine9"]), "unknown_device")
    refused(after.take_snapshot("x", features=["bgp", "eigrp"]), "unknown_feature")
    refused(after.take_snapshot("../x"), "invalid_snapshot_name")
    assert sorted(p.name for p in snapshots.iterdir()) == ["baseline.json"]


def test_diff_snapshots_finds_the_change_and_the_error_counters_that_rose(after):
    after.take_snapshot("after-change")
    answer = after.diff_snapshots("baseline", "after-change")
    assert (answer["status"], answer["verdict"], answer["complete"]) == ("ok", "changed", True)
    assert answer["summary"] == {"changes": 5, "by_device": {"leaf1": 4, "r1": 1},
                                 "by_feature": {"interfaces": 3, "bgp": 2},
                                 "by_kind": {"changed": 3, "rose": 2}}
    assert answer["changes"] == [
        {"device": "leaf1", "feature": "bgp", "kind": "changed", "key": "default|10.0.12.2",
         "field": "address_families.ipv4.prefixes_received", "before": 12, "after": None},
        {"device": "leaf1", "feature": "bgp", "kind": "changed", "key": "default|10.0.12.2",
         "field": "state", "before": "established", "after": "idle"},
        {"device": "leaf1", "feature": "interfaces", "kind": "changed", "key": "Ethernet1",
         "field": "oper_up", "before": True, "after": False},
        {"device": "leaf1", "feature": "interfaces", "kind": "rose", "key": "Management1",
         "field": "in_errors", "before": 0, "after": 17},
        {"device": "r1", "feature": "interfaces", "kind": "rose", "key": "GigabitEthernet1",
         "field": "in_errors", "before": 3, "after": 9},
    ]
    assert answer["not_compared"] == [] and answer["ignored_fields"] == {}


def test_diff_snapshots_can_be_narrowed(after):
    after.take_snapshot("after-change")
    one = after.diff_snapshots("baseline", "after-change", devices="r1")
    assert one["summary"] == {"changes": 1, "by_device": {"r1": 1},
                              "by_feature": {"interfaces": 1}, "by_kind": {"rose": 1}}
    only = after.diff_snapshots("baseline", "after-change", features=["bgp"])
    assert only["summary"]["changes"] == 2 and only["compared"] == 2
    assert after.diff_snapshots("baseline", "baseline")["verdict"] == "unchanged"


def test_an_error_counter_that_fell_is_left_out_and_named(after):
    after.take_snapshot("after-change")
    back = after.diff_snapshots("after-change", "baseline")     # the counters go 17 -> 0, 9 -> 3
    assert back["summary"]["by_kind"] == {"changed": 3}
    assert back["ignored_fields"] == {"interfaces": ["in_errors"]}
    asked = after.diff_snapshots("after-change", "baseline", include_volatile=True)
    assert asked["summary"]["by_kind"] == {"changed": 5} and asked["ignored_fields"] == {}


def test_diff_snapshots_refuses_what_it_does_not_know(after):
    error = refused(after.diff_snapshots("baseline", "tuesday"), "unknown_snapshot")
    assert error["hint"] == "snapshots: baseline"
    refused(after.diff_snapshots("../baseline", "baseline"), "invalid_snapshot_name")
    refused(after.diff_snapshots("baseline", "baseline", devices="spine9"), "unknown_device")


def test_a_feature_in_one_snapshot_only_is_not_a_change(after):
    after.take_snapshot("just-bgp", features="bgp")
    answer = after.diff_snapshots("baseline", "just-bgp")
    assert answer["verdict"] == "changed" and answer["complete"] is False
    assert {c["feature"] for c in answer["changes"]} == {"bgp"}
    assert {"device": "r1", "feature": "routes", "before": "read",
            "after": "not_collected"} in answer["not_compared"]
    assert answer["not_compared_count"] == 10


def test_check_baseline_after_the_change(after):
    answer = after.check_baseline("baseline")
    assert (answer["status"], answer["verdict"], answer["complete"]) == ("ok", "changed", True)
    assert answer["summary"]["changes"] == 5 and answer["compared"] == 12
    assert answer["summary"]["by_kind"] == {"changed": 3, "rose": 2}
    assert answer["devices_checked"] == 2 and answer["devices_not_fully_read"] == {}
    assert "offset" not in answer and "next_offset" not in answer


def test_check_baseline_before_the_change(before, snapshots):
    answer = before.check_baseline("baseline")
    assert (answer["verdict"], answer["complete"], answer["changes"]) == ("unchanged", True, [])
    assert sorted(p.name for p in snapshots.iterdir()) == ["baseline.json"]    # saves nothing


def saved_by_an_earlier_release(snapshots) -> str:
    """The baseline as 0.1.0 saved it: no model versions, and BGP rows in their old shape."""
    data = json.loads((snapshots / "baseline.json").read_text())
    del data["models"]
    for device in data["devices"].values():
        for peer in device["features"]["bgp"]["neighbors"].values():
            families = peer.pop("address_families")
            del peer["admin_up"]
            peer["prefixes_received"] = families["ipv4"]["prefixes_received"]
    (snapshots / "earlier.json").write_text(json.dumps(data))
    return "earlier"


def test_a_model_that_changed_shape_is_not_compared_row_by_row(before, after, snapshots):
    gaps = [{"device": name, "feature": "bgp", "before": "read", "after": "read",
             "reason": "model_changed",
             "detail": "the bgp model was version 1 before and is version 2 after: "
                       "take a new baseline"} for name in ("leaf1", "r1")]
    answer = before.check_baseline(saved_by_an_earlier_release(snapshots))
    assert (answer["status"], answer["verdict"], answer["complete"]) == ("ok", "incomplete", False)
    assert answer["changes"] == [] and answer["not_compared"] == gaps
    assert answer["compared"] == 10     # the other five features on both devices
    # After the change, the port that went down is still found. The BGP session is not.
    answer = after.check_baseline("earlier")
    assert (answer["verdict"], answer["complete"]) == ("changed", False)
    assert [(c["feature"], c["kind"]) for c in answer["changes"]] == [
        ("interfaces", "changed"), ("interfaces", "rose"), ("interfaces", "rose")]
    assert answer["not_compared"] == gaps
    assert after.diff_snapshots("earlier", "baseline")["not_compared"] == gaps


def test_get_state_reads_a_snapshot_from_an_earlier_release_as_it_was_saved(after, snapshots):
    answer = after.get_state("bgp", snapshot=saved_by_an_earlier_release(snapshots),
                             devices="leaf1", state="established")
    assert answer["records"] == [{"device": "leaf1", "key": "default|10.0.12.2", "vrf": "default",
                                  "address": "10.0.12.2", "remote_as": 65002,
                                  "state": "established", "prefixes_received": 12}]
    assert answer["devices"]["leaf1"]["summary"]["admin_up"] == {}      # it didn't record that


def test_check_baseline_can_be_narrowed(after):
    assert after.check_baseline("baseline", devices="r1", features="bgp")["verdict"] == "unchanged"
    assert after.check_baseline("baseline", devices="r1")["summary"]["by_kind"] == {"rose": 1}
    answer = after.check_baseline("baseline", features="interfaces")
    assert answer["features"] == ["interfaces"] and answer["summary"]["changes"] == 3
    refused(after.check_baseline("baseline", devices="spine9"), "unknown_device")
    refused(after.check_baseline("monday"), "unknown_snapshot")


def test_parse_output(after):
    text = (GOLDEN / "nxos/bgp/basic/input.txt").read_text()
    answer = after.parse_output("nxos", "bgp", text)
    assert answer["status"] == "ok" and answer["total"] == len(answer["records"])
    assert answer["expects"] == {"command": "show bgp vrf all all summary | json"}
    record = next(r for r in answer["records"] if r["key"] == "default|10.0.12.2")
    assert record["state"] == "established"
    # A collector that sends more commands names them, in the order their outputs go in context.
    folder = GOLDEN / "eos/bgp/two_vrfs"
    answer = after.parse_output("eos", "bgp", (folder / "input.txt").read_text())
    assert answer["expects"] == {"command": "show ip bgp summary vrf all | json",
                                 "context_commands": ["show ipv6 bgp summary vrf all | json",
                                                      "show bgp neighbors vrf all | json"]}
    assert answer["status"] == "ok" and answer["total"] == len(answer["records"]) > 0


def test_parse_output_says_what_it_could_not_read(after):
    answer = after.parse_output("eos", "bgp", "BGP summary information for VRF default\n")
    assert (answer["status"], answer["error"]["code"]) == ("failed", "parse_error")
    assert answer["expects"]["command"] == "show ip bgp summary vrf all | json"
    answer = after.parse_output("iosxe", "ospfv3", "% Invalid input detected at '^' marker.\n")
    assert (answer["status"], answer["error"]["code"]) == ("failed", "not_supported")


def test_parse_output_refuses_what_it_cannot_take(after, monkeypatch):
    assert "show interfaces" in refused(after.parse_output("iosxe", "interfaces", "  "),
                                        "empty_output")["hint"]
    refused(after.parse_output("ios", "interfaces", "x"), "unknown_platform")
    refused(after.parse_output("eos", "eigrp", "x"), "unknown_feature")
    monkeypatch.setattr(service, "MAX_PASTE", 10)
    refused(after.parse_output("eos", "bgp", "x" * 11), "output_too_large")


def test_the_offline_tools_need_no_testbed():
    bare = Service(Settings())
    assert bare.list_features()["status"] == "ok"
    text = (GOLDEN / "nxos/bgp/basic/input.txt").read_text()
    assert bare.parse_output("nxos", "bgp", text)["status"] == "ok"
    for answer in (bare.list_devices(), bare.get_state("bgp")):
        assert "PYNSV_TESTBED" in refused(answer, "testbed_not_configured")["hint"]
    for answer in (bare.list_snapshots(), bare.take_snapshot("x"),
                   bare.diff_snapshots("a", "b"), bare.check_baseline("a")):
        assert "PYNSV_SNAPSHOT_DIR" in refused(answer, "snapshots_not_configured")["hint"]


def test_the_testbed_is_read_again_on_every_call(example, tmp_path):
    testbed = tmp_path / "testbed.yaml"
    shutil.copy(example / "testbed.yaml", testbed)
    svc = Service(Settings(testbed=testbed, replay=example / "recordings" / "after"))
    assert len(svc.list_devices()["devices"]) == 2
    testbed.write_text("devices:\n  leaf1: {host: 192.0.2.11, platform: eos}\n")
    assert [d["name"] for d in svc.list_devices()["devices"]] == ["leaf1"]


# --- a device that can't be read is said to be that, and the others are still read

def test_a_device_that_cannot_be_reached(example, snapshots, login):
    svc = live(example, snapshots)
    answer = svc.get_state("bgp")
    assert (answer["status"], answer["source"]) == ("partial", "live")
    assert answer["devices"]["leaf1"]["status"] == "ok"
    r1 = answer["devices"]["r1"]
    assert r1["status"] == "unreachable" and "total" not in r1
    assert r1["detail"].startswith("r1: could not connect: authentication failed")
    assert {r["device"] for r in answer["records"]} == {"leaf1"}


def test_when_no_device_can_be_reached(example, snapshots, login):
    svc = live(example, snapshots, broken=("leaf1", "r1"))
    answer = svc.get_state("interfaces")
    assert answer["status"] == "failed" and answer["records"] == []
    taken = svc.take_snapshot("nothing")
    assert taken["status"] == "failed" and taken["saved"] is False
    assert not (snapshots / "nothing.json").exists()


def test_the_real_ssh_transport_reports_a_closed_port(example, tmp_path, login):
    pytest.importorskip("scrapli")
    with socket.socket() as probe:      # a local port nothing is listening on
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    testbed = tmp_path / "testbed.yaml"
    testbed.write_text(f"devices:\n  gone: {{host: 127.0.0.1, port: {port}, platform: eos}}\n")
    answer = Service(Settings(testbed=testbed)).get_state("interfaces")
    assert answer["status"] == "failed"
    assert answer["devices"]["gone"]["status"] == "unreachable"
    assert USERNAME not in json.dumps(answer) and PASSWORD not in json.dumps(answer)


def test_a_device_with_no_login_set(example, snapshots, monkeypatch):
    monkeypatch.delenv("PYNSV_USERNAME", raising=False)
    monkeypatch.delenv("PYNSV_PASSWORD", raising=False)
    answer = live(example, snapshots, broken=()).get_state("bgp", devices="leaf1")
    assert answer["devices"]["leaf1"] == {
        "status": "no_credentials", "platform": "eos",
        "detail": "leaf1: set PYNSV_USERNAME and PYNSV_PASSWORD to log in"}


def test_a_device_with_no_recording(example, tmp_path):
    root = recording(example, tmp_path)
    shutil.rmtree(root / "r1")
    svc = Service(Settings(testbed=example / "testbed.yaml", replay=root))
    r1 = svc.get_state("bgp")["devices"]["r1"]
    assert r1 == {"status": "not_recorded", "platform": "iosxe",
                  # not the full path
                  "detail": f"r1: no recording at {Path('recordings/r1')}"}
    assert svc.list_devices()["devices"][1]["recorded"] is False


@pytest.mark.parametrize("text, status", [
    ("this is not JSON", "parse_error"),
    ("% Invalid input detected at '^' marker.\n", "not_supported"),
])
def test_output_that_cannot_be_used(example, tmp_path, text, status):
    root = recording(example, tmp_path, show_interfaces_json=text)
    svc = Service(Settings(testbed=example / "testbed.yaml", replay=root))
    answer = svc.get_state("interfaces")
    assert answer["status"] == "partial"
    assert answer["devices"]["leaf1"]["status"] == status and answer["devices"]["leaf1"]["detail"]
    assert answer["devices"]["r1"]["status"] == "ok"


def test_a_command_that_was_not_recorded(example, tmp_path):
    root = recording(example, tmp_path)
    (root / "leaf1" / "show_lldp_neighbors_detail_json.txt").unlink()
    svc = Service(Settings(testbed=example / "testbed.yaml", replay=root,
                           snapshot_dir=tmp_path / "snapshots"))
    taken = svc.take_snapshot("partial")
    assert taken["status"] == "partial" and taken["saved"] is True
    leaf1 = taken["devices"]["leaf1"]
    assert leaf1["status"] == "partial" and leaf1["records"]["bgp"] == 2
    assert leaf1["not_read"]["lldp"]["reason"] == "not_recorded"
    assert "incomplete" in taken["note"]


def test_a_bug_in_one_read_does_not_stop_the_rest(example, snapshots, login, monkeypatch, caplog):
    def collect(device, feature, transport):
        if (device.name, feature) == ("leaf1", "bgp"):
            raise RuntimeError(f"boom {PASSWORD}")
        return real(device, feature, transport)
    real = service.collect
    monkeypatch.setattr(service, "collect", collect)
    answer = live(example, snapshots, broken=()).take_snapshot("mostly")
    leaf1 = answer["devices"]["leaf1"]
    assert leaf1["not_read"] == {"bgp": {"reason": "internal_error",
                                         "detail": "unexpected RuntimeError"}}
    assert leaf1["records"]["routes"] == 4 and answer["devices"]["r1"]["status"] == "ok"
    assert "unexpected error reading bgp" in caplog.text


def test_an_unread_device_never_looks_like_removed_neighbours(example, snapshots, login):
    answer = live(example, snapshots).check_baseline("baseline")
    assert (answer["status"], answer["verdict"]) == ("partial", "changed")
    assert answer["complete"] is False
    assert {c["device"] for c in answer["changes"]} == {"leaf1"}
    assert answer["devices_not_fully_read"] == {"r1": "unreachable"}
    assert answer["not_compared"] == [{
        "device": "r1", "before": "read", "after": "unreachable",
        "detail": f"r1: could not connect: authentication failed for {MARK}:{MARK}@192.0.2.41"}]


def test_nothing_changed_but_not_everything_was_read_is_incomplete(example, snapshots, login):
    answer = live(example, snapshots).check_baseline("baseline", features="ospf")
    assert (answer["verdict"], answer["complete"], answer["changes"]) == ("incomplete", False, [])


def test_a_feature_the_device_has_never_had_is_not_a_gap(example, tmp_path):
    unknown = "% Invalid input detected at '^' marker.\n"
    root = recording(example, tmp_path, show_ospfv3_neighbor_json=unknown)
    svc = Service(Settings(testbed=example / "testbed.yaml", replay=root,
                           snapshot_dir=tmp_path / "snapshots"))
    taken = svc.take_snapshot("base")
    assert taken["devices"]["leaf1"]["not_read"]["ospfv3"]["reason"] == "not_supported"
    # Listed, but nothing was there to read: the snapshot is whole.
    assert (taken["status"], taken["devices"]["leaf1"]["status"]) == ("ok", "ok")
    assert "note" not in taken
    answer = svc.check_baseline("base")
    assert (answer["status"], answer["verdict"], answer["complete"]) == ("ok", "unchanged", True)
    assert answer["devices_not_fully_read"] == {}
    assert answer["not_compared"] == [{"device": "leaf1", "feature": "ospfv3",
                                       "before": "not_supported", "after": "not_supported",
                                       "detail": "% Invalid input detected at '^' marker."}]


def test_a_feature_a_device_does_not_run_beside_one_that_failed_is_still_partial(
        example, tmp_path):
    root = recording(example, tmp_path,
                     show_ospfv3_neighbor_json="% Invalid input detected at '^' marker.\n")
    (root / "leaf1" / "show_lldp_neighbors_detail_json.txt").unlink()
    svc = Service(Settings(testbed=example / "testbed.yaml", replay=root,
                           snapshot_dir=tmp_path / "snapshots"))
    taken = svc.take_snapshot("base")
    assert (taken["status"], taken["devices"]["leaf1"]["status"]) == ("partial", "partial")
    assert "incomplete" in taken["note"]
    # Asked for nothing but the feature it doesn't run, there is nothing to save.
    assert svc.take_snapshot("none", devices="leaf1", features="ospfv3")["saved"] is False


def test_a_bgp_session_that_was_down_and_still_is_is_not_a_change(example, tmp_path):
    name = "show_ip_bgp_summary_vrf_all_json"
    text = (example / "recordings" / "after" / "leaf1" / f"{name}.txt").read_text()
    assert text.count('"Active"') == 1

    def service(root: Path) -> Service:
        return Service(Settings(testbed=example / "testbed.yaml", replay=root,
                                snapshot_dir=tmp_path / "snapshots"))

    service(example / "recordings" / "after").take_snapshot("base")
    later = service(recording(example, tmp_path,
                              **{name: text.replace('"Active"', '"Connect"')}))
    answer = later.check_baseline("base", features="bgp")
    assert (answer["verdict"], answer["complete"], answer["changes"]) == ("unchanged", True, [])
    assert answer["ignored_fields"] == {"bgp": ["state"]}
    moved = later.check_baseline("base", features="bgp", include_volatile=True)
    assert moved["verdict"] == "changed"
    assert [(c["device"], c["key"], c["field"], c["before"], c["after"])
            for c in moved["changes"]] == [
        ("leaf1", "default|10.0.13.2", "state", "active", "connect")]
    listed = later.list_features(feature="bgp")["features"]["bgp"]
    assert listed["taken_as_one_by_default"] == {
        "state": ["active", "connect", "idle", "openconfirm", "opensent"]}
    assert "taken_as_one_by_default" not in later.list_features(
        feature="ospf")["features"]["ospf"]


def test_a_baseline_device_that_left_the_testbed(example, snapshots, tmp_path):
    testbed = tmp_path / "testbed.yaml"
    testbed.write_text("devices:\n  r1: {host: 192.0.2.41, platform: iosxe}\n")
    svc = Service(Settings(testbed=testbed, snapshot_dir=snapshots,
                           replay=example / "recordings" / "before"))
    answer = svc.check_baseline("baseline")
    assert (answer["verdict"], answer["complete"]) == ("incomplete", False)
    assert answer["not_compared"] == [{"device": "leaf1", "before": "read",
                                       "after": "not_in_testbed"}]


def test_devices_are_read_side_by_side_or_one_at_a_time(example, snapshots):
    def reading(workers: int) -> dict:
        svc = Service(Settings(testbed=example / "testbed.yaml", snapshot_dir=snapshots,
                               replay=example / "recordings" / "after", workers=workers))
        return svc.get_state("routes", limit=200)["records"]
    assert reading(1) == reading(4)


# --- no login reaches a result, a snapshot or the log

def test_no_login_reaches_a_result_a_snapshot_or_the_log(example, snapshots, login, caplog):
    svc = live(example, snapshots)
    answers = [svc.list_devices(), svc.get_state("bgp"), svc.take_snapshot("with-failure"),
               svc.check_baseline("baseline"), svc.get_state("bgp", snapshot="with-failure"),
               svc.diff_snapshots("baseline", "with-failure"), svc.list_snapshots()]
    said = json.dumps(answers) + (snapshots / "with-failure.json").read_text() + caplog.text
    assert USERNAME not in said and PASSWORD not in said
    assert said.count(MARK) >= 8      # the failure text was kept, with the login taken out
    assert Snapshot.load(snapshots / "with-failure.json").devices["r1"].errors == {
        "connect": f"r1: could not connect: authentication failed for {MARK}:{MARK}@192.0.2.41"}


def test_a_login_in_an_old_snapshot_is_hidden_when_it_is_read_back(example, snapshots, login):
    raw = json.loads((snapshots / "baseline.json").read_text())
    raw["devices"]["r1"] = {"platform": "iosxe",
                            "errors": {"connect": f"r1: refused {USERNAME}/{PASSWORD}"}}
    (snapshots / "old.json").write_text(json.dumps(raw))
    svc = live(example, snapshots, broken=())
    answers = [svc.get_state("bgp", snapshot="old"), svc.diff_snapshots("old", "baseline"),
               svc.check_baseline("old")]
    assert USERNAME not in json.dumps(answers) and PASSWORD not in json.dumps(answers)
    assert answers[0]["devices"]["r1"]["detail"] == f"r1: refused {MARK}/{MARK}"


def test_a_login_named_per_device_is_hidden_too(example, snapshots, tmp_path, monkeypatch):
    testbed = tmp_path / "testbed.yaml"
    testbed.write_text("devices:\n  r1: {host: 192.0.2.41, platform: iosxe, "
                       "username_env: R1_USERNAME, password_env: R1_PASSWORD}\n")
    monkeypatch.setenv("R1_USERNAME", USERNAME)
    monkeypatch.setenv("R1_PASSWORD", PASSWORD)
    svc = Service(Settings(testbed=testbed, snapshot_dir=snapshots), Failing)
    answer = svc.get_state("bgp")
    assert answer["devices"]["r1"]["detail"].endswith(f"for {MARK}:{MARK}@192.0.2.41")


@pytest.mark.parametrize("text, problem", [
    ("devices:\n  r1: {host: 192.0.2.41, platform: iosxe, password: hunter2-in-the-file}\n",
     "testbed.yaml: password: Extra inputs are not permitted"),
    ("devices:\n  r1: {host: 192.0.2.41, platform: iosxe, port: hunter2-in-the-file}\n",
     "testbed.yaml: port: Input should be a valid integer"),
    ("devices:\n  r1:\n    host: 192.0.2.41\n    password: hunter2-in-the-file: oops\n",
     "testbed.yaml: not valid YAML at line 4, column "),
])
def test_a_broken_testbed_is_refused_without_quoting_it(tmp_path, text, problem):
    testbed = tmp_path / "testbed.yaml"
    testbed.write_text(text)
    error = refused(Service(Settings(testbed=testbed)).list_devices(), "testbed_invalid")
    assert error["message"].startswith(problem)
    assert "hunter2" not in json.dumps(error) and str(tmp_path) not in json.dumps(error)


def test_a_missing_testbed_is_refused_by_name_only(tmp_path):
    error = refused(Service(Settings(testbed=tmp_path / "gone.yaml")).get_state("bgp"),
                    "testbed_invalid")
    assert error["message"] == "testbed file not found: gone.yaml"


def test_a_pyats_testbed_is_recognised_and_its_passwords_are_never_read(example, tmp_path):
    testbed = tmp_path / "pyats.yaml"
    testbed.write_text("""\
testbed:
  credentials:
    default: {username: "%ENV{PYNSV_USERNAME}", password: "%ENV{PYNSV_PASSWORD}"}
devices:
  leaf1:
    os: eos
    connections:
      ssh: {protocol: ssh, ip: 192.0.2.11}
  r1:
    os: iosxe
    credentials:
      default: {username: netops, password: hunter2-in-the-file}
    connections:
      ssh: {protocol: ssh, ip: 192.0.2.41}
  jump:
    os: linux
    connections:
      ssh: {protocol: ssh, ip: 192.0.2.99}
""")
    svc = Service(Settings(testbed=testbed, replay=example / "recordings" / "after"))
    answer = svc.list_devices()
    assert answer["format"] == "pyats" and [d["name"] for d in answer["devices"]] == ["leaf1"]
    assert sorted(answer["left_out"]) == ["jump", "r1"] and answer["left_out_count"] == 2
    assert "hunter2" not in json.dumps(answer)
    assert svc.get_state("bgp")["devices"]["leaf1"]["total"] == 2
    refused(svc.get_state("bgp", devices="r1"), "unknown_device")
    # Said to be a pyNSV file, it isn't one.
    forced = Service(Settings(testbed=testbed, testbed_format="pynsv")).list_devices()
    assert "hunter2" not in json.dumps(refused(forced, "testbed_invalid"))


# --- answers stay small enough to read

def big_recording(example, tmp_path, routes: int) -> Path:
    """leaf1 with a few thousand routes, a third of them from BGP."""
    table = {f"10.{n // 256}.{n % 256}.0/24": {
        "routeType": "eBGP" if n % 3 == 0 else "ospfIntraArea", "preference": 200, "metric": n,
        "vias": [{"nexthopAddr": "10.0.12.2", "interface": "Ethernet1"}]} for n in range(routes)}
    return recording(example, tmp_path, show_ip_route_vrf_all_json=json.dumps(
        {"vrfs": {"default": {"routes": table}}}))


def test_a_large_table_comes_back_as_counts_and_one_page(example, tmp_path):
    svc = Service(Settings(testbed=example / "testbed.yaml",
                           replay=big_recording(example, tmp_path, 5000)))
    answer = svc.get_state("routes", devices="leaf1")
    assert answer["devices"]["leaf1"]["total"] == 5000
    assert answer["devices"]["leaf1"]["summary"]["protocol"] == {"bgp": 1667, "ospf": 3333}
    assert (answer["count"], answer["has_more"], answer["next_offset"]) == (25, True, 25)
    assert size(answer) < 6000


def test_asking_for_more_than_fits_is_cut_at_the_budget(example, tmp_path):
    svc = Service(Settings(testbed=example / "testbed.yaml",
                           replay=big_recording(example, tmp_path, 5000)))
    answer = svc.get_state("routes", devices="leaf1", limit=100_000)
    assert answer["limit"] == 200 and answer["truncated"] is True
    assert 50 < answer["count"] < 200 and answer["next_offset"] == answer["count"]
    assert size(answer) < service.MAX_CHARS + 1000
    following = svc.get_state("routes", devices="leaf1", limit=200, offset=answer["next_offset"])
    assert following["records"][0]["key"] != answer["records"][-1]["key"]


def test_filters_reach_into_a_large_table(example, tmp_path):
    svc = Service(Settings(testbed=example / "testbed.yaml",
                           replay=big_recording(example, tmp_path, 5000)))
    inside = svc.get_state("routes", devices="leaf1", prefix="10.7.0.0/16", protocol="bgp")
    assert inside["devices"]["leaf1"]["matched"] == 85
    assert all(r["prefix"].startswith("10.7.") for r in inside["records"])
    covering = svc.get_state("routes", devices="leaf1", prefix="10.7.9.1")
    assert [r["prefix"] for r in covering["records"]] == ["10.7.9.0/24"]


def test_a_large_diff_is_paged_and_a_snapshot_of_it_is_just_counts(example, tmp_path):
    snapshots = tmp_path / "snapshots"
    shutil.copytree(example / "recordings" / "after", tmp_path / "small")
    small = Service(Settings(testbed=example / "testbed.yaml", snapshot_dir=snapshots,
                             replay=tmp_path / "small"))
    small.take_snapshot("small")
    big = Service(Settings(testbed=example / "testbed.yaml", snapshot_dir=snapshots,
                           replay=big_recording(example, tmp_path, 3000)))
    taken = big.take_snapshot("big")
    assert taken["devices"]["leaf1"]["records"]["routes"] == 3000 and size(taken) < 1000
    answer = big.check_baseline("small", limit=200)
    assert answer["summary"]["changes"] == 3004 and answer["truncated"] is True
    assert size(answer) < service.MAX_CHARS + 2000 and "pynsv_diff_snapshots" in answer["note"]
    page = big.diff_snapshots("small", "big", limit=50, offset=3000)
    assert (page["count"], page["has_more"], page["next_offset"]) == (4, False, None)


def test_a_long_error_is_cut_short(example, snapshots, login):
    class Wordy(Failing):
        def open(self) -> None:
            raise TransportError("could not connect: " + "x" * 5000)
    svc = Service(Settings(testbed=example / "testbed.yaml", snapshot_dir=snapshots), Wordy)
    detail = svc.get_state("bgp")["devices"]["r1"]["detail"]
    assert len(detail) < service.MAX_DETAIL + 10 and detail.endswith(" ...")


def test_many_devices_are_summarised_with_the_failures_kept(example, tmp_path, login):
    testbed = tmp_path / "testbed.yaml"
    testbed.write_text("devices:\n" + "".join(
        f"  sw{n:03}: {{host: 192.0.2.{n % 250 + 1}, platform: eos}}\n" for n in range(150)))

    def factory(device: Device):
        if device.name in ("sw140", "sw149"):
            return Failing(device)
        return ReplayTransport(example / "recordings" / "after", "leaf1")
    svc = Service(Settings(testbed=testbed), factory)
    answer = svc.get_state("bgp", limit=10)
    assert answer["status"] == "partial" and answer["devices_not_listed"] == 50
    assert list(answer["devices"])[:2] == ["sw140", "sw149"] and len(answer["devices"]) == 100
    assert answer["matched"] == 296 and size(answer) < 20_000
    listed = svc.list_devices(limit=10, offset=145)
    assert [d["name"] for d in listed["devices"]] == [f"sw{n}" for n in range(145, 150)]


def test_the_command_line_and_the_server_give_the_same_answer(example, tmp_path, capsys):
    """Both compare through pynsv.compare, so a pipeline and an MCP client can't disagree."""
    shutil.copy(example / "baseline.json", tmp_path / "baseline.json")
    replay = example / "recordings" / "after"
    server = Service(Settings(testbed=example / "testbed.yaml", replay=replay,
                              snapshot_dir=tmp_path)).check_baseline("baseline")
    assert main(["check", "--testbed", str(example / "testbed.yaml"), "--replay", str(replay),
                 "--baseline", str(tmp_path / "baseline.json"), "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["verdict"] == server["verdict"] == "changed"
    assert report["complete"] is server["complete"] is True
    assert [{k: v for k, v in change.items() if k != "path"} for change in report["changes"]] == (
        server["changes"])
    assert report["ignored_fields"] == server.get("ignored_fields", {})

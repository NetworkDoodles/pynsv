"""Following paths through the MCP tools."""
import json
import shutil
from pathlib import Path

import pytest

from pynsv.mcp import service
from pynsv.mcp.config import Settings
from pynsv.mcp.service import Service


@pytest.fixture
def paths(tmp_path) -> Service:
    for name in ("before", "after"):
        shutil.copy(Path("examples/paths") / f"{name}.json", tmp_path)
    return Service(Settings(testbed=None, snapshot_dir=tmp_path))


def edit(paths: Service, name: str, change) -> None:
    file = Path(str(paths.settings.snapshot_dir)) / f"{name}.json"
    data = json.loads(file.read_text())
    change(data["devices"])
    file.write_text(json.dumps(data))


def lose(device: str):
    def change(devices) -> None:
        devices[device]["features"].pop("routes")
        devices[device]["errors"] = {"routes": "it didn't answer"}
    return change


def test_a_path_that_arrives(paths):
    found = paths.trace_path("before", "leaf1", "10.0.20.5")
    assert (found["status"], found["arrives"], found["ways"]) == ("ok", True, 2)
    assert found["path"].startswith("leaf1 > spine1 or spine2 > leaf2")
    assert [hop["device"] for hop in found["hops"]] == ["leaf1", "spine1", "spine2", "leaf2"]
    assert "routes_not_read" not in found


def test_a_path_that_loops(paths):
    found = paths.trace_path("after", "leaf1", "10.0.20.5")
    assert found["arrives"] is False
    assert "loop" in found["verdict"]


def test_a_device_that_wasnt_read_is_named(paths):
    edit(paths, "before", lose("spine2"))
    found = paths.trace_path("before", "leaf1", "10.0.20.5")
    assert found["arrives"] is None
    assert found["status"] == "partial"
    assert list(found["routes_not_read"]) == ["spine2"]


@pytest.mark.parametrize("asked, code", [
    (("gone", "leaf1", "10.0.20.5"), "unknown_snapshot"),
    (("before", "leaf9", "10.0.20.5"), "unknown_device"),
    (("before", "", "10.0.20.5"), "no_routing_table"),
    (("before", "leaf1", "10.0.20.0/24"), "invalid_destination"),
    (("before", "leaf1", "server"), "invalid_destination"),
    (("before", "leaf1", "10.0.20.5", "RED"), "no_routing_table"),
])
def test_what_is_refused(paths, asked, code):
    found = paths.trace_path(*asked)
    assert (found["status"], found["error"]["code"]) == ("refused", code)


def test_a_long_path_says_what_it_left_out(paths, monkeypatch):
    monkeypatch.setattr(service, "MAX_CHARS", 10)
    found = paths.trace_path("before", "leaf1", "10.0.20.5")
    assert (len(found["hops"]), found["hops_not_listed"]) == (1, 3)


def test_what_a_change_did(paths):
    found = paths.compare_paths("before", "after")
    assert (found["verdict"], found["complete"]) == ("changed", True)
    assert found["summary"] == {"paths": 46, "by_kind": {"lost": 29, "fewer": 17}}
    first = found["changes"][0]
    assert first["kind"] == "lost"
    assert first["example"]["before"] != first["example"]["after"]
    fewer = found["changes"][-1]
    assert (len(fewer["destinations"]), fewer["destinations_count"]) == (service.MAX_NAMED, 17)


def test_a_page_at_a_time(paths):
    found = paths.compare_paths("before", "after", limit=1)
    assert (found["count"], found["next_offset"]) == (1, 1)
    assert paths.compare_paths("before", "after", offset=1)["count"] == 2


def test_the_same_twice(paths):
    found = paths.compare_paths("before", "before")
    assert (found["verdict"], found["complete"], found["changes"]) == ("unchanged", True, [])


def test_nothing_is_called_the_same_that_wasnt_read(paths):
    shutil.copy(Path(str(paths.settings.snapshot_dir)) / "before.json",
                Path(str(paths.settings.snapshot_dir)) / "after.json")
    edit(paths, "after", lose("spine2"))
    found = paths.compare_paths("before", "after")
    assert found["verdict"] != "unchanged"
    assert found["complete"] is False
    assert "spine2" in found["not_compared"]


def test_a_snapshot_without_routes(paths):
    def change(devices) -> None:
        for entry in devices.values():
            entry["features"].pop("routes", None)
    edit(paths, "before", change)
    assert paths.trace_path("before", "leaf1", "10.0.20.5")["error"]["code"] == "no_routes"

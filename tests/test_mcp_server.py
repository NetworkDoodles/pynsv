"""The MCP server, through real client sessions. No network: the devices are recordings."""
import json
import logging
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

import pynsv
from pynsv.collectors import PLATFORMS
from pynsv.inventory import Device
from pynsv.mcp import main
from pynsv.mcp.config import Settings
from pynsv.models import MODELS
from pynsv.redact import MARK, Redactor
from pynsv.replay import ReplayTransport
from pynsv.transport import TransportError

mcp = pytest.importorskip("mcp", reason='needs "pynsv[mcp]"')
server = pytest.importorskip("pynsv.mcp.server")
Client, StdioServerParameters = mcp.Client, mcp.StdioServerParameters

TOOLS = ["pynsv_list_devices", "pynsv_list_features", "pynsv_get_state", "pynsv_take_snapshot",
         "pynsv_list_snapshots", "pynsv_diff_snapshots", "pynsv_check_baseline",
         "pynsv_trace_path", "pynsv_compare_paths", "pynsv_run_checks",
         "pynsv_firewall_flow", "pynsv_firewall_rules", "pynsv_parse_output"]
USERNAME, PASSWORD = "canary-user-7f3a", "canary-pass-9c1e"
GOLDEN = Path("tests/golden")


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def settings(example, tmp_path) -> Settings:
    """The example network after its change, with the baseline taken before it."""
    snapshots = tmp_path / "snapshots"
    snapshots.mkdir()
    shutil.copy(example / "baseline.json", snapshots / "baseline.json")
    return Settings(testbed=example / "testbed.yaml", snapshot_dir=snapshots,
                    replay=example / "recordings" / "after")


@pytest.fixture
async def client(settings):
    async with Client(server.build_server(settings), raise_exceptions=True) as connected:
        yield connected


async def call(client, tool: str, **arguments) -> dict:
    """Call a tool and return its answer, checked to be the same as text and as structure."""
    result = await client.call_tool(tool, arguments)
    assert not result.is_error, result.content
    assert json.loads(result.content[0].text) == result.structured_content
    return result.structured_content


def console_command() -> str:
    script = Path(sys.executable).with_name("pynsv-mcp")
    found = str(script) if script.exists() else shutil.which("pynsv-mcp")
    if not found:
        pytest.skip("pynsv-mcp is not installed in this environment")
    return found


def arguments(settings: Settings) -> list[str]:
    return ["--testbed", str(settings.testbed), "--snapshot-dir", str(settings.snapshot_dir),
            "--replay", str(settings.replay)]


# --- the session

@pytest.mark.anyio
async def test_initialise(client):
    assert client.server_info.name == "pynsv"
    assert client.server_info.version == pynsv.__version__
    assert client.protocol_version
    assert "cannot change a device" in client.instructions


@pytest.mark.anyio
async def test_an_older_client_gets_the_same_server(settings):
    async with Client(server.build_server(settings), mode="legacy") as old:
        assert old.protocol_version < "2026"
        assert [t.name for t in (await old.list_tools()).tools] == TOOLS
        check = await call(old, "pynsv_check_baseline", baseline="baseline")
        assert check["verdict"] == "changed"


@pytest.mark.anyio
async def test_the_tools_are_listed_and_described(client):
    tools = (await client.list_tools()).tools
    assert [t.name for t in tools] == TOOLS
    for tool in tools:
        assert tool.title and len(tool.description) > 80 and "\n " not in tool.description
        assert tool.output_schema["type"] == "object"
        for name, schema in tool.input_schema["properties"].items():
            assert schema.get("description"), f"{tool.name}.{name} is not described"
            # The testbed and the snapshot directory are the server's, not the caller's.
            assert not {"path", "file", "dir", "directory", "testbed"} & set(name.split("_"))
    by_name = {t.name: t for t in tools}
    assert by_name["pynsv_get_state"].input_schema["required"] == ["feature"]
    assert by_name["pynsv_get_state"].input_schema["properties"]["feature"]["enum"] == [
        "interfaces", "bgp", "ospf", "ospfv3", "routes", "lldp",
        "vlans", "port_channels", "spanning_tree", "arp",
        "gateways", "isis", "vxlan", "health", "failover", "vpn"]
    assert by_name["pynsv_parse_output"].input_schema["properties"]["platform"]["enum"] == [
        "iosxe", "nxos", "eos", "junos", "iosxr", "asa"]
    # A verdict of changed doesn't mean everything was compared: the description says so.
    assert "complete is false" in by_name["pynsv_check_baseline"].description


@pytest.mark.anyio
async def test_the_list_of_tools_stays_short(client):
    # A client pays for this text in every session, and some have a limit: NetClaw's is 5,000
    # tokens for one server, at 3.4 characters a token. Older releases of the SDK give every
    # argument a title as well, which takes 500 of them.
    def untitled(schema):
        if isinstance(schema, dict):
            return {k: untitled(v) for k, v in schema.items()
                    if k != "title" or not isinstance(v, str)}
        return [untitled(v) for v in schema] if isinstance(schema, list) else schema

    size = sum(len(json.dumps({"name": t.name, "description": t.description,
                               "inputSchema": untitled(t.input_schema)}))
               for t in (await client.list_tools()).tools)
    assert size / 3.4 < 4500


@pytest.mark.anyio
async def test_the_descriptions_name_every_platform_and_table(client):
    said = client.instructions + json.dumps(
        [t.model_dump(mode="json") for t in (await client.list_tools()).tools])
    for name in (*MODELS, *PLATFORMS):
        assert name in said, name
    for tool in TOOLS:
        assert tool in client.instructions or tool in (
            "pynsv_list_snapshots",), f"the instructions don't say when to use {tool}"


@pytest.mark.anyio
async def test_only_taking_a_snapshot_writes_anything(client):
    hints = {t.name: t.annotations for t in (await client.list_tools()).tools}
    assert [name for name, hint in hints.items() if not hint.read_only_hint] == [
        "pynsv_take_snapshot"]
    assert hints["pynsv_take_snapshot"].destructive_hint is False
    assert [name for name, hint in hints.items() if hint.open_world_hint] == [
        "pynsv_get_state", "pynsv_take_snapshot", "pynsv_check_baseline", "pynsv_run_checks"]


@pytest.mark.anyio
async def test_the_change_check_from_start_to_finish(example, tmp_path):
    """Every tool, in the order an agent would use them around a change."""
    network = tmp_path / "network"
    shutil.copytree(example / "recordings" / "before", network)
    built = server.build_server(Settings(testbed=example / "testbed.yaml", replay=network,
                                         snapshot_dir=tmp_path / "snapshots"))
    async with Client(built, raise_exceptions=True) as client:
        devices = await call(client, "pynsv_list_devices")
        assert [d["name"] for d in devices["devices"]] == ["leaf1", "r1"]
        described = await call(client, "pynsv_list_features", feature="bgp")
        assert described["features"]["bgp"]["filters"] == ["vrf", "neighbor", "state"]

        taken = await call(client, "pynsv_take_snapshot", name="before-change")
        assert taken["saved"] is True and taken["devices"]["r1"]["records"]["routes"] == 7
        steady = await call(client, "pynsv_check_baseline", baseline="before-change")
        assert (steady["verdict"], steady["complete"]) == ("unchanged", True)

        shutil.rmtree(network)      # the change: a link on leaf1 goes down
        shutil.copytree(example / "recordings" / "after", network)

        check = await call(client, "pynsv_check_baseline", baseline="before-change")
        assert (check["verdict"], check["complete"]) == ("changed", True)
        assert check["summary"] == {"changes": 5, "by_device": {"leaf1": 4, "r1": 1},
                                    "by_feature": {"interfaces": 3, "bgp": 2},
                                    "by_kind": {"changed": 3, "rose": 2}}
        down = await call(client, "pynsv_get_state", feature="interfaces",
                          devices=["leaf1"], state="down")
        assert [r["name"] for r in down["records"]] == ["Ethernet1", "Ethernet2"]
        sessions = await call(client, "pynsv_get_state", feature="bgp",
                              snapshot="before-change", devices="leaf1", neighbor="10.0.12.2")
        assert sessions["records"][0]["state"] == "established"

        await call(client, "pynsv_take_snapshot", name="after-change")
        saved = await call(client, "pynsv_list_snapshots")
        assert sorted(s["name"] for s in saved["snapshots"]) == ["after-change", "before-change"]
        diff = await call(client, "pynsv_diff_snapshots", before="before-change",
                          after="after-change")
        assert diff["changes"] == check["changes"]

        pasted = (GOLDEN / "nxos/bgp/basic/input.txt").read_text()
        parsed = await call(client, "pynsv_parse_output", platform="nxos", feature="bgp",
                            output=pasted)
        assert parsed["status"] == "ok" and parsed["total"] >= 1


# --- what is refused, and how

@pytest.mark.anyio
@pytest.mark.parametrize("tool, arguments, code", [
    ("pynsv_get_state", {"feature": "bgp", "devices": ["spine9"]}, "unknown_device"),
    ("pynsv_take_snapshot", {"name": "x", "devices": "spine9"}, "unknown_device"),
    ("pynsv_check_baseline", {"baseline": "baseline", "devices": ["spine9"]}, "unknown_device"),
    ("pynsv_get_state", {"feature": "eigrp"}, "unknown_feature"),
    ("pynsv_take_snapshot", {"name": "x", "features": ["bgp", "eigrp"]}, "unknown_feature"),
    ("pynsv_list_features", {"feature": "eigrp"}, "unknown_feature"),
    ("pynsv_parse_output", {"platform": "ios", "feature": "bgp", "output": "x"},
     "unknown_platform"),
    ("pynsv_check_baseline", {"baseline": "tuesday"}, "unknown_snapshot"),
    ("pynsv_diff_snapshots", {"before": "baseline", "after": "tuesday"}, "unknown_snapshot"),
    ("pynsv_get_state", {"feature": "bgp", "snapshot": "tuesday"}, "unknown_snapshot"),
    ("pynsv_take_snapshot", {"name": "../outside"}, "invalid_snapshot_name"),
    ("pynsv_take_snapshot", {"name": "/tmp/outside"}, "invalid_snapshot_name"),
    ("pynsv_check_baseline", {"baseline": "../../etc/passwd"}, "invalid_snapshot_name"),
    ("pynsv_diff_snapshots", {"before": "baseline", "after": "..\\outside"},
     "invalid_snapshot_name"),
    ("pynsv_get_state", {"feature": "bgp", "snapshot": "sub/dir"}, "invalid_snapshot_name"),
    ("pynsv_take_snapshot", {"name": "baseline"}, "snapshot_exists"),
    ("pynsv_get_state", {"feature": "lldp", "vrf": "default"}, "filter_not_applicable"),
])
async def test_a_request_that_cannot_be_met_is_refused_with_a_reason(client, settings, tool,
                                                                     arguments, code):
    answer = await call(client, tool, **arguments)
    assert answer["status"] == "refused" and answer["error"]["code"] == code
    assert answer["error"]["message"]
    assert sorted(p.name for p in settings.snapshot_dir.iterdir()) == ["baseline.json"]
    assert not (settings.snapshot_dir.parent / "outside.json").exists()


@pytest.mark.anyio
async def test_a_refusal_says_what_would_work(client):
    answer = await call(client, "pynsv_get_state", feature="bgp", devices=["spine9"])
    assert answer["error"] == {"code": "unknown_device",
                               "message": "no device named spine9 in the testbed",
                               "hint": "devices: leaf1, r1"}


@pytest.mark.anyio
async def test_a_malformed_call_is_an_error_the_caller_can_read(settings):
    async with Client(server.build_server(settings)) as client:
        missing = await client.call_tool("pynsv_get_state", {})
        assert missing.is_error and "feature" in missing.content[0].text
        wrong = await client.call_tool("pynsv_get_state", {"feature": "bgp", "limit": "many"})
        assert wrong.is_error and "limit" in wrong.content[0].text
        lenient = await call(client, "pynsv_get_state", feature="bgp", limit="1",
                             devices="leaf1, r1")
        assert lenient["count"] == 1 and sorted(lenient["devices"]) == ["leaf1", "r1"]


# --- resources

@pytest.mark.anyio
async def test_the_model_schemas_are_resources(client):
    listed = (await client.list_resources()).resources
    assert [str(r.uri) for r in listed] == [
        f"pynsv://schema/{f}" for f in MODELS]
    assert all(r.mime_type == "application/schema+json" and r.description for r in listed)
    body = (await client.read_resource("pynsv://schema/routes")).contents[0]
    schema = json.loads(body.text)
    assert schema["title"] == "Routes" and "NextHop" in schema["$defs"]


# --- failures and size, as a client sees them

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


@pytest.mark.anyio
async def test_an_unreachable_device_is_reported_and_no_login_gets_out(example, settings,
                                                                       monkeypatch):
    monkeypatch.setenv("PYNSV_USERNAME", USERNAME)
    monkeypatch.setenv("PYNSV_PASSWORD", PASSWORD)

    def factory(device: Device):
        if device.name == "r1":
            return Failing(device)
        return ReplayTransport(example / "recordings" / "after", device.name)
    live = Settings(testbed=settings.testbed, snapshot_dir=settings.snapshot_dir)
    said = []
    async with Client(server.build_server(live, factory), raise_exceptions=True) as client:
        for tool, args in (("pynsv_list_devices", {}),
                           ("pynsv_get_state", {"feature": "bgp"}),
                           ("pynsv_take_snapshot", {"name": "with-failure"}),
                           ("pynsv_check_baseline", {"baseline": "baseline"}),
                           ("pynsv_get_state", {"feature": "lldp", "snapshot": "with-failure"}),
                           ("pynsv_diff_snapshots", {"before": "baseline",
                                                     "after": "with-failure"})):
            result = await client.call_tool(tool, args)
            assert not result.is_error
            said.append(result.model_dump_json())
        state = json.loads(said[1])["structured_content"]
    assert state["status"] == "partial"
    assert state["devices"]["r1"]["status"] == "unreachable"
    assert state["devices"]["r1"]["detail"].endswith(f"for {MARK}:{MARK}@192.0.2.41")
    assert {r["device"] for r in state["records"]} == {"leaf1"}
    everything = "".join(said) + (settings.snapshot_dir / "with-failure.json").read_text()
    assert USERNAME not in everything and PASSWORD not in everything


@pytest.mark.anyio
async def test_a_routing_table_of_thousands_stays_readable(example, tmp_path):
    network = tmp_path / "network"
    shutil.copytree(example / "recordings" / "after", network)
    table = {f"10.{n // 256}.{n % 256}.0/24": {
        "routeType": "eBGP", "preference": 200, "metric": 0,
        "vias": [{"nexthopAddr": "10.0.12.2", "interface": "Ethernet1"}]} for n in range(4000)}
    (network / "leaf1" / "show_ip_route_vrf_all_json.txt").write_text(
        json.dumps({"vrfs": {"default": {"routes": table}}}))
    built = server.build_server(Settings(testbed=example / "testbed.yaml", replay=network))
    async with Client(built, raise_exceptions=True) as client:
        default = await client.call_tool("pynsv_get_state", {"feature": "routes"})
        most = await client.call_tool("pynsv_get_state", {"feature": "routes", "limit": 200})
    answer = default.structured_content
    assert answer["devices"]["leaf1"]["total"] == 4000 and answer["count"] == 25
    assert answer["has_more"] is True and len(default.content[0].text) < 6000
    assert most.structured_content["truncated"] is True
    assert len(most.content[0].text) < 22_000


# --- the installed command, over standard input and output

@pytest.mark.anyio
async def test_the_console_command_serves_a_client_over_stdio(settings):
    launch = StdioServerParameters(command=console_command(), args=arguments(settings))
    async with Client(launch) as client:
        assert client.server_info.name == "pynsv"
        assert [t.name for t in (await client.list_tools()).tools] == TOOLS
        check = await call(client, "pynsv_check_baseline", baseline="baseline")
        assert check["verdict"] == "changed" and check["summary"]["changes"] == 5
        refused = await call(client, "pynsv_take_snapshot", name="../outside")
        assert refused["error"]["code"] == "invalid_snapshot_name"
        taken = await call(client, "pynsv_take_snapshot", name="after-change")
        assert taken["saved"] is True
    assert sorted(p.name for p in settings.snapshot_dir.iterdir()) == [
        "after-change.json", "baseline.json"]


def test_the_console_command_answers_plain_json_rpc_from_a_2024_client(settings):
    """One JSON object per line, and the oldest handshake still in use."""
    process = subprocess.Popen([console_command(), *arguments(settings)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    watchdog = threading.Timer(60, process.kill)
    watchdog.start()

    def send(message: dict) -> None:
        assert process.stdin is not None
        process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        process.stdin.flush()

    def ask(number: int, method: str, params: dict) -> dict:
        send({"id": number, "method": method, "params": params})
        assert process.stdout is not None
        for line in process.stdout:
            reply = json.loads(line)        # anything on stdout that isn't JSON fails here
            if reply.get("id") == number:
                assert "error" not in reply, reply
                return reply["result"]
        raise AssertionError(f"the server closed before answering {method}")

    try:
        hello = ask(1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                      "clientInfo": {"name": "test", "version": "0"}})
        assert hello["protocolVersion"] == "2024-11-05"
        assert hello["serverInfo"]["name"] == "pynsv"
        send({"method": "notifications/initialized"})
        assert [t["name"] for t in ask(2, "tools/list", {})["tools"]] == TOOLS
        result = ask(3, "tools/call", {"name": "pynsv_check_baseline",
                                       "arguments": {"baseline": "baseline"}})
        assert result.get("isError") is not True
        assert json.loads(result["content"][0]["text"])["summary"]["changes"] == 5
        assert result["structuredContent"]["verdict"] == "changed"
        refused = ask(4, "tools/call", {"name": "pynsv_get_state",
                                        "arguments": {"feature": "bgp", "devices": ["spine9"]}})
        assert refused.get("isError") is not True
        assert refused["structuredContent"]["error"]["code"] == "unknown_device"
    finally:
        watchdog.cancel()
        assert process.stdin is not None
        process.stdin.close()
        process.wait(timeout=20)
    assert process.returncode == 0


def test_the_console_command_explains_itself():
    shown = subprocess.run([console_command(), "--help"], capture_output=True, text=True,
                           timeout=60)
    assert shown.returncode == 0
    for word in ("--testbed", "--snapshot-dir", "--replay", "PYNSV_SNAPSHOT_DIR"):
        assert word in shown.stdout
    version = subprocess.run([sys.executable, "-m", "pynsv.mcp", "--version"],
                             capture_output=True, text=True, timeout=60)
    assert version.stdout.strip() == pynsv.__version__


def test_without_the_sdk_the_command_says_what_to_install(monkeypatch, capsys):
    for name in ("mcp", "mcp.server", "mcp.types"):     # as if it had never been installed
        monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.delitem(sys.modules, "pynsv.mcp.server")
    assert main([]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and 'pip install "pynsv[mcp]"' in captured.err


def test_the_log_goes_to_standard_error_with_logins_removed(capsys):
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    try:
        server.configure_logging("WARNING", Redactor({"PYNSV_PASSWORD": PASSWORD}))
        try:
            raise RuntimeError(f"rejected {PASSWORD}")
        except RuntimeError:
            logging.getLogger("some.ssh.library").exception("login as %s failed", PASSWORD)
        logging.getLogger("pynsv.mcp").info("below the level, so not written")
    finally:
        root.handlers[:], root.level = handlers, level
    captured = capsys.readouterr()
    assert captured.out == ""
    assert PASSWORD not in captured.err and captured.err.count(MARK) >= 2
    assert "login as" in captured.err and "RuntimeError" in captured.err
    assert "below the level" not in captured.err

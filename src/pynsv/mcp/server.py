"""The MCP server: pyNSV's operations as tools and its model schemas as resources.

Built on the official MCP Python SDK. The tools are thin: each one takes its
arguments, calls ``Service`` and returns the answer it gets, as an object and
as text. What a caller did wrong comes back in that answer (``status: refused``)
with a hint, so the next call can be the right one. Only a broken call or a bug
is an MCP error.
"""
from __future__ import annotations

import json
import logging
import sys
from collections.abc import Callable
from typing import Annotated, Any, TypeVar

from mcp.server import MCPServer
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import Field

from .. import __version__
from ..collectors import PLATFORMS
from ..models import MODELS, MORE_FEATURES
from ..redact import RedactingFormatter, Redactor
from ..transport import TransportFactory
from .config import Settings
from .service import DEFAULT_LIMIT, MAX_LIMIT, Service

INSTRUCTIONS = """\
pyNSV reads the operational state of network devices (Cisco IOS-XE, Cisco NX-OS, \
Cisco IOS-XR, Cisco ASA, Arista EOS, Juniper Junos) and returns it in one form whatever the \
vendor. It only sends show commands and cannot change a device.

It reads interfaces, bgp, ospf, ospfv3, routes and lldp. When asked for by name it also \
reads vlans, port_channels, spanning_tree, arp, gateways (HSRP and VRRP), isis, \
vxlan, health, failover and vpn (site-to-site), where the platform has them: \
pynsv_list_features says which do.

- To look at the network now: pynsv_list_devices, then pynsv_get_state.
- To check a change: pynsv_take_snapshot before it, pynsv_check_baseline after it.
- To compare two saved snapshots: pynsv_diff_snapshots.
- To see which way packets go: pynsv_trace_path. To see what a change did to that: \
pynsv_compare_paths. Both go by saved snapshots.
- To see whether what the operator wrote down still holds: pynsv_run_checks.
- To ask what an ASA or FTD does with a connection: pynsv_firewall_flow. To find rules that \
do nothing, or what a change of rules does: pynsv_firewall_rules. Both go by saved configs.
- To read output somebody pasted: pynsv_parse_output.

Every result has a "status": ok, partial, failed or refused. "refused" means the \
request was not acceptable, and "error" says what to change. A device or feature \
that could not be read is listed with the reason. Report it as not read, never as \
having no neighbours, routes or interfaces.
"""

_F = TypeVar("_F", bound=Callable[..., Any])

# What a tool does to the world, for clients that decide what needs approval.
_LOCAL = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=False)
_READS_DEVICES = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=True)
_SAVES_A_FILE = ToolAnnotations(read_only_hint=False, destructive_hint=False,
                                idempotent_hint=False, open_world_hint=True)


def _listed(values: tuple[str, ...]) -> dict[str, Any]:
    """Advertise the allowed values without making the SDK reject the others.

    A wrong value then reaches the tool, which answers with the list of right ones.
    """
    return {"enum": list(values)}


# What every tool returns: any JSON object, as structured content and as text.
Answer = Annotated[CallToolResult, dict[str, Any]]

Devices = Annotated[list[str] | str | None, Field(
    description="Device names, as pynsv_list_devices gives them. Leave out for every device.")]
Feature = Annotated[str, Field(
    description="What to read.", json_schema_extra=_listed(tuple(MODELS)))]
Features = Annotated[list[str] | str | None, Field(
    description="Any of: " + ", ".join(MODELS) + ". Leave out for all but the last "
                f"{len(MORE_FEATURES)}.")]
Platform = Annotated[str, Field(
    description="The device's operating system.", json_schema_extra=_listed(PLATFORMS))]
Limit = Annotated[int, Field(
    description=f"The most rows to return, 0 to {MAX_LIMIT}. 0 returns the summary only.",
    json_schema_extra={"minimum": 0, "maximum": MAX_LIMIT})]
Offset = Annotated[int, Field(
    description="Rows to skip. For the next page, pass next_offset from the last answer.",
    json_schema_extra={"minimum": 0})]
Volatile = Annotated[bool, Field(
    description="Also list what a change check leaves out: an error counter that fell, and "
                "a BGP session that is down going from one down state to another. An error "
                "counter that went up is always listed. Leave false for a change check.")]


def _about(fn: Callable[..., Any]) -> str:
    """A tool's docstring as its description: paragraphs kept, the line wrapping undone."""
    return "\n\n".join(" ".join(part.split()) for part in (fn.__doc__ or "").split("\n\n"))


def _answer(answer: dict[str, Any]) -> CallToolResult:
    """An answer for both kinds of client: the object itself, and the same thing as text.

    The text is written here, compactly, so its size doesn't depend on how a given
    SDK release chooses to print JSON.
    """
    text = json.dumps(answer, separators=(",", ":"), ensure_ascii=False)
    return CallToolResult(content=[TextContent(type="text", text=text)],
                          structured_content=answer)


def configure_logging(level: str, redactor: Redactor) -> None:
    """Log to standard error, with login values removed. Standard output is the protocol."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(RedactingFormatter(
        redactor, "%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)


def build_server(settings: Settings, factory: TransportFactory | None = None,
                 redactor: Redactor | None = None) -> MCPServer:
    """The server for these settings. ``factory`` replaces how devices are reached, for tests."""
    does = Service(settings, factory, redactor)
    mcp = MCPServer(
        "pynsv",
        title="pyNSV network state",
        instructions=INSTRUCTIONS,
        website_url="https://pynsv.readthedocs.io/",
        version=__version__,
        # Only what main() didn't already set up: the SDK leaves a configured root logger alone.
        log_level=settings.log_level,  # type: ignore[arg-type]
    )

    def tool(name: str, title: str, annotations: ToolAnnotations) -> Callable[[_F], _F]:
        def register(fn: _F) -> _F:
            return mcp.tool(name=name, title=title, description=_about(fn),
                            annotations=annotations)(fn)
        return register

    @tool("pynsv_list_devices", "List devices", _LOCAL)
    def list_devices(
        platform: Annotated[str | None, Field(
            description="Only devices running this operating system.",
            json_schema_extra=_listed(PLATFORMS))] = None,
        limit: Limit = 100,
        offset: Offset = 0,
    ) -> Answer:
        """List the network devices this server can read: name, platform, management address
        and port, and whether a login is available for each. Start here: the other tools take
        these device names."""
        return _answer(does.list_devices(platform, limit, offset))

    @tool("pynsv_list_features", "Describe features", _LOCAL)
    def list_features(
        feature: Annotated[str | None, Field(
            description="Describe only this feature.",
            json_schema_extra=_listed(tuple(MODELS)))] = None,
        platform: Annotated[str | None, Field(
            description="Show the commands for this operating system only.",
            json_schema_extra=_listed(PLATFORMS))] = None,
    ) -> Answer:
        """Describe what can be read: each feature, the fields of its records, the filters
        pynsv_get_state takes for it, and the show commands sent on each platform (the main
        command first). Touches no device."""
        return _answer(does.list_features(feature, platform))

    @tool("pynsv_get_state", "Read network state", _READS_DEVICES)
    def get_state(
        feature: Feature,
        devices: Devices = None,
        snapshot: Annotated[str | None, Field(
            description="Read from this saved snapshot instead of from the devices.")] = None,
        vrf: Annotated[str | None, Field(
            description="Only this VRF, for example default. For bgp, ospf, ospfv3, "
                        "routes, arp and isis.")] = None,
        prefix: Annotated[str | None, Field(
            description="Routes only. With a mask (10.1.0.0/16): that prefix and every route "
                        "inside it. A bare address (10.1.2.3): the route each device would "
                        "use to reach it.")] = None,
        protocol: Annotated[str | None, Field(
            description="Routes only: how the route was learned, for example bgp, ospf, "
                        "static or connected.")] = None,
        neighbor: Annotated[str | None, Field(
            description="Only this neighbour. For bgp, ospf and ospfv3: an address or router "
                        "ID. For lldp: a system name, chassis ID or management "
                        "address. For arp: an address. For isis: its name.")] = None,
        interface: Annotated[str | None, Field(
            description="Only this interface, for example Ethernet1 or Gi0/1. For routes, "
                        "those whose next hop leaves by it.")] = None,
        state: Annotated[str | None, Field(
            description="Only records in this state. interfaces: up, down or admin_down. "
                        "bgp: established, idle, active and so on. ospf and ospfv3: full, "
                        "2way, init and so on. spanning_tree: forwarding, "
                        "blocking and so on. gateways: active, standby, listen or "
                        "down. isis: up, init or down. health: ok, "
                        "warning, critical or unknown.")] = None,
        limit: Limit = DEFAULT_LIMIT,
        offset: Offset = 0,
    ) -> Answer:
        """Read one feature from the devices and return it in the same form for every vendor.
        Reads live with show commands, unless snapshot names a saved one.

        Returns, per device, how many records there are and a breakdown (BGP sessions by
        state, routes by protocol), then one page of records. Filter before raising limit:
        a routing table can hold thousands of routes. A device that could not be read is
        listed under devices with a status other than ok and has nothing in records."""
        return _answer(does.get_state(feature, devices, snapshot, vrf, prefix, protocol,
                                         neighbor, interface, state, limit, offset))

    @tool("pynsv_take_snapshot", "Save a snapshot", _SAVES_A_FILE)
    def take_snapshot(
        name: Annotated[str, Field(
            description="A name for the snapshot: up to 64 letters, digits, dots, dashes and "
                        "underscores, for example before-change-1234. Must not exist yet.")],
        devices: Devices = None,
        features: Features = None,
    ) -> Answer:
        """Read the state of the devices and save it under a name, to compare against later.
        Take one before a change. Devices are only sent show commands. The snapshot is the
        one thing written, and an existing snapshot is never replaced.

        Returns, per device, how many records were read for each feature and what could not
        be read."""
        return _answer(does.take_snapshot(name, devices, features))

    @tool("pynsv_list_snapshots", "List snapshots", _LOCAL)
    def list_snapshots(limit: Limit = 100, offset: Offset = 0) -> Answer:
        """List the saved snapshots, newest first: the name, when it was taken, how many
        devices it holds, which features, and how many reads failed."""
        return _answer(does.list_snapshots(limit, offset))

    @tool("pynsv_diff_snapshots", "Compare two snapshots", _LOCAL)
    def diff_snapshots(
        before: Annotated[str, Field(description="The earlier snapshot's name.")],
        after: Annotated[str, Field(description="The later snapshot's name.")],
        devices: Devices = None,
        features: Features = None,
        include_volatile: Volatile = False,
        limit: Limit = DEFAULT_LIMIT,
        offset: Offset = 0,
    ) -> Answer:
        """Compare two saved snapshots: what was added, removed or changed, per device and
        feature, with the value before and after. Touches no device. An interface error
        counter that went up is listed with kind rose.

        verdict is unchanged only if everything was compared and nothing differs. Anything
        read on one side only is listed under not_compared and is never shown as a change."""
        return _answer(does.diff_snapshots(before, after, devices, features,
                                              include_volatile, limit, offset))

    @tool("pynsv_check_baseline", "Check against a baseline", _READS_DEVICES)
    def check_baseline(
        baseline: Annotated[str, Field(
            description="The snapshot to compare against, as pynsv_list_snapshots names it.")],
        devices: Devices = None,
        features: Features = None,
        include_volatile: Volatile = False,
        limit: Limit = DEFAULT_LIMIT,
    ) -> Answer:
        """Read the devices now and compare them with a saved snapshot, in one call. This is
        the check to run after a change. It reads the devices and features the baseline holds
        unless narrowed, and saves nothing.

        verdict is unchanged (everything compared, nothing differs), changed (see changes),
        or incomplete (nothing differs in what was read, but something could not be read).
        complete is false when something could not be compared, whatever the verdict:
        not_compared says what and why. A feature a device has never supported is listed
        there too, but doesn't count.

        An interface error counter that went up is always in changes, with kind rose.
        ignored_fields names what differed and was left out."""
        return _answer(does.check_baseline(baseline, devices, features, include_volatile, limit))

    @tool("pynsv_trace_path", "Follow a path", _LOCAL)
    def trace_path(
        snapshot: Annotated[str, Field(
            description="The saved snapshot to go by, as pynsv_list_snapshots names it.")],
        device: Annotated[str, Field(description="The device the packet starts from.")],
        destination: Annotated[str, Field(
            description="The address it goes to, for example 10.0.20.5.")],
        vrf: Annotated[str | None, Field(
            description="The VRF it starts in. Leave out for the default one.")] = None,
    ) -> Answer:
        """Follow a packet from a device to an address, by the routing tables in a saved
        snapshot. Touches no device. Take the snapshot of every device first: a path ends
        where a device wasn't read.

        verdict says how it ends and path gives the way in one line. hops has the route each
        device uses and every equal-cost next hop. arrives is true, false, or null if it
        can't be told. Access lists and firewall rules are not looked at, so a packet can be
        dropped on a path that arrives."""
        return _answer(does.trace_path(snapshot, device, destination, vrf))

    @tool("pynsv_compare_paths", "Compare the paths", _LOCAL)
    def compare_paths(
        before: Annotated[str, Field(description="The earlier snapshot's name.")],
        after: Annotated[str, Field(description="The later snapshot's name.")],
        limit: Limit = DEFAULT_LIMIT,
        offset: Offset = 0,
    ) -> Answer:
        """Say what a change did to where packets go: every destination from every device, in
        two saved snapshots. Touches no device. Use it when routes or next hops changed, to
        see what that means for traffic.

        changes has one entry for each thing that happened, what was lost first, with the
        devices and destinations it concerns and one path before and after. verdict is
        unchanged only if every path could be compared and is the same."""
        return _answer(does.compare_paths(before, after, limit, offset))

    @tool("pynsv_run_checks", "Run the operator's checks", _READS_DEVICES)
    def run_checks(
        snapshot: Annotated[str | None, Field(
            description="Check this saved snapshot instead of the devices.")] = None,
        baseline: Annotated[str | None, Field(
            description="An older snapshot. It says which addresses a device had that doesn't "
                        "answer, so a path to it can still be followed.")] = None,
        limit: Limit = DEFAULT_LIMIT,
        offset: Offset = 0,
    ) -> Answer:
        """Make the checks the operator wrote down: what must be true of the state, of where
        packets go, of what a firewall allows, and Arista's own tests (ANTA). Reads the devices
        with show commands and saves nothing.

        verdict is passed, failed or incomplete. results has the failed ones first, each with
        the reason. not_checked means that what a check needs wasn't read: never report it as
        passed. ANTA's tests need the devices, so in a snapshot they are not_checked."""
        return _answer(does.run_checks(snapshot, baseline, limit, offset))

    @tool("pynsv_firewall_flow", "Ask about a connection", _LOCAL)
    def firewall_flow(
        config: Annotated[str, Field(
            description="The saved config, as pynsv_firewall_rules lists it.")],
        source: Annotated[str, Field(description="The address it comes from.")],
        destination: Annotated[str, Field(
            description="The address it goes to, as the sender sees it: before NAT.")],
        service: Annotated[str, Field(description="For example tcp/443, udp/53 or icmp.")],
        interface: Annotated[str | None, Field(
            description="The interface it arrives on, if the answer depends on it.")] = None,
        source_port: Annotated[int | None, Field(
            description="The port it comes from, if the answer depends on it.")] = None,
    ) -> Answer:
        """Say what an ASA or FTD does with a new connection, by its saved config: routing, NAT
        and access rules. Touches no device.

        verdict is allowed, blocked or unsure, with the rule that decides. depends_on says what
        would settle an unsure one. On an FTD, Snort can still block what the rules pass on."""
        return _answer(does.firewall_flow(config, source, destination, service,
                                             interface, source_port))

    @tool("pynsv_firewall_rules", "Look through firewall rules", _LOCAL)
    def firewall_rules(
        config: Annotated[str | None, Field(
            description="The saved config to look at. Leave out to list the ones there "
                        "are.")] = None,
        compare_with: Annotated[str | None, Field(
            description="A newer config: say what the change from config to this one "
                        "does.")] = None,
        limit: Limit = DEFAULT_LIMIT,
        offset: Offset = 0,
    ) -> Answer:
        """Find the rules of an ASA or FTD that do nothing, or with compare_with, the
        connections a change of rules lets through or blocks. Goes by saved configs and
        touches no device.

        why is never_matches (something else happens than the rule says), not_needed, or
        up_to_snort. A change with certain false hangs on what depends_on names."""
        return _answer(does.firewall_rules(config, compare_with, limit, offset))

    @tool("pynsv_parse_output", "Parse pasted output", _LOCAL)
    def parse_output(
        platform: Platform,
        feature: Feature,
        output: Annotated[str, Field(
            description="What the device printed, as it printed it.")],
        context: Annotated[str | None, Field(
            description="For the features that need more commands: their outputs, one after "
                        "another. The answer names the commands, in that order, under "
                        "expects.context_commands.")] = None,
        limit: Limit = DEFAULT_LIMIT,
        offset: Offset = 0,
    ) -> Answer:
        """Turn show command output that somebody pasted into the same records
        pynsv_get_state returns. Works offline: no device and no testbed. The output must be
        from the main command for that platform and feature, which pynsv_list_features gives
        and the answer repeats under expects."""
        return _answer(does.parse_output(platform, feature, output, context, limit, offset))

    def add_schema(feature: str) -> None:
        @mcp.resource(f"pynsv://schema/{feature}", name=f"{feature}-schema",
                      title=f"JSON Schema of {feature}",
                      description=f"The model pyNSV returns for {feature}, as JSON Schema.",
                      mime_type="application/schema+json")
        def schema() -> str:
            return json.dumps(MODELS[feature].model_json_schema(), indent=2)

    for feature in MODELS:
        add_schema(feature)
    return mcp

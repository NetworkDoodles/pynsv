"""Command line: check devices against a baseline or a list of checks, learn a snapshot, diff
two, parse output, and see what a firewall's config does."""
from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__, checks, collectors, gui, report, servicenow, sources, vault, wizard
from .checks import Checked
from .collectors import ParseError
from .compare import Comparison, Side, compare, held
from .inventory import InventoryError, Testbed, load_testbed
from .models import FEATURES, MODELS, MORE_FEATURES
from .pytest_plugin import make_factory
from .report.per_device import per_device
from .snapshot import Snapshot, learn

# What a pipeline goes by. Incomplete is its own code: nothing is wrong that we know of,
# and there is something we don't know.
EXIT = {"unchanged": 0, "passed": 0, "changed": 1, "failed": 1, "incomplete": 2}


def _workers(value: str) -> int:
    if not value.isdigit() or int(value) < 1:
        raise argparse.ArgumentTypeError(f"'{value}' is not a number of devices")
    return int(value)


def _report_file(value: str) -> str:
    try:
        report.format_of(value)     # before any device is read, not after
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None
    return value


def _reading(p: argparse.ArgumentParser, known_hosts: str, instead: str = "",
             needed: bool = True) -> None:
    """The options of every command that reads devices, or a snapshot instead."""
    source = p.add_mutually_exclusive_group(required=needed)
    source.add_argument("--testbed", metavar="FILE", help="the devices (YAML or CSV)")
    if instead:
        source.add_argument("--snapshot", metavar="FILE", help=instead)
    p.add_argument("--workers", type=_workers, default=10, metavar="N",
                   help="how many devices to read at once (default 10)")
    p.add_argument("--replay", metavar="DIR", help="answer from recordings; no network")
    p.add_argument("--record", metavar="DIR", help="save what devices say")
    p.add_argument("--known-hosts", metavar="FILE", help=known_hosts)


def _reporting(p: argparse.ArgumentParser) -> None:
    """The options of every command that compares."""
    p.add_argument("--include-volatile", action="store_true",
                   help="also list an error counter that fell, and a BGP session moving between "
                        "its down states")
    p.add_argument("--report", action="append", default=[], type=_report_file, metavar="FILE",
                   help="also write a report; the name says which kind: .xml (JUnit, for a CI "
                        "system), .md, .html, .json or .txt. Repeatable")
    p.add_argument("--format", choices=report.FORMATS, default="text",
                   help="what to print (default text)")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pynsv", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("learn", help="read the state of every device into a snapshot file")
    _reading(p, known_hosts="keep the devices' SSH keys in this file, for pynsv check to go by, "
                            "and not in ~/.ssh/known_hosts")
    p.add_argument("--features", default=",".join(FEATURES), help="comma-separated")
    p.add_argument("--also", default="", metavar="FEATURES",
                   help="more to read than the usual features: " + ", ".join(MORE_FEATURES))
    p.add_argument("--genie", action="append", default=[], metavar="COMMAND",
                   help='also run this show command and keep Genie\'s parse of it; repeatable')
    p.add_argument("-o", "--output", required=True, metavar="FILE", help="the snapshot to write")

    p = sub.add_parser("diff", help="compare two snapshots", description=(
        "Compare two snapshots. Exit 0: nothing changed. 1: something did. 2: not everything "
        "could be compared."))
    p.add_argument("before")
    p.add_argument("after")
    _reporting(p)

    p = sub.add_parser(
        "check", help="read the devices now, and hold them against a baseline, a list of "
                      "checks or both", description=(
            "Read the devices and compare them with a baseline, make the checks in a file, or "
            "both. Exit 0: nothing changed and every check passed. 1: something changed, or a "
            "check failed. 2: not everything could be read."))
    p.add_argument("--baseline", metavar="FILE", help="a snapshot from pynsv learn")
    p.add_argument("--checks", action="extend", nargs="+", default=[], metavar="FILE",
                   help="what must be true, in YAML: files, or a folder of them")
    _reading(p, known_hosts="log in only to a device whose SSH key is in this file",
             instead="look at a snapshot, and at no device", needed=False)
    p.add_argument("--save", metavar="FILE", help="keep what was read, as a snapshot")
    p.add_argument("--send", action="store_true",
                   help="show the results on the device pages of the NetBox or Nautobot in the "
                        "testbed. That one needs the pyNSV plugin")
    p.add_argument("--change", metavar="NUMBER",
                   help="put the results on this change in the ServiceNow of the testbed: a work "
                        "note and the report as a page, such as CHG0030001")
    _reporting(p)

    p = sub.add_parser("parse", help="turn saved device output into the model, as JSON")
    p.add_argument("--platform", required=True, choices=collectors.PLATFORMS)
    p.add_argument("--feature", required=True, choices=MODELS)
    p.add_argument("file", help="file of device output, or - for stdin")
    p.add_argument("--context", metavar="FILE", action="append", default=[],
                   help="output of the collector's second command, if it has one; "
                        "repeat it, in order, for a collector with several")

    p = sub.add_parser(
        "gui", help='look at all of this in a browser; needs "pynsv[gui]"', description=(
            "Take snapshots, compare them, make checks and follow packets in a browser. It works "
            "on the files of a folder, the same ones the commands use."))
    gui.options(p)
    p.add_argument("--workers", type=_workers, default=10, metavar="N",
                   help="how many devices to read at once (default 10)")

    p = sub.add_parser(
        "serve", help='the same pages on a server, for several people; needs "pynsv[server]"',
        description="The pages of pynsv gui for everybody your identity provider vouches for. It "
                    "takes HTTPS, a sign-on and a vault, and doesn't start without them.")
    p.add_argument("settings", metavar="SETTINGS", help="a YAML file with all of that in it")
    p.add_argument("--check", action="store_true",
                   help="only say whether everything is there, and ask the identity provider")

    p = sub.add_parser(
        "devices", help="list the devices of a testbed, and those of NetBox or Nautobot that "
                        "are left out")
    p.add_argument("--testbed", required=True, metavar="FILE", help="the devices (YAML or CSV)")
    p.add_argument("--json", action="store_true", help="print them as JSON")

    sub.add_parser("collectors", help="list what can be collected, and the command each sends")

    p = sub.add_parser("genie", help='parse saved output with a Genie parser; needs "pynsv[genie]"')
    p.add_argument("--platform", required=True,
                   help="iosxe, nxos, iosxr, asa, junos, or a Genie OS name")
    p.add_argument("--command", dest="sent", metavar="COMMAND",
                   help="the command the output came from, spelled out in full")
    p.add_argument("--list", action="store_true", help="list the commands Genie can parse")
    p.add_argument("file", nargs="?", help="file of device output, or - for stdin")

    config = "what show running-config says on an ASA or FTD, or - for stdin"
    p = sub.add_parser(
        "flow", help="what an ASA or FTD config does with a connection",
        description="Say whether a firewall lets a connection through, and which rule decides. "
                    "Exit 0: allowed. 1: blocked. 2: the config alone can't tell.")
    p.add_argument("config", help=config)
    p.add_argument("source", help="the address it comes from")
    p.add_argument("destination", help="the address it goes to, or an interface's name for the "
                                       "firewall's own")
    p.add_argument("service", help="tcp/443, udp/53, icmp, gre")
    p.add_argument("--interface", metavar="NAME", help="the one it arrives on, if the routes "
                                                       "don't tell")
    p.add_argument("--source-port", type=int, metavar="N", help="for a rule that asks for one")
    p.add_argument("--expect", choices=("allowed", "blocked"),
                   help="exit 0 if this is the answer, and 1 if it is the other")

    p = sub.add_parser(
        "rules", help="rules of an ASA or FTD that never match, or what a change of them does",
        description="With one config, list the rules that can never match. With two, say which "
                    "connections the second lets through or blocks that the first didn't. "
                    "Exit 0: nothing to report. 1: something. 2: not everything could be read.")
    p.add_argument("config", help=config)
    p.add_argument("new", nargs="?", help="the config to compare it with")

    p = sub.add_parser(
        "trace", help="the way from a device to an address, from the tables in a snapshot",
        description="Follow an address from device to device, over every equal-cost way. "
                    "Exit 0: it arrives, or leaves the snapshot. 1: it doesn't, or not on every "
                    "way. 2: the snapshot can't tell.")
    p.add_argument("snapshot")
    p.add_argument("device", help="where to start")
    p.add_argument("destination", metavar="address")
    p.add_argument("--vrf", default="default", metavar="NAME", help="the VRF to start in")
    p.add_argument("--json", action="store_true", help="print it as JSON")

    p = sub.add_parser(
        "paths", help="paths that are broken in a snapshot, or that changed between two",
        description="With one snapshot, list the packets that go round in a loop or that a device "
                    "sends where nobody can take them on. With two, list every destination whose "
                    "path changed, and from which devices. Exit 0: nothing to report. "
                    "1: something. 2: nothing in what there is, but something is missing.")
    p.add_argument("snapshot")
    p.add_argument("new", nargs="?", help="the snapshot to compare it with")
    p.add_argument("--json", action="store_true", help="print everything, as JSON")

    vault.options(sub.add_parser(
        "vault", help='keep logins in an encrypted file; needs "pynsv[vault]"',
        description="Logins in one encrypted file, under the names of the variables that would "
                    "hold them. pyNSV looks there for what the environment doesn't have."))
    wizard.options(sub.add_parser(
        "setup", help="ask for what an integration or a server needs, try it, and write it down"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        # Windows gives a file or a pipe an old character set. What it lacks becomes a "?".
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="replace")
    try:
        if args.command == "vault":
            return vault.run(args)
        if args.command == "setup":
            return wizard.run(args)
        if args.command == "gui":
            return gui.run(args, args.workers)
        if args.command == "serve":
            from .gui import serve
            return serve.run(Path(args.settings), args.check)
        if getattr(args, "replay", None) and args.record:
            raise ValueError("--replay and --record can't be used together")
        if args.command == "check":
            return _check(args)
        if args.command == "learn":
            testbed = _testbed(args)
            factory = make_factory(args.replay, args.record, args.known_hosts, add_keys=True)
            snapshot = learn(testbed, factory, list(dict.fromkeys(
                f.strip() for f in f"{args.features},{args.also}".split(",") if f.strip())),
                             args.genie, args.workers)
            snapshot.save(args.output)
            print(f"{len(snapshot.devices)} device(s) written to {args.output}")
            for name, device in snapshot.devices.items():
                for what, said in device.unsupported.items():
                    print(f"  not supported: {name} {what}: {said}", file=sys.stderr)
                for what, why in device.errors.items():
                    print(f"  not read: {name} {what}: {why}", file=sys.stderr)
            return 2 if snapshot.error_count else 0
        if args.command == "diff":
            return _answer(compare(
                Snapshot.load(args.before), Snapshot.load(args.after),
                include_volatile=args.include_volatile,
                names=(Path(args.before).name, Path(args.after).name)), args)
        if args.command == "parse":
            text = (sys.stdin.read() if args.file == "-"
                    else Path(args.file).read_text(encoding="utf-8"))
            context = "\n".join(Path(name).read_text(encoding="utf-8") for name in args.context)
            model = collectors.get(args.platform, args.feature).read(text, context)
            print(json.dumps(model.model_dump(mode="json"), indent=2))
            return 0
        if args.command == "devices":
            return _devices(args)
        if args.command == "genie":
            return _genie(args)
        if args.command in ("flow", "rules"):
            return _firewall(args)
        if args.command in ("trace", "paths"):
            return _paths(args)
        for found in collectors.available():
            print(f"{found.platform:<6} {found.feature:<13} {found.command}")
            for fallback in found.fallback:
                print(f"{'':<20} or, where that isn't known: {fallback}")
            for extra in found.context:
                print(f"{'':<20} with: {extra}")
            if found.each:
                print(f"{'':<20} and, for each name in '{found.each.listing}': "
                      f"{found.each.command.format(name='<name>')}")
        return 0
    except (InventoryError, ParseError, OSError, ValueError) as exc:
        print(f"pynsv: {exc}", file=sys.stderr)
        return 2


def _answer(found: Comparison | None, args: argparse.Namespace,
            checked: Checked | None = None) -> int:
    print(report.FORMATS[args.format](found, checked).rstrip("\n"), flush=True)
    for path in args.report:
        report.write(found, path, checked)
    codes = {EXIT[one.verdict] for one in (found, checked) if one}
    return 1 if 1 in codes else max(codes)


def _testbed(args: argparse.Namespace) -> Testbed:
    testbed = load_testbed(args.testbed)
    if testbed.skipped:
        print(f"  left out: {len(testbed.skipped)} device(s). To see why: pynsv devices --testbed "
              f"{args.testbed}", file=sys.stderr)
    return testbed


def _devices(args: argparse.Namespace) -> int:
    testbed = load_testbed(args.testbed)
    if args.json:
        print(json.dumps({"devices": {name: {"host": one.host, "platform": one.platform}
                                      for name, one in testbed.devices.items()},
                          "left_out": testbed.skipped}, indent=2))
        return 0
    # A CMDB can hold a name of 200 characters: that one sticks out, and the others stay readable.
    wide = min(40, max((len(name) for name in [*testbed.devices, *testbed.skipped]), default=0))
    for name, one in sorted(testbed.devices.items()):
        print(f"{name:<{wide}}  {one.platform:<6}  {one.host}")
    if testbed.skipped:
        print(f"\nLeft out: {len(testbed.skipped)}")
        for name, why in sorted(testbed.skipped.items()):
            print(f"{name:<{wide}}  {why}")
    return 0


def _check(args: argparse.Namespace) -> int:
    if not args.baseline and not args.checks:
        raise ValueError("pynsv check needs something to go by: --baseline, --checks or both")
    if args.snapshot and (live := [name for name in ("replay", "record", "known_hosts", "save",
                                                "send", "change")
                                   if getattr(args, name)]):
        raise ValueError(f"--{live[0].replace('_', '-')} is for reading devices, and --snapshot "
                         "reads none")
    listed = checks.load(*args.checks)
    firewalls = checks.on_configs(listed)       # before any device is asked: it can find mistakes
    if not args.testbed and not args.snapshot:
        if args.baseline or not all(check.flows for check in listed):
            raise ValueError("pynsv check needs something to look at: --testbed or --snapshot. "
                             "Only checks on a firewall's saved config go without")
        if live := [name for name in ("replay", "record", "known_hosts", "save", "send", "change")
                    if getattr(args, name)]:
            raise ValueError(f"--{live[0].replace('_', '-')} needs --testbed")
        side = Side(", ".join(path.name for path in checks.configs(listed)))
        return _answer(None, args, Checked(side, listed, firewalls))
    baseline = Snapshot.load(args.baseline) if args.baseline else None
    features, commands = held(baseline) if baseline else (set(), set())
    if baseline and (not baseline.devices or not features | commands):
        raise ValueError(f"{args.baseline} holds nothing to check against")
    name = Path(args.snapshot or args.testbed).name
    source = Snapshot.load(args.snapshot) if args.snapshot else _testbed(args)
    named = {} if isinstance(source, Snapshot) else source.sources
    plugins = {product: named[product] for product in ("netbox", "nautobot") if product in named}
    if args.send and not plugins:
        raise ValueError(f"--send needs netbox: or nautobot: in {args.testbed}")
    if args.change:
        servicenow.ticket(args.change)
        if "servicenow" not in named:
            raise ValueError(f"--change needs servicenow: in {args.testbed}")
    planned = checks.plan(listed, {device: entry.platform
                                   for device, entry in source.devices.items()}, name)
    arista: list[checks.Result] = []
    if isinstance(source, Snapshot):
        now = source
    else:
        plan = None
        if any(check.anta for check in listed):     # it takes a while to import
            from . import anta
            plan = anta.prepare(listed, planned)
            planned = {device: rest for device, mine in planned.items()
                       if (rest := [check for check in mine if not check.anta])}
        every, factory = source, make_factory(args.replay, args.record, args.known_hosts)
        needed = checks.needs(planned, source.devices)
        if not baseline:        # leave the devices alone that no check needs
            source = Testbed(devices={device: source.devices[device] for device in needed})
        wanted = {device: features | needed.get(device, set()) for device in source.devices}
        now = learn(source, factory,
                    {device: [f for f in MODELS if f in mine] for device, mine in wanted.items()},
                    sorted(commands), args.workers)
        if args.save:
            now.save(args.save)
        if plan:
            from . import anta
            arista = anta.run(plan, every, factory, args.workers)
            listed = plan.checks
            if plan.left_out:
                print(f"  left out: {len(plan.left_out)} test(s) of ANTA, for tags that none of "
                      "their devices has", file=sys.stderr)
    side = Side(name, now.created, live=not args.snapshot)
    found = compare(baseline, now, baseline=True, include_volatile=args.include_volatile,
                    names=(Path(args.baseline).name, name), live=side.live) if baseline else None
    checked = Checked(side, listed, [*checks.make(planned, now, baseline), *arista,
                                    *firewalls]) if args.checks else None
    code = _answer(found, args, checked)
    sent = [_send(args, plugins, per_device(found, checked))] if args.send else []
    if args.change:
        sent.append(_put_on_change(args, named["servicenow"], found, checked))
    return code if all(sent) else code or 2


def _send(args: argparse.Namespace, named: dict[str, sources.Source],
          entries: list[dict[str, Any]]) -> bool:
    """After the answer is printed, so a server that is away doesn't keep it from anyone."""
    sent = True
    for product, source in named.items():
        try:
            unknown = sources.send(product, source, Path(args.testbed).parent, entries)
        except sources.SourceError as exc:
            print(f"  not sent: {exc}", file=sys.stderr)
            sent = False
            continue
        print(f"  sent to {source.url}: {len(entries) - len(unknown)} device(s)", file=sys.stderr)
        for name in unknown:
            print(f"  not sent: {source.url} has no single device {name}", file=sys.stderr)
    return sent


def _put_on_change(args: argparse.Namespace, source: sources.Source, found: Comparison | None,
                   checked: Checked | None) -> bool:
    number, _ = servicenow.ticket(args.change)
    name = servicenow.file_name(number)
    try:
        servicenow.report(source, Path(args.testbed).parent, number,
                          report.text(found, checked), name, report.html(found, checked))
    except sources.SourceError as exc:
        print(f"  not sent: {exc}", file=sys.stderr)
        return False
    print(f"  sent to {source.url}: a work note and a report on {number}", file=sys.stderr)
    return True


def _firewall(args: argparse.Namespace) -> int:
    from .firewall import Flow, commands
    if args.command == "flow":
        return commands.flow(args.config, Flow(args.source, args.destination, args.service,
                                               args.source_port, args.interface), args.expect)
    return commands.compare(args.config, args.new) if args.new else commands.rules(args.config)


def _paths(args: argparse.Namespace) -> int:
    from .paths import commands
    if args.command == "trace":
        return commands.follow(args.snapshot, args.device, args.destination, args.vrf, args.json)
    if args.new:
        return commands.list_changes(args.snapshot, args.new, args.json)
    return commands.list_faults(args.snapshot, args.json)


def _genie(args: argparse.Namespace) -> int:
    from . import genie
    try:
        if args.list:
            print("\n".join(genie.commands(args.platform)))
            return 0
        if not args.sent or not args.file:
            raise ValueError("genie needs --command and a file, or --list")
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
        print(json.dumps(genie.parse(args.platform, args.sent, text), indent=2))
        return 0
    except (genie.GenieError, genie.GenieNeedsCore, genie.GenieNeedsDevice) as exc:
        print(f"pynsv: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

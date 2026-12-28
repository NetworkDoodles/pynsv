"""Command line: check devices against a baseline, learn a snapshot, diff two, parse output,
and see what a firewall's config does."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, collectors, report
from .collectors import ParseError
from .compare import Comparison, compare, tried
from .inventory import InventoryError, load_testbed
from .models import FEATURES
from .pytest_plugin import make_factory
from .snapshot import Snapshot, learn

# What a pipeline goes by. Incomplete is its own code: nothing changed that we know of,
# and there is something we don't know.
EXIT = {"unchanged": 0, "changed": 1, "incomplete": 2}
_EXITS = "exit 0: nothing changed. 1: something did. 2: not everything could be compared."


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


def _reading(p: argparse.ArgumentParser, known_hosts: str) -> None:
    """The options of every command that reads devices."""
    p.add_argument("--testbed", required=True, metavar="FILE", help="the devices (YAML or CSV)")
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
    p.add_argument("--genie", action="append", default=[], metavar="COMMAND",
                   help='also run this show command and keep Genie\'s parse of it; repeatable')
    p.add_argument("-o", "--output", required=True, metavar="FILE", help="the snapshot to write")

    p = sub.add_parser("diff", help="compare two snapshots", description=(
        f"Compare two snapshots. {_EXITS}"))
    p.add_argument("before")
    p.add_argument("after")
    _reporting(p)

    p = sub.add_parser(
        "check", help="read the devices now and compare them with a baseline", description=(
            f"Read from the devices what a baseline holds, and compare the two. {_EXITS}"))
    p.add_argument("--baseline", required=True, metavar="FILE",
                   help="a snapshot from pynsv learn")
    _reading(p, known_hosts="log in only to a device whose SSH key is in this file")
    p.add_argument("--save", metavar="FILE", help="keep what was read, as a snapshot")
    _reporting(p)

    p = sub.add_parser("parse", help="turn saved device output into the model, as JSON")
    p.add_argument("--platform", required=True, choices=collectors.PLATFORMS)
    p.add_argument("--feature", required=True, choices=FEATURES)
    p.add_argument("file", help="file of device output, or - for stdin")
    p.add_argument("--context", metavar="FILE", action="append", default=[],
                   help="output of the collector's second command, if it has one; "
                        "repeat it, in order, for a collector with several")

    sub.add_parser("collectors", help="list what can be collected, and the command each sends")

    p = sub.add_parser("genie", help='parse saved output with a Genie parser; needs "pynsv[genie]"')
    p.add_argument("--platform", required=True, help="iosxe, nxos, junos, or a Genie OS name")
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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if getattr(args, "replay", None) and args.record:
            raise ValueError("--replay and --record can't be used together")
        if args.command == "check":
            return _check(args)
        if args.command == "learn":
            testbed = load_testbed(args.testbed)
            factory = make_factory(args.replay, args.record, args.known_hosts, add_keys=True)
            snapshot = learn(testbed, factory, [f for f in args.features.split(",") if f],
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
            text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text()
            context = "\n".join(Path(name).read_text() for name in args.context)
            model = collectors.get(args.platform, args.feature).read(text, context)
            print(json.dumps(model.model_dump(mode="json"), indent=2))
            return 0
        if args.command == "genie":
            return _genie(args)
        if args.command in ("flow", "rules"):
            return _firewall(args)
        for found in collectors.available():
            print(f"{found.platform:<6} {found.feature:<11} {found.command}")
            for fallback in found.fallback:
                print(f"{'':<18} or, where that isn't known: {fallback}")
            for extra in found.context:
                print(f"{'':<18} with: {extra}")
            if found.each:
                print(f"{'':<18} and, for each name in '{found.each.listing}': "
                      f"{found.each.command.format(name='<name>')}")
        return 0
    except (InventoryError, ParseError, OSError, ValueError) as exc:
        print(f"pynsv: {exc}", file=sys.stderr)
        return 2


def _answer(found: Comparison, args: argparse.Namespace) -> int:
    print(report.FORMATS[args.format](found).rstrip("\n"), flush=True)
    for path in args.report:
        report.write(found, path)
    return EXIT[found.verdict]


def _check(args: argparse.Namespace) -> int:
    baseline = Snapshot.load(args.baseline)
    features, commands = set(baseline.models), set()
    for entry in baseline.devices.values():
        held, extra = tried(entry)
        features |= held
        commands |= extra
    if not baseline.devices or not features | commands:
        raise ValueError(f"{args.baseline} holds nothing to check against")
    now = learn(load_testbed(args.testbed),
                make_factory(args.replay, args.record, args.known_hosts),
                [f for f in FEATURES if f in features], sorted(commands), args.workers)
    if args.save:
        now.save(args.save)
    return _answer(compare(baseline, now, baseline=True, include_volatile=args.include_volatile,
                           names=(Path(args.baseline).name, Path(args.testbed).name), live=True),
                   args)


def _firewall(args: argparse.Namespace) -> int:
    from .firewall import Flow, commands
    if args.command == "flow":
        return commands.flow(args.config, Flow(args.source, args.destination, args.service,
                                               args.source_port, args.interface), args.expect)
    return commands.compare(args.config, args.new) if args.new else commands.rules(args.config)


def _genie(args: argparse.Namespace) -> int:
    from . import genie
    try:
        if args.list:
            print("\n".join(genie.commands(args.platform)))
            return 0
        if not args.sent or not args.file:
            raise ValueError("genie needs --command and a file, or --list")
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text()
        print(json.dumps(genie.parse(args.platform, args.sent, text), indent=2))
        return 0
    except (genie.GenieError, genie.GenieNeedsCore, genie.GenieNeedsDevice) as exc:
        print(f"pynsv: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Command line: learn a snapshot, diff two, or parse saved output."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, collectors
from .collectors import ParseError
from .inventory import InventoryError, load_testbed
from .models import FEATURES
from .pytest_plugin import make_factory
from .snapshot import Snapshot, diff, learn, render


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pynsv", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("learn", help="read the state of every device into a snapshot file")
    p.add_argument("--testbed", required=True)
    p.add_argument("--features", default=",".join(FEATURES), help="comma-separated")
    p.add_argument("--genie", action="append", default=[], metavar="COMMAND",
                   help='also run this show command and keep Genie\'s parse of it; repeatable')
    p.add_argument("--replay", metavar="DIR", help="answer from recordings; no network")
    p.add_argument("--record", metavar="DIR", help="save what devices say")
    p.add_argument("-o", "--output", required=True)

    p = sub.add_parser("diff", help="compare two snapshots; exit 1 if they differ")
    p.add_argument("before")
    p.add_argument("after")
    p.add_argument("--include-volatile", action="store_true",
                   help="also list an error counter that fell, and a BGP session moving between "
                        "its down states")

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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "learn":
            if args.replay and args.record:
                raise ValueError("--replay and --record can't be used together")
            snapshot = learn(load_testbed(args.testbed), make_factory(args.replay, args.record),
                             [f for f in args.features.split(",") if f], args.genie)
            snapshot.save(args.output)
            print(f"{len(snapshot.devices)} device(s) written to {args.output}")
            for name, device in snapshot.devices.items():
                for what, said in device.unsupported.items():
                    print(f"  not supported: {name} {what}: {said}", file=sys.stderr)
                for what, why in device.errors.items():
                    print(f"  not read: {name} {what}: {why}", file=sys.stderr)
            return 2 if snapshot.error_count else 0
        if args.command == "diff":
            changes = diff(Snapshot.load(args.before), Snapshot.load(args.after),
                           args.include_volatile)
            print(render(changes))
            return 1 if changes else 0
        if args.command == "parse":
            text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text()
            context = "\n".join(Path(name).read_text() for name in args.context)
            model = collectors.get(args.platform, args.feature).read(text, context)
            print(json.dumps(model.model_dump(mode="json"), indent=2))
            return 0
        if args.command == "genie":
            return _genie(args)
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

"""``pynsv gui``: snapshots, comparisons, checks and paths as pages in a browser.

Needs the ``gui`` extra: ``pip install "pynsv[gui]"``. The pages come from this machine and
are for this machine; ``security`` says what keeps others out. They work on the files of a
folder, the same ones the commands use, and are as read-only as the rest of pyNSV: devices get
show commands and nothing else.
"""
from __future__ import annotations

import argparse
import contextlib
import socket
import sys
import tempfile
import webbrowser
from pathlib import Path
from typing import TYPE_CHECKING

from .. import checks, genie
from ..checks import Check, CheckError, Result
from ..compare import held
from ..inventory import Device, Testbed
from ..models import FEATURES, MODELS
from ..pytest_plugin import make_factory
from ..snapshot import Snapshot, learn
from ..transport import Transport, TransportFactory

if TYPE_CHECKING:
    from .folder import Folder
    from .jobs import Job, Read

PORT = 8765


def options(p: argparse.ArgumentParser) -> None:
    p.add_argument("folder", nargs="?", default=".", metavar="FOLDER",
                   help="where the testbed, the checks and the snapshots are, or will be "
                        "(default: here)")
    p.add_argument("--demo", action="store_true",
                   help="look around in a made-up network, without any device")
    p.add_argument("--testbed", metavar="FILE", help="the devices, if not testbed.yaml in there")
    p.add_argument("--checks", metavar="FILE", action="append", default=[],
                   help="your checks, if not checks.yaml in there; a file or a folder. Repeatable")
    p.add_argument("--baseline", metavar="FILE",
                   help="what to compare with, if not baseline.json in there")
    p.add_argument("--replay", metavar="DIR", help="answer from recordings; no network")
    p.add_argument("--known-hosts", metavar="FILE",
                   help="keep the devices' SSH keys in this file, and not in ~/.ssh/known_hosts")
    p.add_argument("--port", type=int, metavar="N",
                   help=f"where to listen (default {PORT}, or another one if that is taken)")
    p.add_argument("--host", default="127.0.0.1", metavar="ADDRESS",
                   help="the address to listen on. By default only this machine can connect")
    p.add_argument("--no-browser", action="store_true", help="only print the address")


def run(args: argparse.Namespace, workers: int) -> int:
    try:
        import uvicorn

        from . import demo
        from .app import Gui
        from .folder import Folder
        from .security import is_local
    except ModuleNotFoundError as exc:
        if (exc.name or "").partition(".")[0] not in ("jinja2", "markupsafe", "starlette",
                                                      "uvicorn"):
            raise
        raise ValueError('the pages need more than pyNSV itself: pip install "pynsv[gui]"'
                         ) from exc

    with contextlib.ExitStack() as stack:
        if args.demo:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="pynsv-demo-")))
            demo.fill(root)
        elif not (root := Path(args.folder).expanduser()).is_dir():
            raise ValueError(f"there is no folder '{args.folder}'")
        folder = Folder(root, args.testbed, args.checks, args.baseline)
        listening = stack.enter_context(_listen(args.host, args.port))
        port = listening.getsockname()[1]
        gui = Gui(folder, demo.Reader() if args.demo else
                  reader(folder, args.replay, args.known_hosts, workers), args.host, port,
                  needs_login=not (args.demo or args.replay), demo=args.demo)
        address = _address(args.host, port)
        print(f"pyNSV is at {address}?key={gui.keys.key}")
        if is_local(args.host):
            print("Only this machine can open it. Ctrl+C stops it.", flush=True)
        else:
            print("Everybody who can reach this machine and has that address can open it. It isn't "
                  "encrypted, and that goes for a login typed there too. Ctrl+C stops it.",
                  flush=True)
        if not args.no_browser:
            webbrowser.open(f"{address}?key={gui.keys.once()}")
        server = uvicorn.Server(uvicorn.Config(
            gui.app, log_level="warning", access_log=False, server_header=False, ws="none",
            lifespan="off", timeout_graceful_shutdown=2))
        with contextlib.suppress(KeyboardInterrupt):
            server.run(sockets=[listening])
    print("\npyNSV has stopped", file=sys.stderr)
    return 0


def reader(folder: Folder, replay: str | None, known_hosts: str | None, workers: int,
           add_keys: bool = True) -> Read:
    """Reads the devices: the usual tables, and what else the baseline holds, the checks are
    about or somebody asked for. Without ``add_keys``, only devices whose SSH key is known."""
    def read(testbed: Testbed, job: Job) -> Snapshot:
        base = next((one for one in folder.snapshots() if folder.is_baseline(one)), None)
        kept, commands = held(folder.load(base)) if base else (set(), set())
        if not genie.available():
            commands = set()
        try:
            listed = folder.listed()
        except (CheckError, OSError):   # the page about the checks says what is wrong
            listed = []
        kept |= {rows.feature for check in listed for rows in check.tables} | set(job.more)
        factory = make_factory(replay, None, known_hosts, add_keys=add_keys)

        def noted(device: Device) -> Transport:
            job.reading(device.name)
            return factory(device)

        found = learn(testbed, noted, [f for f in MODELS if f in FEATURES or f in kept],
                      sorted(commands), workers, job.done)
        job.anta = _anta(listed, testbed, factory, workers)
        return found
    return read


def _anta(listed: list[Check], testbed: Testbed, factory: TransportFactory,
          workers: int) -> list[Result]:
    """Make ANTA's tests, if there are any among the checks. They need the devices, so it is now
    or never. What is wrong with them doesn't keep a snapshot from being taken."""
    if not any(check.anta for check in listed):
        return []
    from .. import anta
    try:
        planned = checks.plan(listed, {name: device.platform for name, device
                                       in testbed.devices.items()}, "the testbed")
    except CheckError:                  # the page about the checks says the same
        return []
    try:
        return anta.run(anta.prepare(listed, planned), testbed, factory, workers)
    except (CheckError, ValueError) as exc:
        return [Result(check, name, "not_checked", (str(exc),))
                for name, mine in planned.items() for check in mine if check.anta]


def _listen(host: str, port: int | None) -> socket.socket:
    """The port asked for. Without one it is the usual port, and any other if that is taken."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    problem: Exception | None = None
    for number in (PORT, 0) if port is None else (port,):
        listening = socket.socket(family, socket.SOCK_STREAM)
        listening.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listening.bind((host, number))
            listening.listen(100)
            return listening
        except (OSError, OverflowError) as exc:
            listening.close()
            problem = exc
    raise ValueError(f"can't listen on {host} port {port or PORT}: {problem}")


def _address(host: str, port: int) -> str:
    name = socket.gethostname() if host in ("0.0.0.0", "::") else f"[{host}]" if ":" in host else (
        host)
    return f"http://{name}:{port}/"

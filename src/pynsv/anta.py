"""Arista's own tests (ANTA), run over pyNSV's login.

ANTA is a package of its own, with a large catalogue of tests for EOS. It asks a device class
for the output of a command, and here that is one of pyNSV's transports: the same testbed and
SSH login, the same recordings, and nothing but show commands. A test that wants to send
something else, such as a ping, isn't made, and is listed as that.

Every test in a catalog becomes a check, so it has its own line in a report.
"""
from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import json
import logging
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .checks.reader import Check, CheckError
from .checks.runner import Outcome, Result
from .inventory import Device, InventoryError, Testbed
from .logins import LoginError
from .redact import Redactor
from .transport import (
    CommandNotSupported,
    Transport,
    TransportError,
    TransportFactory,
    ensure_read_only,
)

if TYPE_CHECKING:
    from anta.catalog import AntaTestDefinition
    from anta.models import AntaCommand

PLATFORM = "eos"
_OUTCOMES: dict[str, Outcome] = {"success": "passed", "failure": "failed", "skipped": "skipped"}


def available() -> bool:
    """Whether ANTA is installed."""
    return importlib.util.find_spec("anta") is not None


@dataclass(frozen=True)
class Part:
    """One test of a catalog, as a check."""

    check: Check
    definition: AntaTestDefinition

    def is_for(self, device: str) -> bool:
        """By ANTA's own rule: a test with tags is for the devices that have one of them, and a
        device has its name as a tag."""
        filters = self.definition.inputs.filters
        wanted = filters.tags if filters else None
        tags = self.check.anta.tags if self.check.anta else ()
        return not wanted or bool(wanted & {device, *tags})


@dataclass
class Plan:
    """The checks with every catalog taken apart, and which devices each test is for."""

    checks: list[Check]
    parts: dict[str, list[Part]]        # by device
    left_out: list[str]                 # tests that are for a tag none of the devices has


def prepare(checks: Iterable[Check], planned: Mapping[str, Iterable[Check]]) -> Plan:
    """Read the catalogs. ``planned`` says which checks are for which device.

    Raises ``CheckError`` for a catalog that can't be used, before any device is asked.
    """
    checks = list(checks)
    if any(check.anta for check in checks) and not available():
        raise ValueError('these checks have tests of ANTA, which isn\'t installed: '
                         'pip install "pynsv[anta]"')
    found = Plan([], {}, [])
    mistakes: list[str] = []
    for check in checks:
        if not check.anta:
            found.checks.append(check)
            continue
        path = Path(check.file).parent / Path(check.anta.file).expanduser()
        at = f"{Path(check.file).name}, line {check.anta.line}"
        try:
            definitions = _load(path)
        except ValueError as exc:
            mistakes.append(f"{at}: {exc}")
            continue
        parts, names = [], dict[str, int]()
        for definition in definitions:
            name = definition.test.__name__
            names[name] = names.get(name, 0) + 1
            again = f" ({names[name]})" if names[name] > 1 else ""
            parts.append(Part(replace(check, name=f"{check.name}: {name}{again}"), definition))
        devices = [device for device, mine in planned.items() if check in mine]
        used = [part for part in parts if any(map(part.is_for, devices))]
        if not used:
            mistakes.append(f"{at}: no test in {path.name} is for these devices. The tests have "
                            "tags: name the ones these devices have, as in "
                            "{catalog: " + check.anta.file + ", tags: [leaf]}")
            continue
        found.checks += [part.check for part in used]
        found.left_out += [part.check.name for part in parts if part not in used]
        for device in devices:
            found.parts.setdefault(device, []).extend(
                part for part in used if part.is_for(device))
    if mistakes:
        raise CheckError(mistakes)
    return found


def _load(path: Path) -> Sequence[AntaTestDefinition]:
    _quiet()
    from anta.catalog import AntaCatalog
    if not path.is_file():
        raise ValueError(f"there is no file {path.name}")
    try:
        catalog = AntaCatalog.parse(path, "json" if path.suffix.lower() == ".json" else "yaml")
    except Exception as exc:        # YAML, pydantic, or an import of somebody's own tests
        raise ValueError(f"{path.name} is not a catalog ANTA can use: {_said(exc)}") from None
    if not catalog.tests:
        raise ValueError(f"there is no test in {path.name}")
    return catalog.tests


def _said(exc: Exception) -> str:
    """An error in one line, without the lines pydantic puts around it."""
    lines = [line.strip() for line in str(exc).splitlines()]
    kept = [line.split(" [type=")[0].removeprefix("Value error, ") for line in lines
            if line and not line.startswith(("[type=", "For further information"))
            and "validation error" not in line.split(":")[0]]
    return " ".join(kept) or type(exc).__name__


def _quiet() -> None:
    """ANTA logs what it also returns. Without a handler, Python prints that to the terminal."""
    log = logging.getLogger("anta")
    if not any(isinstance(handler, logging.NullHandler) for handler in log.handlers):
        log.addHandler(logging.NullHandler())


def run(plan: Plan, testbed: Testbed, factory: TransportFactory, workers: int = 1) -> list[Result]:
    """Make the tests, on as many devices at once as there are ``workers``."""
    if not plan.parts:
        return []
    _quiet()
    redact = Redactor()
    redact.watch(testbed)

    def ask(name: str) -> list[Result]:
        return [replace(result, why=tuple(redact(why) for why in result.why))
                for result in _ask(testbed.devices[name], plan.parts[name], factory)]

    with ThreadPoolExecutor(max(1, min(workers, len(plan.parts))),
                            thread_name_prefix="pynsv-anta") as pool:
        return [result for results in pool.map(ask, plan.parts) for result in results]


def _ask(device: Device, parts: list[Part], factory: TransportFactory) -> list[Result]:
    transport = None
    try:
        transport = factory(device)
        transport.open()
        return asyncio.run(_run(device, parts, transport))
    except (TransportError, InventoryError, LoginError) as exc:
        why = str(exc)
    except Exception as exc:        # one device must not take the others down with it
        why = f"unexpected {type(exc).__name__}: {exc}"
    finally:
        if transport:
            with contextlib.suppress(Exception):
                transport.close()
    why = " ".join(why.split()).removeprefix(f"{device.name}: ")
    return [Result(part.check, device.name, "not_checked", (why,)) for part in parts]


async def _run(device: Device, parts: list[Part], transport: Transport) -> list[Result]:
    there = _device(device, transport)
    await there.refresh()
    results = []
    for part in parts:
        try:
            test = part.definition.test(device=there, inputs=part.definition.inputs)
            await test.test()
            found = test.result
            state = getattr(found.result, "value", str(found.result))
            why = tuple(" ".join(str(one).split()) for one in found.messages)
        except Exception as exc:
            state, why = "error", (f"unexpected {type(exc).__name__}: {exc}",)
        # Anything but a plain answer, also one a later ANTA adds, means it isn't known.
        outcome = _OUTCOMES.get(state, "not_checked")
        if outcome != "passed" and not why:
            why = (f"ANTA says {state}, and not why",)
        results.append(Result(part.check, device.name, outcome,
                              () if outcome == "passed" else why))
    return results


class _Version:
    """The EOS version, in the form ANTA asks for."""

    def __init__(self, text: str) -> None:
        self.text = text

    def __str__(self) -> str:
        return self.text

    def to_dict(self) -> dict[str, Any]:
        return {"version": self.text}


def _device(device: Device, transport: Transport) -> Any:
    from anta.device import AntaDevice

    class Over(AntaDevice):
        """A device ANTA can ask, over one of pyNSV's transports."""

        @property
        def _keys(self) -> tuple[Any, ...]:
            return (device.name,)

        async def refresh(self) -> None:
            """Its model, because ANTA skips the tests that aren't for it, and its version, which
            the tests on security advisories go by."""
            said = _json(transport.send("show version | json"))
            self.hw_model = str(said.get("modelName") or "") or None
            if version := said.get("version"):
                self.version = _Version(str(version))
            self.is_online = self.established = True

        async def _collect(self, command: AntaCommand, *,
                           collection_id: str | None = None) -> None:
            # In this device's own thread and loop, so waiting for the answer keeps nobody up.
            try:
                found = _answer(command, transport)
                # "BGP inactive" and the like. ANTA has its own list of what these mean.
                if isinstance(found, dict) and found.keys() == {"errors"}:
                    command.errors = [str(one) for one in found["errors"]]
                else:
                    command.output = found
            except (TransportError, ValueError) as exc:
                said = " ".join(str(exc).split()).removeprefix(f"{device.name}: ")
                command.errors = [said.removeprefix("% ")]

    return Over(device.name)


def _answer(command: AntaCommand, transport: Transport) -> dict[str, Any] | str:
    asked = ensure_read_only(command.command)
    if command.ofmt == "text":
        return transport.send(asked)
    plain = f"{asked} | json"
    # The command line gives the latest revision of the data unless it is told otherwise. A test
    # is written for one revision, and would judge another one wrongly.
    if command.revision is None:
        said = f"{plain} version 1" if command.version == 1 else plain
    else:
        said = f"{plain} revision {command.revision}"
    try:
        return _json(transport.send(said))
    except CommandNotSupported:
        if said == plain:
            raise
        transport.send(plain)       # raises if it is the command that this device doesn't have
        raise ValueError(f"the device doesn't take '{said.removeprefix(asked + ' ')}', and "
                         "without it the answer can be laid out differently") from None


def _json(text: str) -> dict[str, Any]:
    try:
        found = json.loads(text)
    except ValueError:
        first = next((line.strip() for line in text.splitlines() if line.strip()), "nothing")
        raise ValueError(f"the device didn't answer in JSON: {first[:200]}") from None
    if not isinstance(found, dict):
        raise ValueError("the device's JSON isn't what ANTA goes by")
    return found

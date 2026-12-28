"""Checks to begin with: the ones most networks want, of which only those are offered that
hold on this one."""
from __future__ import annotations

import json
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .. import checks
from ..checks import Check
from ..snapshot import Snapshot
from .edit import scalar


@dataclass(frozen=True)
class Idea:
    name: str
    text: str           # an item of a list of checks


_READY = (
    """\
- name: Every BGP session is up
  bgp:
    every: {state: established}
""", """\
- name: Every OSPF neighbour is up
  ospf:
    every: {state: [full, 2way]}
""", """\
- name: Every OSPFv3 neighbour is up
  ospfv3:
    every: {state: [full, 2way]}
""", """\
- name: Ports that are switched on have a link
  interfaces:
    where: {admin_up: true}
    every: {oper_up: true}
""", """\
- name: No interface counts errors
  interfaces:
    every: {in_errors: {at_most: 0}, out_errors: {at_most: 0}}
""", """\
- name: Every device has a default route
  routes:
    0.0.0.0/0: present
""")


def ready(snapshot: Snapshot, there: Iterable[Check]) -> list[Idea]:
    """The ones that hold in a snapshot and aren't among the checks there are."""
    has = {check.name for check in there}
    found = []
    platforms = {device: entry.platform for device, entry in snapshot.devices.items()}
    with tempfile.TemporaryDirectory(prefix="pynsv-") as room:
        file = Path(room) / "idea.yaml"
        for text in _READY:
            file.write_text("checks:\n" + "".join(f"  {line}\n" for line in text.splitlines()))
            listed = checks.load(file)
            if listed[0].name in has:
                continue
            made = checks.make(checks.plan(listed, platforms, ""), snapshot)
            outcomes = {result.outcome for result in made}
            if "passed" in outcomes and outcomes <= {"passed", "skipped"}:
                found.append(Idea(listed[0].name, text))
    return found


def path_check(device: str, vrf: str, address: str, end: str, leaves: bool) -> str:
    """A check that packets go on ending where they end now."""
    where = f"    where: {{vrf: {scalar(vrf)}}}\n" if vrf != "default" else ""
    inside = f" in VRF {vrf}" if where else ""
    name = f"{device} reaches {address}{inside}"
    return (f"- name: {json.dumps(name)}\n  devices: {scalar(device)}\n  paths:\n{where}"
            f"    {scalar(address)}: {{{'leaves' if leaves else 'arrives'}: {scalar(end)}}}\n")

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
""", """\
- name: No device says that something is wrong with it
  health:
    every: {state: ok}
""", """\
- name: The firewalls are a pair, and one can take over from the other
  failover:
    every: {state: [active, standby]}
""", """\
- name: Every VPN tunnel is up
  vpn:
    every: {state: up}
""", """\
- name: Every IS-IS neighbour is up
  isis:
    every: {state: up}
""", """\
- name: Every HSRP and VRRP group is running
  gateways:
    every: {state: [active, standby, listen]}
""")


def ready(snapshot: Snapshot, there: Iterable[Check]) -> list[Idea]:
    """The ones that hold in a snapshot and aren't among the checks there are."""
    has = {check.name for check in there}
    found = []
    platforms = {device: entry.platform for device, entry in snapshot.devices.items()}
    with tempfile.TemporaryDirectory(prefix="pynsv-") as room:
        file = Path(room) / "idea.yaml"
        for text in _READY:
            for one in (text, _narrowed(text, snapshot)):
                if one is None:
                    break
                file.write_text("checks:\n" + "".join(
                    f"  {line}\n" for line in one.splitlines()), encoding="utf-8")
                listed = checks.load(file)
                if listed[0].name in has:
                    break
                made = checks.make(checks.plan(listed, platforms, ""), snapshot)
                outcomes = {result.outcome for result in made}
                if "passed" in outcomes and outcomes <= {"passed", "skipped"}:
                    found.append(Idea(listed[0].name, one))
                    break
    return found


def _narrowed(text: str, snapshot: Snapshot) -> str | None:
    """The same check for the platforms that have the table, if others in the network don't."""
    name, feature, rest = text.split("\n", 2)
    there = {entry.platform for entry in snapshot.devices.values()}
    having = {entry.platform for entry in snapshot.devices.values()
              if feature.strip(" :") in entry.features}
    if not having or having == there:
        return None
    return f"{name}\n  platform: [{', '.join(sorted(having))}]\n{feature}\n{rest}"


def flow_check(config: str, given: dict[str, str], verdict: str) -> str:
    """A check that a firewall goes on doing with a connection what it does now."""
    name = f"{given['from']} to {given['to']} {given['service']} is {verdict}"
    asked = ", ".join(f"{key}: {scalar(value)}" for key, value in given.items() if value)
    return (f"- name: {json.dumps(name)}\n  firewall: {scalar(config)}\n  flows:\n"
            f"    {verdict}:\n      - {{{asked}}}\n")


def path_check(device: str, vrf: str, address: str, end: str, leaves: bool) -> str:
    """A check that packets go on ending where they end now."""
    where = f"    where: {{vrf: {scalar(vrf)}}}\n" if vrf != "default" else ""
    inside = f" in VRF {vrf}" if where else ""
    name = f"{device} reaches {address}{inside}"
    return (f"- name: {json.dumps(name)}\n  devices: {scalar(device)}\n  paths:\n{where}"
            f"    {scalar(address)}: {{{'leaves' if leaves else 'arrives'}: {scalar(end)}}}\n")

"""Ask the firewall itself: the packet-tracer command of ASA and FTD, and what it answers.

packet-tracer takes a made-up packet through the firewall's rules, and doesn't send it. Its option
``transmit`` does, so no command made here can have it. The ASA counts the packet as a hit on the
rule it matches.
"""
from __future__ import annotations

import re
from collections.abc import Mapping

from .flow import Answer, Flow
from .ranges import ICMP, TCP, UDP, show_address

_ADDRESS = r"[0-9a-f:.]+"
_COMMAND = re.compile(
    r"packet-tracer input [A-Za-z0-9][A-Za-z0-9_.-]{0,47} "
    rf"(?:(?:tcp|udp) {_ADDRESS} \d{{1,5}} {_ADDRESS} \d{{1,5}}"
    rf"|icmp {_ADDRESS} \d{{1,3}} \d{{1,3}} {_ADDRESS})")
# An inspection that throws the packet out because there is nothing in it. The rules let it by.
_EMPTY = re.compile(r"\(inspect-\S*(?:invalid|malformed)")


def command(flow: Flow, interface: str, own: Mapping[str, int] | None = None) -> str | None:
    """The command that asks about a connection. None if it can't be asked about."""
    source, destination, service = flow.numbers(own)
    number, port = service >> 16, service & 65535
    if destination < 256:           # it stands for an address the config doesn't have
        return None
    a, b = show_address(source), show_address(destination)
    if number in (TCP, UDP):
        name = "tcp" if number == TCP else "udp"
        what = f"{name} {a} {flow.source_port or 40000} {b} {port}"
    elif number == ICMP:
        what = f"icmp {a} {port >> 8} {port & 255} {b}"
    else:
        return None
    built = f"packet-tracer input {interface} {what}"
    return built if _COMMAND.fullmatch(built) else None


def read(output: str) -> Answer:
    """What the firewall answered."""
    actions = re.findall(r"(?m)^\s*Action:\s*(allow|drop)\b", output)
    if not actions:
        raise ValueError("this is not the output of packet-tracer: it has no 'Action:'")
    names = {side: re.findall(rf"(?m)^\s*{side}-interface:\s*([^\s(]+)", output)
             for side in ("input", "output")}
    arrives, leaves = (next(iter(names[side][-1:]), None) for side in ("input", "output"))
    if actions[-1] == "allow":
        return Answer("allowed", "packet-tracer lets it through", arrives=arrives, leaves=leaves)
    found = re.findall(r"(?m)^\s*Drop-reason:\s*(.+?)(?:, Drop-location:.*)?\s*$", output)
    why = found[-1] if found else "packet-tracer gives no reason"
    if _EMPTY.search(why):
        return Answer("allowed", "the rules let it through, and an inspection dropped the test "
                                 f"packet for being empty: {why}", arrives=arrives, leaves=leaves)
    return Answer("blocked", why, arrives=arrives, leaves=leaves)

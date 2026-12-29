"""What a firewall does, as plain data, for the MCP server and the pages of ``pynsv gui``."""
from __future__ import annotations

from typing import Any

from .asa import Firewall
from .audit import audit, difference, written
from .flow import Flow
from .packet_tracer import command
from .rules import Change

_WHY = {True: "never_matches", False: "not_needed", None: "up_to_snort"}


def flow_data(firewall: Firewall, asked: Flow) -> dict[str, Any]:
    """What becomes of a connection. ValueError if the question makes no sense."""
    answer = firewall.decide(asked)
    own = {one.name: one.addresses[0] for one in firewall.interfaces.values() if one.addresses}
    ask = (command(asked, answer.arrives, own) if answer.arrives and not answer.vpn else None)
    return {
        "verdict": answer.verdict, "reason": answer.reason,
        "rule": written(answer.rule) if answer.rule else None,
        "up_to_snort": bool(answer.rule and answer.rule.action == "inspect"),
        "depends_on": list(answer.depends_on),
        "otherwise": written(answer.otherwise) if answer.otherwise else None,
        "arrives": answer.arrives, "leaves": answer.leaves, "steps": list(answer.steps),
        "to_ask_the_firewall": ask}


def rules_data(firewall: Firewall) -> dict[str, Any]:
    """The rules that do nothing."""
    found = audit(firewall)
    return {
        "rules": len(found.every),
        "hidden": [{"rule": written(one.rule), "why": _WHY[one.matters],
                    "after": [written(rule) for rule in one.by]}
                   for one in sorted(found.hidden, key=lambda one: list(_WHY).index(one.matters))],
        "not_hit": [written(rule) for rule in found.unused],
        "too_tangled": [written(rule) for rule in found.hard],
        "not_understood": list(dict.fromkeys(firewall.unread))}


def change_data(was: Firewall, now: Firewall) -> dict[str, Any]:
    """What a change of the rules does to connections."""
    found = difference(was, now)
    return {
        "changes": [_change(one) for one in found.changes],
        "too_tangled": [written(rule) for rule in found.hard],
        "different_but_not_compared": [
            *found.apart, *(f"the access list {name}, which only the {'old' if old else 'new'} "
                            "config has" for name, old in found.only)],
        "up_to_snort": found.inspects,
        "not_understood": list(dict.fromkeys(line for one in (was, now) for line in one.unread))}


def _change(change: Change) -> dict[str, Any]:
    found: dict[str, Any] = {
        "now": change.now, "certain": change.certain, "source": change.source,
        "destination": change.destination, "service": change.service,
        "rule_before": written(change.was_rule), "rule_now": written(change.now_rule)}
    if change.arrives:
        found["arriving_on"] = change.arrives
    if change.leaves:
        found["leaving_by"] = change.leaves
    if change.partly:
        found["partly"] = True      # rules above these two take some of it first
    if change.depends_on:
        found["depends_on"] = [rule.doubt for rule in change.depends_on]
    return found

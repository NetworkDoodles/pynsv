"""``pynsv flow`` and ``pynsv rules``: the firewall part on the command line."""
from __future__ import annotations

import sys
from collections.abc import Iterable, Iterator
from pathlib import Path

from .asa import Firewall
from .asa_config import SNORT, read_config
from .flow import Flow
from .packet_tracer import command
from .ranges import show_address, show_service
from .rules import Change, Rule, changes, never_match

_SHOWN = 5      # how many of the old rules to name that a new one takes traffic from
_TITLES = {(True, "allowed"): "Now allowed", (True, "blocked"): "Now blocked",
           (False, "allowed"): "May now be allowed", (False, "blocked"): "May now be blocked",
           (False, "unsure"): "Now up to Snort", (False, "snort"): "By another rule now, in Snort"}
_PERMIT = """
A permit on an FTD means that Snort decides. The rule can be an Allow, but also a block with
reset, an interactive block or Monitor. If it goes by application, URL or user, Snort can also
go on to the rules below it."""


def _load(path: str) -> Firewall:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(errors="replace")
    try:
        return read_config(text)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from None


def flow(config: str, asked: Flow, expect: str | None = None) -> int:
    """Say what a firewall does with a connection. 0: allowed. 1: blocked. 2: it can't tell."""
    firewall = _load(config)
    answer = firewall.decide(asked)
    print(f"{'not sure' if answer.verdict == 'unsure' else answer.verdict}: {asked}")
    print(f"  {answer.reason}")
    for what in answer.depends_on:
        print(f"  depends on {what}")
    if answer.otherwise:
        print(f"  otherwise {_written(answer.otherwise)}")
    if answer.steps:
        print("  on the way:")
    for step in answer.steps:
        print(f"    {step}")
    own = {i.name: i.addresses[0] for i in firewall.interfaces.values() if i.addresses}
    if answer.arrives and not answer.vpn and (line := command(asked, answer.arrives, own)):
        print(f"  to ask {firewall.name} itself: {line}")
    if answer.rule and answer.rule.action == "inspect":
        print(_PERMIT)
    if answer.verdict == "unsure":
        return 2
    if expect:
        return 0 if answer.verdict == expect else 1
    return 0 if answer.verdict == "allowed" else 1


def _written(rule: Rule) -> str:
    return rule.label if rule.built_in else f"{rule.label}: {rule.text}"


def _count(number: int, what: str) -> str:
    return f"{number} {what}{'' if number == 1 else 's'}"


def _unread(firewalls: Iterable[Firewall]) -> list[str]:
    lines = list(dict.fromkeys(line for firewall in firewalls for line in firewall.unread))
    if lines:
        print("\nNot understood, and what follows from it is left open")
        print("\n".join(f"  {line}" for line in lines))
    return lines


def rules(config: str) -> int:
    """List the rules that do nothing. 0: none. 1: some. 2: not every line could be read."""
    firewall = _load(config)
    lists = firewall.lists.values()
    judged = [never_match(rules) for rules in lists]
    hidden = [h for found, _ in judged for h in found]
    hard = [r for _, rules in judged for r in rules]
    every = {r.key: r for rules in lists for r in rules if not r.built_in}
    certain = [h for h in hidden if h.matters is not None]
    print(f"{firewall.name} ({firewall.kind}): {_count(len(every), 'rule')}, "
          + (f"{len(certain)} of them" if certain else "none found that") + " can never match")
    for wrong, title in ((True, "Never match, so what they say doesn't happen"),
                         (False, "Never match, and aren't needed"),
                         (None, "Behind a permit, so Snort decides if they are ever used")):
        listed = [h for h in hidden if h.matters is wrong]
        if listed:
            print(f"\n{title}")
        for h in listed:
            print(f"  {_written(h.rule)}")
            for by in h.by[:_SHOWN]:
                print(f"    after {_written(by)}")
            if len(h.by) > _SHOWN:
                print(f"    and {_count(len(h.by) - _SHOWN, 'more rule')}")
            if not h.by:
                print("    it names nothing to match")
    counts: dict[tuple[object, ...], int] = {}
    for rule in (r for rules in lists for r in rules if r.hits is not None):
        counts[rule.key] = counts.get(rule.key, 0) + (rule.hits or 0)
    dead = {h.rule.key for h in hidden}
    if unused := [every[key] for key, hits in counts.items() if not hits and key not in dead]:
        print("\nNot hit since the counters were last cleared" if firewall.kind != "FTD" else
              "\nNot hit in this list. Snort can have used them: show rule hits has its count")
        print("\n".join(f"  {_written(rule)}" for rule in unused))
    if hard:
        print("\nToo tangled to tell")
        print("\n".join(f"  {_written(rule)}" for rule in hard))
    if firewall.not_filters:
        print("\nLeft out, because they filter no traffic\n"
              f"  {', '.join(firewall.not_filters)}")
    left = _unread([firewall])
    if len(certain) < len(hidden):
        print(_PERMIT)
    return 1 if certain else 2 if left or hard else 0


def compare(old: str, new: str) -> int:
    """Say what a change of rules does. 0: nothing. 1: something. 2: not all could be compared."""
    was, now = _load(old), _load(new)
    one, other = was.lists, now.lists
    found = [changes(rules, other[name]) for name, rules in one.items() if name in other]
    listed = [change for part, _ in found for change in part]
    hard = [rule for _, part in found for rule in part]
    inspects = any(rule.action == "inspect"
                   for lists in (one, other) for rules in lists.values() for rule in rules)
    print(f"{old} to {new}: " + (
        _count(len(listed), "change") if listed else "the same rules decide" if inspects else
        "the rules let the same connections through"))
    by_title: dict[str, list[Change]] = {title: [] for title in _TITLES.values()}
    for change in listed:
        snort = change.was_rule.action == change.now_rule.action == "inspect"
        by_title[_TITLES[change.certain, "snort" if snort else change.now]].append(change)
    for title, some in by_title.items():
        if some:
            print(f"\n{title}")
            print("\n".join(_told(some, by_old=title == _TITLES[False, "snort"])))
    if hard:
        print("\nToo tangled to compare")
        print("\n".join(f"  {_written(rule)}" for rule in hard))
    apart = [what for what, before in was.besides.items() if before != now.besides[what]]
    apart += [f"the access list {name}, which only {old if name in one else new} has"
              for name in sorted(one.keys() ^ other.keys())]
    if apart:
        print("\nAlso different, but not compared")
        print("\n".join(f"  {what}" for what in apart))
    left = _unread([was, now])
    if inspects:
        print(f"{_PERMIT} What the policy does with a permit isn't in the config,\n"
              "so a change of that doesn't show here.")
    return 1 if listed else 2 if left or hard or apart else 0


def _told(listed: list[Change], by_old: bool) -> Iterator[str]:
    """Every change under the rule that made it: a new one, or the one that is gone."""
    by_now: dict[int, list[Change]] = {}
    by_was: dict[int, list[Change]] = {}
    for change in listed:
        by_now.setdefault(id(change.now_rule), []).append(change)
        by_was.setdefault(id(change.was_rule), []).append(change)
    by_old = by_old and len(by_was) < len(by_now)
    for some in (by_was if by_old else by_now).values():
        yield f"  {_written(some[0].was_rule if by_old else some[0].now_rule)}"
        for change in some[:_SHOWN]:
            sides = (("arriving on", change.arrives), ("leaving by", change.leaves))
            where = "".join(f", {word} {names}" for word, names in sides if names)
            yield f"    {change.service} from {change.source} to {change.destination}{where}"
            yield f"      now: {_written(change.now_rule)}" if by_old else \
                f"      before: {_written(change.was_rule)}"
            yield from _conditions(change)
            if change.partly:
                e = change.example
                yield (f"      rules above take some of it; {show_address(e.source)} to "
                       f"{show_address(e.destination)} {show_service(e.service)} gets here")
        if len(some) > _SHOWN:
            yield f"    and {_count(len(some) - _SHOWN, 'more change')}"


def _conditions(change: Change) -> Iterator[str]:
    """What has to be so for the change to happen. Not that its own two rules are up to Snort."""
    first = [rule for rule in change.depends_on if rule.unsure == (SNORT,)
             and rule.rule_id not in (change.was_rule.rule_id, change.now_rule.rule_id)]
    for rule in change.depends_on:
        if rule.unsure != (SNORT,):
            yield f"      depends on {rule.doubt}"
    for rule in first[:_SHOWN]:
        yield f"      unless {rule.label} takes it first"
    if len(first) > _SHOWN:
        yield f"      and {_count(len(first) - _SHOWN, 'more rule')}"

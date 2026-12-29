"""What there is to say about the rules of a firewall, and about a change of them."""
from __future__ import annotations

from dataclasses import dataclass

from .asa import Firewall
from .rules import Change, Hidden, Rule, changes, never_match


@dataclass(frozen=True)
class Audit:
    """The rules of one config that do nothing."""

    every: tuple[Rule, ...]         # the ones somebody wrote, each once
    hidden: tuple[Hidden, ...]
    unused: tuple[Rule, ...]        # could match, and by the counters in the config never did
    hard: tuple[Rule, ...]          # too tangled to tell

    @property
    def certain(self) -> list[Hidden]:
        """The ones that nothing gets to, whatever Snort decides."""
        return [one for one in self.hidden if one.matters is not None]


def audit(firewall: Firewall) -> Audit:
    lists = firewall.lists.values()
    judged = [never_match(rules) for rules in lists]
    hidden = tuple(one for found, _ in judged for one in found)
    every = {rule.key: rule for rules in lists for rule in rules if not rule.built_in}
    counts: dict[tuple[object, ...], int] = {}
    for rule in (rule for rules in lists for rule in rules if rule.hits is not None):
        counts[rule.key] = counts.get(rule.key, 0) + (rule.hits or 0)
    dead = {one.rule.key for one in hidden}
    return Audit(tuple(every.values()), hidden,
                 tuple(every[key] for key, hits in counts.items() if not hits and key not in dead),
                 tuple(rule for _, rules in judged for rule in rules))


@dataclass(frozen=True)
class Difference:
    """What a change of the rules does."""

    changes: tuple[Change, ...]
    hard: tuple[Rule, ...]              # too tangled to compare
    apart: tuple[str, ...]              # parts of the config that differ and weren't compared
    only: tuple[tuple[str, bool], ...]  # access lists that one has, and whether that's the old one
    inspects: bool                      # some rules leave it to Snort


def difference(was: Firewall, now: Firewall) -> Difference:
    one, other = was.lists, now.lists
    found = [changes(rules, other[name]) for name, rules in one.items() if name in other]
    return Difference(
        tuple(change for part, _ in found for change in part),
        tuple(rule for _, part in found for rule in part),
        tuple(what for what, before in was.besides.items() if before != now.besides[what]),
        tuple((name, name in one) for name in sorted(one.keys() ^ other.keys())),
        any(rule.action == "inspect"
            for lists in (one, other) for rules in lists.values() for rule in rules))


def written(rule: Rule) -> str:
    """A rule by its name or place, and as somebody wrote it."""
    return rule.label if rule.built_in else f"{rule.label}: {rule.text}"

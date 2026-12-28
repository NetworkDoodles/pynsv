"""The rule arithmetic against brute force: every packet of a very small world, one by one."""
from __future__ import annotations

import itertools
import random
from dataclasses import replace

import pytest

from pynsv.firewall.ranges import ANY, ANY_PORT, ANY_SERVICE, address, merge, protocol
from pynsv.firewall.rules import Match, Packet, Rule, changes, decide, never_match

# What the rules name, and after it one of everything they don't name.
HOSTS = [address(a) for a in ("10.0.0.0", "10.0.0.1", "2001:db8::")]
SERVICES = [6 << 16 | 80, 17 << 16 | 80]
PORTS = [7]
INTERFACES = ["inside", "dmz"]
_ALL_HOSTS = [*HOSTS, address("192.0.2.1"), address("2001:db8::1")]
WORLD = [Packet(s, d, service, port, arrives, leaves)
         for s, d in itertools.product(_ALL_HOSTS, _ALL_HOSTS) if (s < 1 << 32) == (d < 1 << 32)
         for service, port, arrives, leaves in itertools.product(
             [*SERVICES, 6 << 16 | 81], [*PORTS, 8], [*INTERFACES, "other"], ["inside", "other"])]


def some(rnd: random.Random, numbers: list[int], every, chance: float):
    if rnd.random() < chance:
        return every
    return merge((n, n) for n in rnd.sample(numbers, rnd.randint(1, len(numbers))))


def match(rnd: random.Random) -> Match:
    def side(names):
        return None if rnd.random() < .6 else frozenset(rnd.sample(names, 1))
    return Match(some(rnd, HOSTS, ANY, .3), some(rnd, HOSTS, ANY, .3),
                 tuple((some(rnd, SERVICES, ANY_SERVICE, .4), some(rnd, PORTS, ANY_PORT, .8))
                       for _ in range(rnd.choice((1, 1, 2)))),
                 side(INTERFACES), side(INTERFACES[:1]))


def policy_rule(rnd: random.Random, unsure: float, snort: float) -> list[Rule]:
    """One rule: a line of an access list, or on an FTD several entries that share an ID."""
    action = rnd.choice(("allow", "allow", "block"))
    if snort and rnd.random() < snort:
        action = "inspect"
    who = rnd.randrange(1 << 28) if snort else None
    entries = []
    for _ in range(rnd.choice((1, 1, 2, 3)) if snort else 1):
        whole = part = match(rnd)
        why = ()
        if rnd.random() < unsure:
            part = rnd.choice((None, None, replace(whole, source=whole.source[:1])))
            why = (f"condition {rnd.random()}",)
        entries.append(Rule(action, "", whole, part, why, "a", rule_id=who))
    return entries


def listed_as(policy: list[list[Rule]]) -> list[Rule]:
    lines = [entry for entries in policy for entry in entries]
    return [*(replace(r, line=n, text=f"line {n}") for n, r in enumerate(lines, 1)),
            Rule("block", "the end", Match(), Match(), built_in=True)]


def some_policy(rnd: random.Random, count: int, kind: int) -> tuple[list[list[Rule]], float, float]:
    """An ASA's, one with conditions, an FTD's, and one with both."""
    unsure, snort = ((0, 0), (.25, 0), (0, .6), (.2, .5))[kind]
    return [policy_rule(rnd, unsure, snort) for _ in range(count)], unsure, snort


def hits(which: Match | None, p: Packet) -> bool:
    def within(ranges, number):
        return any(low <= number <= high for low, high in ranges)
    return (which is not None and (which.arrives is None or p.arrives in which.arrives)
            and (which.leaves is None or p.leaves in which.leaves)
            and within(which.source, p.source) and within(which.destination, p.destination)
            and any(within(s, p.service) and within(port, p.source_port)
                    for s, port in which.services))


def deciders(listed: list[Rule], p: Packet, goes_on: bool = True) -> list[int]:
    """The rules that can turn out to decide: every possible one, then the first certain one.

    Snort can go on to the next rule after one of its own. The list alone (``goes_on=False``)
    ends there.
    """
    out = []
    for at, rule in enumerate(listed):
        if hits(rule.most, p):
            out.append(at)
        if hits(rule.sure, p) and not (goes_on and rule.action == "inspect"):
            return out
    raise AssertionError("no last rule")


@pytest.mark.parametrize("seed", range(120))
def test_decide_and_never_match(seed):
    rnd = random.Random(seed)
    listed = listed_as(some_policy(rnd, rnd.randint(3, 12), seed % 4)[0])
    reached: set[object] = set()
    in_the_list: set[object] = set()
    for p in WORLD:
        can = [listed[at] for at in deciders(listed, p)]
        reached |= {r.key for r in can}
        in_the_list |= {listed[at].key for at in deciders(listed, p, goes_on=False)}
        actions = {r.action for r in can}
        want = ("unsure" if len(actions) > 1 or "inspect" in actions
                else {"allow": "allowed", "block": "blocked"}[actions.pop()])
        got = decide(listed, p)
        assert (got.verdict, got.last) == (want, can[-1])
        assert got.rule is next(r for r in can if hits(r.sure, p))
        assert list(got.depends_on) == [
            r for n, r in enumerate(can[:-1])
            if r.action == "inspect" or any(later.action != r.action for later in can[n:])]
    hidden, hard = never_match(listed)
    assert not hard
    every = {r.key for r in listed if not r.built_in}
    assert {h.rule.key for h in hidden if h.matters is not None} == every - reached
    assert {h.rule.key for h in hidden if h.matters is None} == \
        reached & every - in_the_list
    for h in hidden:        # and what it says covers the rule does cover it, with nothing extra
        its = [p for p in WORLD for r in listed if r.key == h.rule.key and hits(r.most, p)]
        by = [[r for r in listed if r.key == other.key] for other in h.by]
        assert all(any(hits(r.sure, p) for rules in by for r in rules) for p in its)
        assert all(any(hits(r.sure, p) for r in rules for p in its) for rules in by)
        if h.matters is not None:
            assert h.matters == any(r.action != h.rule.action for r in h.by)


def edited(rnd: random.Random, before: list[list[Rule]], unsure: float, snort: float
           ) -> list[list[Rule]]:
    after = [list(entries) for entries in before]
    for _ in range(rnd.randint(1, 3)):
        what = rnd.choice(("add", "remove", "move", "flip", "edit"))
        at = rnd.randrange(len(after)) if after else 0
        if what == "add" or not after:
            after.insert(at, policy_rule(rnd, unsure, snort))
        elif what == "remove":
            after.pop(at)
        elif what == "move":
            after.insert(rnd.randrange(len(after)), after.pop(at))
        elif what == "flip":
            other = rnd.choice([a for a in ("allow", "block", *(["inspect"] if snort else []))
                                if a != after[at][0].action])
            after[at] = [replace(r, action=other) for r in after[at]]
        else:               # the same rule, for other traffic
            fresh = [replace(r, action=after[at][0].action, rule_id=after[at][0].rule_id)
                     for r in policy_rule(rnd, unsure, snort)]
            after[at] = rnd.choice((fresh, after[at] + fresh, after[at][:1] + fresh))
    return after


def same(a: Rule, b: Rule) -> bool:
    return (a.action, a.most, a.sure, a.unsure) == (b.action, b.most, b.sure, b.unsure) and (
        a.action != "inspect" or a.rule_id == b.rule_id)


def differences(old: list[Rule], new: list[Rule], p: Packet) -> set[tuple[int, int]]:
    """The rules a packet may have changed over between, one of each list."""
    def to_snort(listed: list[Rule], places: list[int]) -> set[object]:
        return {listed[i].key for i in places
                if listed[i].action == "inspect" and hits(listed[i].sure, p)}

    found = set()
    first, second = deciders(old, p), deciders(new, p)
    for a, b in itertools.product(first, second):
        was, now = old[a], new[b]
        if was.action == now.action and (was.action != "inspect" or was.key == now.key):
            continue
        above, earlier = [i for i in first if i < a], [i for i in second if i < b]
        # A condition is either met or it isn't, in both lists at once.
        if any(same(old[i], now) for i in above) or any(same(new[i], was) for i in earlier):
            continue
        # What only one of the lists gives to Snort is a difference of its own, and comes first.
        given = to_snort(old, above)
        if given != to_snort(new, earlier) or given & {
                r.key for r in (was, now) if r.action == "inspect"}:
            continue
        found.add((a, b))
    return found


@pytest.mark.parametrize("seed", range(240))
def test_changes(seed):
    rnd = random.Random(seed)
    policy, unsure, snort = some_policy(rnd, rnd.randint(2, 9), seed % 4)
    old, new = listed_as(policy), listed_as(edited(rnd, policy, unsure, snort))
    found, hard = changes(old, new)
    assert not hard
    told = {(old.index(c.was_rule), new.index(c.now_rule), c.certain): c for c in found}
    possible: set[tuple[int, int]] = set()
    certain: set[tuple[int, int]] = set()
    for p in WORLD:
        first, second = deciders(old, p), deciders(new, p)
        actions = {old[i].action for i in first}, {new[i].action for i in second}
        if actions in (({"allow"}, {"block"}), ({"block"}, {"allow"})):
            certain.add((first[-1], second[-1]))        # whichever of them it is
        else:
            possible |= differences(old, new, p)
    assert {(a, b) for a, b, sure in told if sure} == certain
    open_ones = {(a, b) for a, b, sure in told if not sure}
    assert possible <= open_ones, "a change it doesn't mention"
    assert possible == open_ones, "a change that isn't one"
    for (a, b, sure), change in told.items():       # the example is one, of just those two rules
        first, second = decide(old, change.example), decide(new, change.example)
        if sure:
            assert {first.verdict, second.verdict} == {"allowed", "blocked"}
            assert (first.rule, second.rule) == (change.was_rule, change.now_rule)
            assert not change.depends_on
        else:
            assert "unsure" in (first.verdict, second.verdict)
            assert a in deciders(old, change.example) and b in deciders(new, change.example)
            assert (a, b) in differences(old, new, change.example)
            assert all(rule.unsure or rule.action == "inspect" for rule in change.depends_on)
            assert change.depends_on


def test_nothing_changed():
    for kind in range(4):
        listed = listed_as(some_policy(random.Random(1), 8, kind)[0])
        moved_down = [replace(r, line=r.line + 5) for r in listed]
        assert changes(listed, moved_down) == ([], [])


def test_the_rule_that_snort_goes_by():
    """What Snort does depends on which rule it is, and the ID is all the list says about that."""
    whole = Match(ANY, ANY, ((protocol(6), ANY_PORT),))
    end = Rule("block", "the end", Match(), Match(), built_in=True)
    def listed(who: int, action="inspect") -> list[Rule]:
        return [Rule(action, "line 1", whole, whole, (), "a", 1, rule_id=who), end]
    assert changes(listed(5), listed(5)) == ([], [])
    change, = changes(listed(5), listed(6))[0]
    assert (change.now, change.certain, change.was_rule.rule_id, change.now_rule.rule_id) == \
        ("unsure", False, 5, 6)
    assert changes(listed(5, "allow"), listed(6, "allow")) == ([], [])


def test_a_written_rule_is_named_before_a_built_in_one():
    def ports(low: int, high: int) -> Match:
        return Match(ANY, ANY, ((((6 << 16 | low, 6 << 16 | high),), ANY_PORT),))

    listed = [Rule("block", "always", ports(1, 1), ports(1, 1), built_in=True),
              Rule("block", "line 1", ports(1, 2), ports(1, 2), (), "a", 1),
              Rule("block", "line 2", ports(2, 3), ports(2, 3), (), "a", 2),
              Rule("allow", "line 3", ports(1, 3), ports(1, 3), (), "a", 3),
              Rule("block", "the end", Match(), Match(), built_in=True)]
    hidden, _ = never_match(listed)
    assert [(h.rule.text, [r.text for r in h.by]) for h in hidden] == \
        [("line 3", ["line 1", "line 2"])]


def test_a_gap_between_rules_is_found():
    """Two halves hide a rule together. Take one address out, and they don't."""
    def tcp(low: int, high: int, action="allow", line=0) -> Rule:
        whole = Match(((low, high),), ANY, ((protocol(6), ANY_PORT),))
        return Rule(action, f"line {line}", whole, whole, (), "a", line)
    end = Rule("block", "the end", Match(), Match(), built_in=True)
    hidden, _ = never_match([tcp(0, 99, line=1), tcp(100, 199, line=2),
                             tcp(50, 150, "block", 3), end])
    assert [(h.rule.line, [r.line for r in h.by], h.matters) for h in hidden] == [(3, [1, 2], True)]
    assert never_match([tcp(0, 99, line=1), tcp(101, 199, line=2),
                        tcp(50, 150, "block", 3), end]) == ([], [])

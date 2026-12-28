"""An FTD, whose access policy is one access list with rule IDs, zones and names."""
from __future__ import annotations

from pathlib import Path

import pytest

from pynsv.firewall.asa_config import read_config
from pynsv.firewall.flow import Flow
from pynsv.firewall.rules import changes, never_match

POLICY = (Path(__file__).parent / "firewall" / "ftd.cfg").read_text()


def test_it_is_read_as_an_ftd():
    firewall = read_config(POLICY)
    assert (firewall.name, firewall.kind, firewall.unread) == ("branch-fw", "FTD", [])
    assert firewall.applied == {("", "in"): "CSM_FW_ACL_"}


@pytest.mark.parametrize("source, destination, service, verdict, rule", [
    ("10.0.10.50", "10.0.0.17", "tcp/8443", "unsure", "guest-portal"),
    ("10.0.10.50", "10.0.0.21", "udp/53", "unsure", "guest-dns"),
    ("10.0.10.50", "10.0.0.3", "tcp/443", "blocked", "guest-no-internal"),
    ("10.0.10.50", "203.0.113.5", "tcp/443", "unsure", "guest-web-filtered"),
    ("10.0.0.6", "203.0.113.5", "tcp/443", "unsure", "inside-to-internet"),
    ("10.0.0.6", "10.0.5.20", "tcp/22", "unsure", "admin-to-dmz"),
    ("10.0.0.6", "10.0.5.20", "icmp", "unsure", "admin-to-dmz"),
    ("10.0.0.6", "10.0.5.20", "tcp/80", "blocked", "DEFAULT ACTION RULE"),
    ("10.0.5.20", "10.0.0.21", "udp/53", "blocked", "DEFAULT ACTION RULE"),     # guest only
    ("10.0.5.20", "10.0.0.21", "udp/5000", "blocked", "DEFAULT ACTION RULE"),
    ("10.0.5.20", "10.0.0.21", "gre", "unsure", "DEFAULT TUNNEL ACTION RULE"),
    ("203.0.113.5", "198.51.100.2", "tcp/32400", "allowed", "media-fastpath"),
])
def test_zones_and_names(source, destination, service, verdict, rule):
    answer = read_config(POLICY).decide(Flow(source, destination, service))
    assert answer.verdict == verdict
    assert answer.rule and answer.rule.name == rule
    assert rule in answer.reason


def test_a_permit_is_not_the_last_word():
    """The list has a permit for a rule that allows, and for one that blocks with a reset."""
    answer = read_config(POLICY).decide(Flow("10.0.10.50", "203.0.113.5", "tcp/443"))
    assert answer.reason == ("guest-web-filtered (rule 268434436): permit tcp ifc guest any ifc "
                             "outside any")
    assert answer.depends_on == ("guest-web-filtered (rule 268434436): its action in the access "
                                 "policy, which Snort applies",)
    assert answer.otherwise and answer.otherwise.name == "DEFAULT ACTION RULE"
    assert answer.steps[-1].startswith("NAT changes its source to the address of outside")


# Rules that go by application are above the others in most policies, and match any traffic here.
FIRST = "access-list CSM_FW_ACL_ remark rule-id 268434433: ACCESS POLICY: Edge\n"
APPS = POLICY.replace(FIRST, (
    "access-list CSM_FW_ACL_ remark rule-id 1: L7 RULE: risky-apps\n"
    "access-list CSM_FW_ACL_ advanced permit ip any any rule-id 1\n" + FIRST))


def test_snort_can_go_on_to_the_next_rule():
    answer = read_config(APPS).decide(Flow("10.0.10.50", "10.0.0.17", "tcp/8443"))
    assert answer.verdict == "unsure"
    assert answer.rule and answer.rule.name == "risky-apps"
    assert [what.split(" ")[0] for what in answer.depends_on] == ["risky-apps", "guest-portal"]
    assert answer.otherwise and answer.otherwise.name == "guest-no-internal"


def test_rules_behind_a_permit():
    hidden, hard = never_match(read_config(APPS).inbound)
    assert not hard
    assert {h.matters for h in hidden} == {None} and len(hidden) == 7
    assert [r.name for r in hidden[0].by] == ["risky-apps"]
    # A deny and a trust are final: nothing after them sees the traffic.
    text = APPS.replace("permit ip any any rule-id 1\n", "deny ip any any rule-id 1\n")
    hidden, _ = never_match(read_config(text).inbound)
    assert [h.rule.name for h in hidden if not h.matters] == \
        ["guest-no-internal", "DEFAULT ACTION RULE"]
    assert [h.rule.name for h in hidden if h.matters] == [
        "guest-dns", "guest-portal", "guest-web-filtered", "admin-to-dmz", "inside-to-internet"]


def test_a_change_behind_a_permit():
    without = "\n".join(line for line in APPS.splitlines() if "object DNS eq domain" not in line)
    change, = changes(read_config(APPS).inbound, read_config(without).inbound)[0]
    assert (change.now, change.certain, change.was_rule.name, change.now_rule.name) == \
        ("blocked", False, "guest-dns", "guest-no-internal")
    assert [rule.name for rule in change.depends_on] == ["risky-apps", "guest-dns"]
    # An edit of the rule above doesn't get in the way of seeing it.
    edited = without.replace("permit ip any any rule-id 1\n", "permit ip any4 any rule-id 1\n")
    listed, _ = changes(read_config(APPS).inbound, read_config(edited).inbound)
    assert ("guest-dns", "guest-no-internal") in {
        (change.was_rule.name, change.now_rule.name) for change in listed}


def test_a_default_action_has_nothing_after_it():
    config = read_config(POLICY.replace("deny ip any any rule-id 268434432 event-log flow-start",
                                        "permit ip any any rule-id 268434432"))
    answer = config.decide(Flow("10.0.5.20", "10.0.0.21", "tcp/22"))
    assert (answer.verdict, answer.otherwise) == ("allowed", None)
    assert answer.rule and answer.rule.name == "DEFAULT ACTION RULE"


def test_managed_on_the_box_itself():
    """Another name for the list, and other labels on the rules."""
    shown = """access-list NGFW_ONBOX_ACL; 3 elements; name hash: 0xf5cc3f88
access-list NGFW_ONBOX_ACL line 1 remark rule-id 268435458: ACCESS POLICY: NGFW_Access_Policy
access-list NGFW_ONBOX_ACL line 2 remark rule-id 268435458: L5 RULE: inside-to-dmz
access-list NGFW_ONBOX_ACL line 3 advanced trust ip ifc inside any ifc dmz any rule-id 268435458 \
event-log both (hitcnt=4) 0x2c7f5801
access-list NGFW_ONBOX_ACL line 4 remark rule-id 268435460: ACCESS POLICY: NGFW_Access_Policy
access-list NGFW_ONBOX_ACL line 5 remark rule-id 268435460: L5 RULE: no-such-countries
access-list NGFW_ONBOX_ACL line 6 advanced permit object-group |acSvcg-268435460 ifc inside any \
ifc outside any rule-id 268435460 event-log both (hitcnt=2) 0x2c7f5802
access-list NGFW_ONBOX_ACL line 7 remark rule-id 1: ACCESS POLICY: NGFW_Access_Policy
access-list NGFW_ONBOX_ACL line 8 remark rule-id 1: L5 RULE: DefaultActionRule
access-list NGFW_ONBOX_ACL line 9 advanced deny ip any any rule-id 1 (hitcnt=0) 0x2c7f5803
""".replace("\\\n", "")
    interfaces = POLICY[:POLICY.index("object network MEDIA")]
    firewall = read_config(interfaces + shown + "object-group service |acSvcg-268435460\n"
                           " service-object ip\naccess-group NGFW_ONBOX_ACL global\n"
                           "route outside 0.0.0.0 0.0.0.0 198.51.100.1 1\n")
    assert (firewall.kind, firewall.unread) == ("FTD", [])
    for source, destination, verdict, rule in (
            ("10.0.0.6", "10.0.5.20", "allowed", "inside-to-dmz"),
            ("10.0.0.6", "203.0.113.5", "unsure", "no-such-countries"),
            ("10.0.5.20", "203.0.113.5", "blocked", "DefaultActionRule")):
        answer = firewall.decide(Flow(source, destination, "tcp/443"))
        assert answer.verdict == verdict
        assert answer.rule and answer.rule.name == rule
    assert read_config(shown).kind == "FTD"


def test_hit_counts():
    shown = ("access-list CSM_FW_ACL_ line 16 advanced permit tcp ifc guest any ifc inside "
             "object PORTAL eq 8443 rule-id 268434434 (hitcnt=77) 0xabcdef01\n")
    rules = {r.name: r for r in read_config(POLICY + shown).acls["CSM_FW_ACL_"]}
    assert (rules["guest-portal"].line, rules["guest-portal"].hits) == (16, 77)
    assert rules["guest-dns"].hits is None

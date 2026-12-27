import json
import re
from html.parser import HTMLParser
from xml.etree import ElementTree

import pytest

from pynsv import report
from pynsv.compare import Comparison, Side, compare
from pynsv.report import _html
from pynsv.snapshot import DeviceSnapshot, Snapshot

# Everything in here was set by whoever configures the device, or its neighbour.
HOSTILE = "</code></td><script>alert(1)</script> [x](http://evil) `a` ``b`` | \x1b[31mred\x00 ]]>"


def port(**fields):
    return {"oper_up": True, "description": "", "in_errors": 0} | fields


def interfaces(**ports):
    return {"interfaces": ports}


def snap(created="2026-12-26T09:00:00+00:00", **devices):
    return Snapshot(created=created, devices={
        name: DeviceSnapshot(platform="eos", **fields) for name, fields in devices.items()})


@pytest.fixture
def found() -> Comparison:
    """Two changes, an error counter that fell, a gap on a device, on a table, and no OSPF."""
    never = {"ospf": "% Invalid input"}
    before = snap(
        leaf1={"features": {"interfaces": interfaces(Et1=port(in_errors=9), Et2=port())},
               "unsupported": never},
        r1={"features": {"bgp": {"neighbors": {}}, "lldp": {"neighbors": {}}}},
        spine1={"features": {"bgp": {"neighbors": {}}}})
    after = snap(
        "2026-12-27T09:00:00+00:00",
        leaf1={"features": {"interfaces": interfaces(Et1=port(description=HOSTILE, in_errors=2))},
               "unsupported": never},
        r1={"features": {"bgp": {"neighbors": {}}},
            "errors": {"lldp": "r1: 'show lldp' failed:\n  timed out"}},
        spine1={"errors": {"connect": "spine1: could not connect: nothing answered"}})
    return compare(before, after, names=("before.json", "after.json"))


@pytest.fixture
def nothing() -> Comparison:
    return compare(snap(), snap(), names=("a.json", "b.json"))


def test_text(found):
    lines = report.text(found).splitlines()
    assert lines[0].startswith("leaf1  interfaces  ~ interfaces / Et1 / description: '' -> ")
    assert lines[1] == "leaf1  interfaces  - interfaces / Et2"
    assert lines[2:] == [
        "", "2 changes.", "", "Not compared:",
        "r1  lldp: not read in after.json: 'show lldp' failed: timed out",
        "spine1: not read in after.json: could not connect: nothing answered", "",
        "Differed but left out: in_errors (interfaces). --include-volatile lists them."]


def test_text_when_nothing_changed(found, nothing):
    same = snap(a={"features": {"bgp": {"neighbors": {}}}})
    assert report.text(compare(same, same)) == "No changes."
    assert report.text(nothing) == "Nothing was compared."
    more = snap(a={"features": {"bgp": {"neighbors": {}}}}, b={})
    assert report.text(compare(same, more, names=("a.json", "b.json"))).splitlines() == [
        "No changes in what was compared.", "", "Not compared:", "b: not in a.json"]


def test_a_live_check_says_now(found):
    held = snap(a={"features": {"bgp": {"neighbors": {}}}}, b={}, c={})
    now = snap(a={"features": {"bgp": {"neighbors": {}}}}, b={"errors": {"connect": "b: no"}}, d={})
    text = report.text(compare(held, now, names=("base.json", "lab.yaml"), live=True))
    assert text.splitlines()[3:] == [
        "b: not read now: no", "c: not in lab.yaml", "d: not in base.json"]


def test_junit(found):
    root = ElementTree.fromstring(report.junit(found))
    assert root.attrib == {"name": "pynsv", "tests": "5", "failures": "1", "errors": "2",
                           "skipped": "1"}
    assert [suite.get("name") for suite in root] == ["leaf1", "r1", "spine1"]
    cases = {case.get("name"): case for case in root.iter("testcase")}
    assert list(cases) == ["leaf1 interfaces", "leaf1 ospf", "r1 bgp", "r1 lldp", "spine1"]
    assert {name: [node.tag for node in case] for name, case in cases.items()} == {
        "leaf1 interfaces": ["failure"], "leaf1 ospf": ["skipped"], "r1 bgp": [],
        "r1 lldp": ["error"], "spine1": ["error"]}
    failure = cases["leaf1 interfaces"][0]
    assert failure.get("message") == "2 changes"
    assert failure.text and "<script>alert(1)</script>" in failure.text     # as text, not markup
    assert failure.text.endswith("leaf1  interfaces  - interfaces / Et2")
    assert cases["spine1"][0].text == (
        "not read in after.json: could not connect: nothing answered")


def test_junit_never_passes_with_nothing_compared(nothing):
    (case,) = ElementTree.fromstring(report.junit(nothing)).iter("testcase")
    assert [node.tag for node in case] == ["error"]


def test_junit_survives_what_xml_can_not_hold():
    odd = snap(a={"errors": {"connect": "a: \x00\x08\x1b\ud800\ufffe bell \x07"}})
    text = report.junit(compare(odd, odd))
    assert "bell" in text and not re.search("[\x00-\x08\x0b-\x1f\ufffe]", text)
    ElementTree.fromstring(text)


def cells(row):
    return re.split(r"(?<!\\)\|", row)[1:-1]


def test_markdown(found):
    lines = report.markdown(found).splitlines()
    assert lines[0] == "## pyNSV: 2 changes on 1 device"
    assert lines[2] == ("Compared `before.json` (26 December 2026, 09:00 UTC) with `after.json` "
                        "(27 December 2026, 09:00 UTC).")
    rows = [line for line in lines if line.startswith("|")]
    changes, gaps = rows[:4], rows[4:]
    assert {len(cells(row)) for row in changes} == {6}      # no value can end its cell
    assert {len(cells(row)) for row in gaps} == {3}
    hostile = cells(changes[2])[5].strip()
    # In code marks longer than any run of them inside, so none of it is formatting or a link.
    assert hostile.startswith("```</code>") and hostile.endswith("]]>```")
    assert cells(changes[3])[5].strip() == "`removed`"
    assert [cells(row)[0].strip() for row in gaps[2:]] == ["`r1`", "`spine1`"]
    assert [cells(row)[1].strip() for row in gaps[2:]] == ["`lldp`", "all"]


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags, self.links, self.said, self.open = [], [], [], []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.links += [value for name, value in attrs if name in ("href", "src") and value]
        if tag not in ("meta", "img", "br", "wbr", "path"):
            self.open.append(tag)

    def handle_endtag(self, tag):
        if tag != "path":
            assert self.open.pop() == tag

    def handle_data(self, data):
        self.said.append(data)


def test_html(found):
    page = Page(report.html(found))
    said = "".join(page.said)
    assert page.open == [] and "script" not in page.tags
    assert "<script>alert(1)</script>" in said              # shown, not run
    assert "2 changes on 1 device" in said
    assert "could not connect: nothing answered" in said
    # Nothing is loaded from anywhere: the logo is in the page and the rest are links.
    assert [link[:22] for link in page.links if not link.startswith("#")] == [
        "data:image/png;base64,", "https://pynsv.readthed"]


def test_html_says_when_it_knows_nothing(nothing):
    said = "".join(Page(report.html(nothing)).said)
    assert "Nothing was compared" in said and "Incomplete" in said


def test_json(found):
    data = json.loads(report.as_json(found))
    assert (data["verdict"], data["complete"], data["compared"]) == ("changed", False, 2)
    assert data["summary"] == {"changes": 2, "by_device": {"leaf1": 2},
                               "by_feature": {"interfaces": 2},
                               "by_kind": {"changed": 1, "removed": 1}}
    assert data["changes"][0]["after"] == HOSTILE           # nothing is rewritten for a program
    assert data["changes"][1] == {
        "device": "leaf1", "feature": "interfaces", "kind": "removed", "key": "Et2",
        "before": port(), "path": ["interfaces", "Et2"]}
    assert data["ignored_fields"] == {"interfaces": ["in_errors"]}
    assert [(t["device"], t["feature"], t["after"], t["gap"]) for t in data["not_compared"]] == [
        ("leaf1", "ospf", "not_supported", False), ("r1", "lldp", "read_error", True),
        ("spine1", None, "unreachable", True)]


def test_large_reports_are_cut_and_say_so(monkeypatch):
    before = snap(**{name: {"features": {"interfaces": interfaces(
        **{f"Et{n}": port() for n in range(600)})}} for name in ("a", "b")})
    after = snap(**{name: {"features": {"interfaces": interfaces()}} for name in ("a", "b")})
    many = compare(before, after)
    assert "... and 400 more" in report.junit(many)
    assert "\n700 more not listed here. The JSON report has them all.\n" in report.markdown(many)
    assert len(report.markdown(many).encode()) < 1024 * 1024        # GitHub's limit for a summary
    monkeypatch.setattr(_html, "MAX_ROWS", 550)
    page = report.html(many)
    assert page.count("<tr>") - 2 == 550                    # a header row for each device
    assert "100 more not listed here" in page and "550 more not listed here" in page
    assert len(json.loads(report.as_json(many))["changes"]) == 1200


def test_the_name_of_a_report_picks_its_kind(found, tmp_path):
    for name, start in (("r.xml", "<?xml"), ("r.html", "<!doctype html>"), ("r.md", "## pyNSV"),
                        ("deep/er/r.json", "{"), ("r.TXT", "leaf1")):
        report.write(found, tmp_path / name)
        assert (tmp_path / name).read_text(encoding="utf-8").startswith(start)
    with pytest.raises(ValueError, match="End its name in .xml"):
        report.write(found, tmp_path / "r.pdf")


@pytest.mark.parametrize(("created", "said"), [
    ("2026-12-07T09:05:00+00:00", "7 December 2026, 09:05 UTC"),
    ("2026-12-07T01:05:00+02:00", "6 December 2026, 23:05 UTC"),
    ("2026-12-07T09:05:00", "7 December 2026, 09:05"),
    ("", ""), ("yesterday", ""),
])
def test_when_a_snapshot_was_read(created, said):
    assert report.when(Side("a.json", created)) == said

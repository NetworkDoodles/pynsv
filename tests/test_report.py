import json
import re
from html.parser import HTMLParser
from xml.etree import ElementTree

import pytest

from pynsv import report
from pynsv.checks import Check, Checked, Result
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
def checked() -> Checked:
    """One check of each kind, and one that went differently on each of three devices."""
    sessions, ports, loops, ospf = checks = [
        Check(name, "net/checks.yaml", line, ()) for line, name in
        enumerate(("Sessions | up", "Ports", "Loops", "OSPF"), 2)]
    return Checked(Side("lab.yaml", "2026-12-27T09:00:00+00:00", live=True), checks, [
        Result(sessions, "leaf1", "failed", ("BGP neighbour 10.0.0.1: state is idle, not "
                                             "established", "no BGP neighbour 10.0.0.2")),
        Result(ports, "leaf1", "passed"), Result(loops, "leaf1", "passed"),
        Result(sessions, "r1", "passed"),
        Result(ports, "r1", "failed", (f"interface Et1: description is {HOSTILE}, not x",)),
        Result(ospf, "r1", "skipped", ("ospf is not supported: % Invalid input",)),
        Result(sessions, "spine1", "not_checked", ("not read: timed out",)),
        Result(loops, "spine1", "skipped", ("ospf is not supported: % Invalid input",)),
        Result(ports, "spine1", "not_checked", ("not read: timed out",))])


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


# Checks


def test_checks_as_text(checked):
    lines = report.text(None, checked).splitlines()
    assert lines[:4] == [
        "failed   Sessions | up (1 of 3 devices)",
        "    leaf1  BGP neighbour 10.0.0.1: state is idle, not established",
        "    leaf1  no BGP neighbour 10.0.0.2",
        "failed   Ports (1 of 3 devices)"]
    assert lines[5:] == [
        "passed   Loops (skipped on 1 device)", "skipped  OSPF", "",
        "Not checked:", "spine1  2 checks: not read: timed out", "",
        "2 of 4 checks failed."]


def some(checked, *outcomes):
    """The same checks, with only the results that went one of these ways."""
    results = [result for result in checked.results if result.outcome in outcomes]
    return Checked(checked.side, checked.checks, results)


@pytest.mark.parametrize(("outcomes", "verdict", "says"), [
    (("passed", "skipped"), "passed", "All 4 checks passed"),
    (("skipped",), "passed", "All 2 checks passed"),
    (("passed", "not_checked"), "incomplete", "2 of 3 checks could not be completed"),
    (("failed", "not_checked"), "failed", "2 of 2 checks failed"),
    ((), "incomplete", "Nothing was checked"),
])
def test_the_verdict_on_checks(checked, outcomes, verdict, says):
    few = some(checked, *outcomes)
    assert (few.verdict, report.headline(None, few)) == (verdict, says)
    assert says in report.text(None, few)


def test_one_check_is_not_one_of_one(checked):
    for outcome, says in (("passed", "The check passed"), ("failed", "The check failed"),
                          ("not_checked", "The check could not be completed")):
        few = some(checked, outcome)
        few.results = few.results[:1]
        assert report.headline(None, few) == says


def test_checks_as_junit(checked, found):
    root = ElementTree.fromstring(report.junit(None, checked))
    assert root.attrib == {"name": "pynsv", "tests": "9", "failures": "2", "errors": "2",
                           "skipped": "2"}
    case = root[0][0]
    assert case.attrib == {"classname": "leaf1", "name": "leaf1 Sessions | up",
                           "file": "net/checks.yaml", "line": "2"}
    assert case[0].get("message") == (
        "BGP neighbour 10.0.0.1: state is idle, not established and 1 more")
    assert case[0].text == ("BGP neighbour 10.0.0.1: state is idle, not established\n"
                            "no BGP neighbour 10.0.0.2")
    assert root[1][1][0].get("message", "").endswith(", not x")         # nothing "and 0 more"
    assert [node.tag for suite in root for case in suite for node in case] == [
        "failure", "failure", "skipped", "error", "skipped", "error"]
    read = {suite.get("timestamp") for suite in root}
    assert read == {"2026-12-27T09:00:00+00:00"} and "timestamp" not in report.junit(
        None, Checked(Side("old.json", ""), checked.checks, checked.results))
    # Beside a comparison: one suite for each device, with the checks first.
    both = ElementTree.fromstring(report.junit(found, checked))
    assert [suite.get("name") for suite in both] == ["leaf1", "r1", "spine1"]
    assert [case.get("name") for case in both[0]] == [
        "leaf1 Sessions | up", "leaf1 Ports", "leaf1 Loops", "leaf1 interfaces", "leaf1 ospf"]
    assert (both.get("tests"), both.get("failures"), both.get("errors")) == ("14", "3", "4")


def test_a_check_with_the_name_of_a_table_is_another_test(checked, found):
    check = Check("interfaces", "checks.yaml", 2, ())
    same = Checked(checked.side, [check], [Result(check, "leaf1", "passed")])
    names = [case.get("name") for case in
             ElementTree.fromstring(report.junit(found, same)).iter("testcase")]
    assert names[:3] == ["leaf1 interfaces", "leaf1 interfaces (baseline)", "leaf1 ospf"]
    assert len(names) == len(set(names))


def test_junit_never_passes_with_nothing_checked(checked):
    (case,) = ElementTree.fromstring(report.junit(None, some(checked))).iter("testcase")
    assert [node.tag for node in case] == ["error"]


def test_checks_as_markdown(checked, found):
    lines = report.markdown(None, checked).splitlines()
    assert lines[0] == "## pyNSV: 2 of 4 checks failed"
    assert lines[2] == ("Checked the devices in `lab.yaml` (read 27 December 2026, 09:00 UTC) "
                        "against `checks.yaml`.")
    rows = [line for line in lines if line.startswith("|")]
    assert {len(cells(row)) for row in rows} == {3}
    assert cells(rows[2])[0].strip() == "`Sessions \\| up`"
    assert cells(rows[7]) == [" `spine1` ", " `2 checks` ", " `not read: timed out` "]
    assert lines[-1] == "Passed: `Loops`."
    saved = Checked(Side("old.json", "2026-12-07T09:05:00"), checked.checks, checked.results)
    assert "Checked `old.json` (7 December 2026, 09:05) against `checks.yaml`." in report.markdown(
        None, saved)
    saved.side = Side("old.json", "")
    assert "Checked `old.json` against `checks.yaml`." in report.markdown(None, saved)
    both = report.markdown(found, checked)
    assert both.startswith("## pyNSV: 2 of 4 checks failed, 2 changes on 1 device\n")
    assert both.index("Checked the devices") < both.index("Compared `before.json`")


def test_checks_as_html(checked, found):
    for page, title in ((Page(report.html(None, checked)), "2 of 4 checks failed"),
                        (Page(report.html(found, checked)),
                         "2 of 4 checks failed, 2 changes on 1 device")):
        said = "".join(page.said)
        assert page.open == [] and "script" not in page.tags
        assert title in said and "<script>alert(1)</script>" in said
    # A change is what counts at the top when every check passed.
    assert ">Changed</span>" in report.html(found, some(checked, "passed"))


def tiles(page):
    return re.findall(r'<dt>(.+?)</dt><dd class="big">(.+?)</dd><dd class="note">(.+?)</dd>', page)


def cards(page):
    """The title of each part of the page, and the rows under it."""
    return {title: [tuple(re.findall(r"<td.*?>(.*?)</td>", row))
                    for row in re.findall(r"<tr>(<td.*?)</tr>", body, re.S)]
            for title, body in re.findall(r"<h2>(.*?)</h2>(.*?)</section>", page, re.S)}


def test_what_the_page_says_of_checks(checked, found):
    page = report.html(None, checked)
    assert ">Failed</span>" in page
    assert ("<p>Checked the devices in <code>lab.<wbr>yaml</code> (read 27 December 2026, "
            "09:00 UTC) against <code>checks.<wbr>yaml</code>.</p>") in page
    assert tiles(page) == [("Checks failed", "2 of 4", "on leaf1, r1"),
                           ("Not checked", "2", "spine1"), ("Devices", "3", "&nbsp;")]
    shown = cards(page)
    assert list(shown) == [
        "Sessions | up <small>failed on 1 of 3 devices, checks.yaml, line 2</small>",
        "Ports <small>failed on 1 of 3 devices, checks.yaml, line 3</small>",
        "Not checked", "Passed"]
    assert shown["Not checked"] == [("spine1", "2 checks", "not read: timed out")]
    assert shown["Passed"] == [("Loops", "1, skipped on 1 without the feature"),
                               ("OSPF", "skipped on 1 without the feature")]
    good = report.html(None, some(checked, "passed"))
    assert ">Passed</span>" in good
    assert tiles(good) == [("Checks failed", "0 of 3", "&nbsp;"), ("Not checked", "0", "&nbsp;"),
                           ("Devices", "2", "&nbsp;")]
    assert cards(good) == {"Passed": [("Sessions | up", "1"), ("Ports", "1"), ("Loops", "1")]}
    alone = some(checked, "failed")
    assert "Ports <small>failed on 1 device, checks.yaml, line 3</small>" in cards(
        report.html(None, alone))


def test_what_the_page_says_of_a_comparison(checked, found, nothing):
    page = report.html(found, checked)
    assert [label for label, _, _ in tiles(page)] == [
        "Checks failed", "Not checked", "Changes", "Devices changed", "Error counters up",
        "Not compared"]
    assert page.index("<p>Checked the devices") < page.index("<p>Compared <code>before")
    # Every link at the top goes to a part of the page.
    links = re.findall(r'href="#(.+?)"', page)
    assert links and links == re.findall(r'<section class="card" id="(.+?)">', page)
    assert "Nothing changed in what was compared" not in page + report.html(nothing)
    quiet = compare(snap(a={"features": {"bgp": {"neighbors": {}}}}, b={}),
                    snap(a={"features": {"bgp": {"neighbors": {}}}}))
    assert "<p>Nothing changed in what was compared.</p>" in report.html(quiet)


def test_the_headline_of_both(checked):
    good = some(checked, "passed")
    same = {"features": {"bgp": {"neighbors": {}}}}
    for after, says in ((snap(a=same, b=same), "no changes"),
                        (snap(a=same), "not everything was compared"),
                        (snap(c=same), "nothing was compared")):
        assert report.headline(compare(snap(a=same, b=same), after), good) == (
            f"All 3 checks passed, {says}")


def test_checks_as_json(checked, found):
    answer = json.loads(report.as_json(None, checked))
    assert answer.keys() == {"pynsv_version", "checks"}
    data = answer["checks"]
    assert (data["verdict"], data["read"]["live"]) == ("failed", True)
    assert data["summary"] == {"failed": 2, "not_checked": 2, "passed": 3, "skipped": 2}
    assert data["results"][4] == {
        "check": "Ports", "device": "r1", "outcome": "failed", "file": "net/checks.yaml",
        "line": 3, "why": [f"interface Et1: description is {HOSTILE}, not x"]}
    both = json.loads(report.as_json(found, checked))
    assert (both["verdict"], both["checks"]) == ("changed", data)


def test_a_check_that_fails_everywhere_is_cut_and_says_so(checked, monkeypatch):
    check = checked.checks[0]
    many = Checked(checked.side, [check], [
        Result(check, name, "failed", tuple(f"no route 10.{n}.0.0/16" for n in range(400)))
        for name in ("a", "b")])
    assert "\n    ... and 600 more\n" in report.text(None, many)
    assert report.junit(None, many).count("... and 200 more") == 2
    assert "\n300 more not listed here. The JSON report has them all.\n" in report.markdown(
        None, many)
    assert "<p>300 more not listed here." in report.html(None, many)
    monkeypatch.setattr(_html, "MAX_ROWS", 100)
    assert report.html(None, many).count("<tr>") == 101


def test_checks_that_were_not_made_are_cut_and_it_says_so(checked):
    (check,) = checked.checks[:1]
    for number, more in ((500, ""), (501, "\n1 more not listed here.\n")):
        many = Checked(checked.side, [check], [
            Result(check, f"r{n}", "not_checked", ("not read",)) for n in range(number)])
        assert ("more" in report.markdown(None, many)) == bool(more)
        assert more in report.markdown(None, many)
    one = Checked(checked.side, [check], [Result(check, "r1", "not_checked", ("not read",))])
    assert "\nr1  Sessions | up: not read\n" in report.text(None, one)


@pytest.mark.parametrize("number", [200, 500])
def test_a_list_that_just_fits_is_not_cut(checked, number):
    (check,) = checked.checks[:1]
    full = Checked(checked.side, [check], [
        Result(check, "a", "failed", tuple(f"no route 10.{n}.0.0/16" for n in range(number)))])
    kinds = ("text", "junit", "markdown", "html") if number == 200 else ("markdown", "html")
    for kind in kinds:
        said = report.FORMATS[kind](None, full)
        assert "... and" not in said and "more not listed" not in said

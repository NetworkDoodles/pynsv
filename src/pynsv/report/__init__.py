"""Say how two snapshots compare, and how a set of checks went: for a terminal, for people,
and for a CI system.

    text        what the command line prints
    junit       JUnit XML, which GitLab, Jenkins and most other CI systems show as tests
    markdown    a GitHub job summary, a merge request comment, a ticket
    html        one page with nothing to load, to keep as an artifact or send on
    json        everything, for a program to read

A report holds a comparison, a set of checks or both, and always names what couldn't be
compared or checked. Most of what it quotes was typed or sent by a device (a description, a
neighbour's name, an error), so every format escapes its text.
"""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .. import __version__
from .._words import count
from ..checks import Check, Checked
from ..compare import Comparison, Side, Table, as_row
from ..models import MODELS
from ..snapshot import Change, render
from . import _checks
from ._words import clean, code, rows, short, shown, when

__all__ = ["FORMATS", "as_json", "format_of", "headline", "html", "junit", "markdown", "text",
           "when", "why", "write"]

# How much of a very large difference a report lists. The JSON report is never cut.
MAX_LINES = 200     # changes in one JUnit test
MAX_ROWS = 500      # rows in a Markdown report: a GitHub job summary takes 1 MiB


def headline(found: Comparison | None, checked: Checked | None = None) -> str:
    """The answer in one line."""
    said = [_checks.headline(checked)] if checked else []
    if found and found.changes:
        devices = {change.device for change in found.changes}
        said.append(f"{count(len(found.changes), 'change')} on {count(len(devices), 'device')}")
    elif found and found.verdict == "unchanged":
        said.append("No changes")
    elif found:
        said.append("Not everything was compared" if found.compared else "Nothing was compared")
    return ", ".join([said[0], *(one[0].lower() + one[1:] for one in said[1:])])


_STATE = {"absent": "not", "not_collected": "not collected", "not_supported": "not supported"}


def why(table: Table, found: Comparison) -> str:
    """Why a table wasn't compared, in a sentence."""
    if table.model_changed:
        return table.detail
    where: dict[str, list[str]] = {}
    for state, side in ((table.before, found.before), (table.after, found.after)):
        if state != "read":
            # A device that left the testbed is not in it, however recently it was read.
            place = f"in {side.name}" if state == "absent" else side.where
            where.setdefault(_STATE.get(state, "not read"), []).append(place)
    sentence = " and ".join(f"{state} {' or '.join(places)}" for state, places in where.items())
    detail = " ".join(table.detail.split()).removeprefix(f"{table.device}: ")
    return f"{sentence}: {detail}" if detail else sentence


def ignored(found: Comparison) -> str:
    """The fields that differed and were left out, such as an error counter that fell."""
    return ", ".join(f"{name} ({feature})" for feature, names in sorted(found.left_out.items())
                     for name in sorted(names))


def place(change: Change) -> tuple[str, str]:
    """Which record changed, and which field of it. The field is empty for a whole record."""
    if change.feature in MODELS:
        return (change.path[1] if len(change.path) > 1 else "", ".".join(change.path[2:]))
    # Genie's output has no fixed shape: the last key is the field, the rest say where it is.
    return " / ".join(change.path[:-1]), change.path[-1] if change.path else ""


def sides(change: Change) -> tuple[str, str]:
    """Before and after, where a record that came or went has only one of them."""
    return ("none" if change.kind == "added" else shown(change.before),
            "removed" if change.kind == "removed" else shown(change.after))


def text(found: Comparison | None, checked: Checked | None = None) -> str:
    said = [_checks.text(checked)] if checked else []
    if found:
        said += [f"Compared with {found.before.name}:"] if checked else []
        said.append(_compared(found))
    return clean("\n\n".join(said))


def _compared(found: Comparison) -> str:
    if found.changes or found.verdict == "unchanged":
        lines = [render(found.changes)]
    else:
        lines = ["No changes in what was compared." if found.compared else "Nothing was compared."]
    if found.gaps:
        lines += ["", "Not compared:"]
        lines += [f"{f'{gap.device}  {gap.name}'.rstrip()}: {why(gap, found)}"
                  for gap in found.gaps]
    if found.left_out:
        lines += ["", f"Differed but left out: {ignored(found)}. --include-volatile lists them."]
    return "\n".join(lines)


def as_json(found: Comparison | None, checked: Checked | None = None) -> str:
    """What was compared, and under ``checks`` what was checked."""
    return json.dumps({"pynsv_version": __version__,
                       **(_as_data(found) if found else {}),
                       **({"checks": _checks.as_data(checked)} if checked else {})}, indent=2)


def _as_data(found: Comparison) -> dict[str, Any]:
    """The same names the MCP server uses, plus the full path of every change."""
    changes = [as_row(change) | {"path": list(change.path)} for change in found.changes]
    return {
        "verdict": found.verdict,
        "complete": found.complete,
        "before": {"name": found.before.name, "created": found.before.created},
        "after": {"name": found.after.name, "created": found.after.created,
                  "live": found.after.live},
        "compared": found.compared,
        "summary": {"changes": len(changes),
                    **{f"by_{key}": dict(Counter(row[key] for row in changes))
                       for key in ("device", "feature", "kind")}},
        "changes": changes,
        "ignored_fields": {feature: sorted(names)
                           for feature, names in sorted(found.left_out.items())},
        "not_compared": [
            {"device": table.device, "feature": table.name or None, "before": table.before,
             "after": table.after, "gap": table.gap, "detail": why(table, found)}
            for table in found.tables if not table.compared]}


@dataclass(frozen=True)
class _Case:
    """One test in a JUnit report. ``tag`` is how it went. Empty is a pass."""

    device: str
    name: str
    tag: str = ""
    kind: str = ""
    message: str = ""
    lines: tuple[str, ...] = ()
    check: Check | None = None


def _tables(found: Comparison) -> Iterable[_Case]:
    """A change is a failure. Something that couldn't be compared is an error, and a feature
    the device has never had is skipped."""
    if not found.tables:
        yield _Case("pynsv", "comparison", "error", "not_compared", "neither snapshot holds a "
                    "device", ("neither snapshot holds a device",))
    for table in found.tables:
        if table.changes:
            yield _Case(table.device, table.name, "failure", "changed",
                        count(len(table.changes), "change"), tuple(map(str, table.changes)))
        elif not table.compared:
            said = why(table, found)
            yield _Case(table.device, table.name, "error" if table.gap else "skipped",
                        "not_compared", said, (said,))
        else:
            yield _Case(table.device, table.name)


def _made(checked: Checked) -> Iterable[_Case]:
    tags = {"failed": "failure", "not_checked": "error", "skipped": "skipped", "passed": ""}
    if not checked.results:
        yield _Case("pynsv", "checks", "error", "not_checked", "nothing was checked",
                    ("nothing was checked",))
    for result in checked.results:
        first = result.why[0] if result.why else ""
        more = f" and {len(result.why) - 1:,} more" if len(result.why) > 1 else ""
        yield _Case(result.device, result.check.name, tags[result.outcome], result.outcome,
                    f"{short(first)}{more}", result.why, result.check)


def junit(found: Comparison | None, checked: Checked | None = None) -> str:
    """One test for every check on every device, and for every table that was compared, so a
    pipeline shows which passed and not only how many.

    GitLab shows the text of a failure and drops its attributes, so the text says everything.
    """
    cases = list(_made(checked)) if checked else []
    names = {(case.device, case.name) for case in cases}
    for case in _tables(found) if found else ():
        # A check can be called "bgp" too, and two tests with one name are the same test.
        cases.append(replace(case, name=f"{case.name} (baseline)")
                     if (case.device, case.name) in names else case)
    read = checked.side if checked else found.after if found else Side("")
    root = ElementTree.Element("testsuites", name="pynsv")
    for device in dict.fromkeys(case.device for case in cases):
        mine = [case for case in cases if case.device == device]
        suite = ElementTree.SubElement(root, "testsuite", name=clean(device), tests=str(len(mine)))
        for key, tag in (("failures", "failure"), ("errors", "error"), ("skipped", "skipped")):
            suite.set(key, str(sum(case.tag == tag for case in mine)))
        if read.created:
            suite.set("timestamp", read.created)
        for case in mine:
            # The device is in the name too: GitLab lists failed tests by name alone, and
            # takes two tests with one name for the same test.
            node = ElementTree.SubElement(suite, "testcase", classname=clean(device),
                                          name=clean(f"{device} {case.name}".rstrip()))
            if case.check:      # GitLab links the file from the test
                node.set("file", clean(case.check.file))
                node.set("line", str(case.check.line))
            if case.tag:
                lines = [short(line, 1000) for line in case.lines[:MAX_LINES]]
                if len(case.lines) > MAX_LINES:
                    lines.append(f"... and {len(case.lines) - MAX_LINES:,} more")
                said = ElementTree.SubElement(node, case.tag, type=case.kind,
                                              message=clean(case.message))
                said.text = clean("\n".join(lines))
    for key in ("tests", "failures", "errors", "skipped"):
        root.set(key, str(sum(int(suite.get(key, "0")) for suite in root)))
    ElementTree.indent(root)
    return ElementTree.tostring(root, encoding="utf-8", xml_declaration=True).decode()


def compared_line(found: Comparison, quote: Callable[[str], str]) -> str:
    """Which two states were compared, and when each was read."""
    def side(one: Side) -> str:
        said = f"the devices in {quote(one.name)}" if one.live else quote(one.name)
        return f"{said} ({'read ' if one.live else ''}{when(one)})" if when(one) else said
    return f"{side(found.before)} with {side(found.after)}"


def markdown(found: Comparison | None, checked: Checked | None = None) -> str:
    lines = [f"## pyNSV: {headline(found, checked)}"]
    if checked:
        lines += ["", *_checks.markdown(checked)]
    if found:
        lines += ["", *_differences(found)]
    return "\n".join(lines) + "\n"


def _differences(found: Comparison) -> list[str]:
    lines = [f"Compared {compared_line(found, code)}."]
    if found.changes:
        body = []
        for change in found.changes[:MAX_ROWS]:
            record, name = place(change)
            before, after = sides(change)
            body.append((code(change.device), code(change.feature), code(record), code(name),
                         code(before), code(after)))
        lines += ["", *rows(("Device", "Feature", "Record", "Field", "Before", "After"), body)]
        if len(found.changes) > MAX_ROWS:
            lines += ["", f"{len(found.changes) - MAX_ROWS:,} more not listed here. "
                          "The JSON report has them all."]
    if found.gaps:
        body = [(code(gap.device), code(gap.name) or "all", code(short(why(gap, found))))
                for gap in found.gaps[:MAX_ROWS]]
        lines += ["", "### Not compared", "", *rows(("Device", "Feature", "Why"), body)]
        if len(found.gaps) > MAX_ROWS:
            lines += ["", f"{len(found.gaps) - MAX_ROWS:,} more not listed here."]
    if found.left_out:
        lines += ["", f"Differed but left out: {code(ignored(found))}. "
                      "`--include-volatile` lists them."]
    return lines


def html(found: Comparison | None, checked: Checked | None = None) -> str:
    from ._html import page
    return page(found, checked)


FORMATS: dict[str, Callable[[Comparison | None, Checked | None], str]] = {
    "text": text, "junit": junit, "markdown": markdown, "html": html, "json": as_json}
_SUFFIXES = {".txt": "text", ".xml": "junit", ".md": "markdown", ".html": "html", ".htm": "html",
             ".json": "json"}


def format_of(path: str | Path) -> str:
    """The format a file name asks for."""
    try:
        return _SUFFIXES[Path(path).suffix.lower()]
    except KeyError:
        raise ValueError(f"can't tell what kind of report '{path}' should be. End its name in "
                         ".xml (JUnit), .md, .html, .json or .txt") from None


def write(found: Comparison | None, path: str | Path, checked: Checked | None = None) -> None:
    """Write a report in the format its name asks for."""
    said = FORMATS[format_of(path)](found, checked)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(said.rstrip("\n") + "\n", encoding="utf-8")

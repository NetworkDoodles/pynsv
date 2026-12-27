"""Say how two snapshots compare: for a terminal, for people, and for a CI system.

    text        what the command line prints
    junit       JUnit XML, which GitLab, Jenkins and most other CI systems show as tests
    markdown    a GitHub job summary, a merge request comment, a ticket
    html        one page with nothing to load, to keep as an artifact or send on
    json        everything, for a program to read

A report always names what couldn't be compared. Most of what it quotes was typed or
sent by a device (a description, a neighbour's name, an error), so every format escapes
its text.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from .. import __version__
from ..compare import Comparison, Side, Table, as_row
from ..models import MODELS
from ..snapshot import Change, render

__all__ = ["FORMATS", "as_json", "format_of", "headline", "html", "junit", "markdown", "text",
           "why", "write"]

# How much of a very large difference a report lists. The JSON report is never cut.
MAX_LINES = 200     # changes in one JUnit test
MAX_ROWS = 500      # rows in a Markdown report: a GitHub job summary takes 1 MiB
MAX_VALUE = 160     # characters of one value

# What XML can't hold, escaped or not, and what does no good in the other formats either.
_UNPRINTABLE = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def clean(text: str) -> str:
    return _UNPRINTABLE.sub("\ufffd", text)


def count(number: int, noun: str) -> str:
    return f"{number:,} {noun}{'' if number == 1 else 's'}"


def headline(found: Comparison) -> str:
    """The answer in one line."""
    if found.changes:
        devices = {change.device for change in found.changes}
        return f"{count(len(found.changes), 'change')} on {count(len(devices), 'device')}"
    if found.verdict == "unchanged":
        return "No changes"
    return "Not everything was compared" if found.compared else "Nothing was compared"


def when(side: Side) -> str:
    """The time a side was read, as a person writes it. Empty if the snapshot doesn't say."""
    try:
        at = datetime.fromisoformat(side.created)
    except ValueError:
        return ""
    at = at.astimezone(UTC) if at.tzinfo else at
    return f"{at.day} {at:%B %Y, %H:%M}{' UTC' if at.tzinfo else ''}"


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


def shown(value: Any) -> str:
    """A value as a person would write it, on one line."""
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict):
        kept = {k: v for k, v in value.items() if v is not None and v != [] and v != {}}
        out = ", ".join(f"{k}: {shown(v)}" for k, v in kept.items()) or "empty"
    elif isinstance(value, list):
        out = ", ".join(shown(v) for v in value) or "empty"
    else:
        out = str(value)
    out = " ".join(clean(out).split())
    return out if len(out) <= MAX_VALUE else out[:MAX_VALUE - 3] + "..."


def sides(change: Change) -> tuple[str, str]:
    """Before and after, where a record that came or went has only one of them."""
    return ("none" if change.kind == "added" else shown(change.before),
            "removed" if change.kind == "removed" else shown(change.after))


def text(found: Comparison) -> str:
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
    return clean("\n".join(lines))


def as_json(found: Comparison) -> str:
    """The same names the MCP server uses, plus the full path of every change."""
    changes = [as_row(change) | {"path": list(change.path)} for change in found.changes]
    return json.dumps({
        "pynsv_version": __version__,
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
            for table in found.tables if not table.compared],
    }, indent=2)


def junit(found: Comparison) -> str:
    """One test per device and feature, so a pipeline shows which passed, not only a count.

    A change is a failure. Something that couldn't be compared is an error, and a feature
    the device has never had is skipped. GitLab shows the text of a failure and drops its
    attributes, so the text says everything.
    """
    root = ElementTree.Element("testsuites", name="pynsv")
    tables = found.tables
    if not tables:
        tables = [Table("pynsv", "comparison", "absent", "absent")]
    for device in dict.fromkeys(table.device for table in tables):
        mine = [table for table in tables if table.device == device]
        suite = ElementTree.SubElement(
            root, "testsuite", name=clean(device), tests=str(len(mine)),
            failures=str(sum(bool(table.changes) for table in mine)),
            errors=str(sum(table.gap for table in mine)),
            skipped=str(sum(not table.compared and not table.gap for table in mine)))
        if found.after.created:
            suite.set("timestamp", found.after.created)
        for table in mine:
            # The device is in the name too: GitLab lists failed tests by name alone, and
            # takes two tests with one name for the same test.
            case = ElementTree.SubElement(suite, "testcase", classname=clean(device),
                                          name=clean(f"{device} {table.name}".rstrip()))
            if table.changes:
                lines = [_short(str(change), 1000) for change in table.changes[:MAX_LINES]]
                if len(table.changes) > MAX_LINES:
                    lines.append(f"... and {len(table.changes) - MAX_LINES:,} more")
                node = ElementTree.SubElement(
                    case, "failure", type="changed",
                    message=count(len(table.changes), "change"))
                node.text = clean("\n".join(lines))
            elif not table.compared:
                said = clean(why(table, found) if found.tables else
                             "neither snapshot holds a device")
                node = ElementTree.SubElement(case, "error" if table.gap else "skipped",
                                              type="not_compared", message=said)
                node.text = said
    for key in ("tests", "failures", "errors", "skipped"):
        root.set(key, str(sum(int(suite.get(key, "0")) for suite in root)))
    ElementTree.indent(root)
    return ElementTree.tostring(root, encoding="utf-8", xml_declaration=True).decode()


def _code(value: str) -> str:
    """Text as Markdown code: nothing in it is formatting, a link or the end of the cell."""
    value = " ".join(clean(value).split()).replace("|", "\\|")
    longest = max((len(run) for run in re.findall("`+", value)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if value.startswith("`") or value.endswith("`") else ""
    return f"{fence}{pad}{value}{pad}{fence}" if value else ""


def _rows(head: tuple[str, ...], rows: list[tuple[str, ...]]) -> list[str]:
    lines = [head, ("---",) * len(head), *rows]
    return ["| " + " | ".join(line) + " |" for line in lines]


def compared_line(found: Comparison, quote: Callable[[str], str]) -> str:
    """Which two states were compared, and when each was read."""
    def side(one: Side) -> str:
        said = f"the devices in {quote(one.name)}" if one.live else quote(one.name)
        return f"{said} ({'read ' if one.live else ''}{when(one)})" if when(one) else said
    return f"{side(found.before)} with {side(found.after)}"


def markdown(found: Comparison) -> str:
    lines = [f"## pyNSV: {headline(found)}", "", f"Compared {compared_line(found, _code)}."]
    if found.changes:
        rows = []
        for change in found.changes[:MAX_ROWS]:
            record, name = place(change)
            before, after = sides(change)
            rows.append((_code(change.device), _code(change.feature), _code(record), _code(name),
                         _code(before), _code(after)))
        lines += ["", *_rows(("Device", "Feature", "Record", "Field", "Before", "After"), rows)]
        if len(found.changes) > MAX_ROWS:
            lines += ["", f"{len(found.changes) - MAX_ROWS:,} more not listed here. "
                          "The JSON report has them all."]
    if found.gaps:
        rows = [(_code(gap.device), _code(gap.name) or "all", _code(_short(why(gap, found))))
                for gap in found.gaps[:MAX_ROWS]]
        lines += ["", "### Not compared", "", *_rows(("Device", "Feature", "Why"), rows)]
        if len(found.gaps) > MAX_ROWS:
            lines += ["", f"{len(found.gaps) - MAX_ROWS:,} more not listed here."]
    if found.left_out:
        lines += ["", f"Differed but left out: {_code(ignored(found))}. "
                      "`--include-volatile` lists them."]
    return "\n".join(lines) + "\n"


def _short(said: str, most: int = 400) -> str:
    return said if len(said) <= most else said[:most - 3] + "..."


def html(found: Comparison) -> str:
    from ._html import page
    return page(found)


FORMATS: dict[str, Callable[[Comparison], str]] = {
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


def write(found: Comparison, path: str | Path) -> None:
    """Write a report in the format its name asks for."""
    render_as = FORMATS[format_of(path)]
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(render_as(found).rstrip("\n") + "\n", encoding="utf-8")

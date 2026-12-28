"""The checks' part of a report: which passed, which failed and why, and which weren't made."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .._words import count
from ..checks.reader import Check
from ..checks.runner import Checked, Outcome, Result
from ._words import code, rows, short, when

MAX_LINES = 200     # reasons listed for one check
MAX_ROWS = 500      # rows in a Markdown table

SAID: dict[Outcome, str] = {"failed": "failed", "not_checked": "not checked", "passed": "passed",
                            "skipped": "skipped"}


@dataclass(frozen=True)
class Line:
    """One check, over all the devices it is for. It failed if it failed on any of them."""

    check: Check
    results: tuple[Result, ...]

    @property
    def outcome(self) -> Outcome:
        there = {result.outcome for result in self.results}
        return next(outcome for outcome in SAID if outcome in there)

    @property
    def mine(self) -> list[Result]:
        """The devices that made it that."""
        return [result for result in self.results if result.outcome == self.outcome]

    @property
    def where(self) -> str:
        """On how many devices, or on which it was skipped. Empty if they all went the same."""
        if len(self.mine) == len(self.results):
            return ""
        if self.outcome == "passed":
            return f"skipped on {count(len(self.results) - len(self.mine), 'device')}"
        return f"{len(self.mine):,} of {count(len(self.results), 'device')}"


def by_check(checked: Checked) -> list[Line]:
    """One line for each check, in the order they are written."""
    found: dict[str, list[Result]] = {check.name: [] for check in checked.checks}
    for result in checked.results:
        found[result.check.name].append(result)
    return [Line(check, tuple(found[check.name])) for check in checked.checks if found[check.name]]


def headline(checked: Checked) -> str:
    lines = by_check(checked)
    outcomes = Counter(line.outcome for line in lines)
    if not lines:
        return "Nothing was checked"
    for outcome, said in (("failed", "failed"), ("not_checked", "could not be completed")):
        if outcomes[outcome]:
            return (f"{outcomes[outcome]:,} of {len(lines):,} checks {said}" if len(lines) > 1
                    else f"The check {said}")
    return f"All {len(lines):,} checks passed" if len(lines) > 1 else "The check passed"


def missed(checked: Checked) -> list[tuple[str, str, str]]:
    """What wasn't checked: the device, the checks and why. Each reason is given once."""
    found: dict[tuple[str, tuple[str, ...]], list[str]] = {}
    for result in checked.having("not_checked"):
        found.setdefault((result.device, result.why), []).append(result.check.name)
    return [(device, names[0] if len(names) == 1 else count(len(names), "check"), "; ".join(why))
            for (device, why), names in found.items()]


def text(checked: Checked) -> str:
    lines = by_check(checked)
    wide = max((len(SAID[line.outcome]) for line in lines), default=0)
    said = []
    for line in lines:
        said.append(f"{SAID[line.outcome]:<{wide}}  {line.check.name}"
                    + (f" ({line.where})" if line.where else ""))
        if line.outcome == "failed":
            why = [f"    {result.device}  {short(reason, 1000)}"
                   for result in line.mine for reason in result.why]
            said += why[:MAX_LINES]
            if len(why) > MAX_LINES:
                said.append(f"    ... and {len(why) - MAX_LINES:,} more")
    if unmade := missed(checked):
        said += ["", "Not checked:"]
        said += [f"{device}  {name}: {why}" for device, name, why in unmade]
    return "\n".join([*said, "", f"{headline(checked)}."]).lstrip("\n")


def checked_line(checked: Checked, quote: Callable[[str], str]) -> str:
    """What was checked, and against which files."""
    side = checked.side
    what = f"the devices in {quote(side.name)}" if side.live else quote(side.name)
    at = f" ({'read ' if side.live else ''}{when(side)})" if when(side) else ""
    return f"{what}{at} against {', '.join(quote(Path(file).name) for file in checked.files)}"


def markdown(checked: Checked) -> list[str]:
    lines = [f"Checked {checked_line(checked, code)}."]
    failed = [(code(line.check.name), code(result.device), code(short(reason)))
              for line in by_check(checked) if line.outcome == "failed"
              for result in line.mine for reason in result.why]
    if failed:
        lines += ["", *rows(("Failed", "Device", "Why"), failed[:MAX_ROWS])]
        if len(failed) > MAX_ROWS:
            lines += ["", f"{len(failed) - MAX_ROWS:,} more not listed here. "
                          "The JSON report has them all."]
    if unmade := missed(checked):
        lines += ["", "### Not checked", "", *rows(
            ("Device", "Check", "Why"),
            [(code(device), code(name), code(short(why)))
             for device, name, why in unmade[:MAX_ROWS]])]
        if len(unmade) > MAX_ROWS:
            lines += ["", f"{len(unmade) - MAX_ROWS:,} more not listed here."]
    if passed := [code(line.check.name) for line in by_check(checked) if line.outcome == "passed"]:
        lines += ["", f"Passed: {', '.join(passed)}."]
    return lines


def as_data(checked: Checked) -> dict[str, Any]:
    outcomes = Counter(result.outcome for result in checked.results)
    side = checked.side
    return {
        "verdict": checked.verdict,
        "read": {"name": side.name, "created": side.created, "live": side.live},
        "summary": {outcome: outcomes[outcome] for outcome in SAID},
        "results": [{"check": result.check.name, "device": result.device,
                     "outcome": result.outcome, "why": list(result.why),
                     "file": result.check.file, "line": result.check.line}
                    for result in checked.results]}

"""The HTML report: one page with nothing to load, for an artifact, a mail or a ticket.

No scripts, and every value is escaped. Jenkins blocks the styles of an archived page
unless told otherwise, so the page has to read well without them.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from functools import cache
from html import escape
from importlib.resources import files

from .. import __version__
from .._words import count
from ..checks import Checked
from ..compare import Comparison
from ..snapshot import Change
from . import clean, compared_line, headline, ignored, place, sides, why
from ._checks import Line, by_check, checked_line, missed

MAX_CHANGES = 500       # listed per device, and per check
MAX_ROWS = 5000         # listed on the page, so a browser can still open it
MAX_NAMED = 6           # devices linked from the top of the page

_PILL = {"changed": ("cyan", "changed"), "added": ("green", "added"),
         "removed": ("red", "removed"), "rose": ("amber", "went up")}
# In order: what goes at the top is the first of these that holds for either half.
_VERDICT = {"failed": ("red", "Failed"), "changed": ("red", "Changed"),
            "incomplete": ("amber", "Incomplete"), "passed": ("green", "Passed"),
            "unchanged": ("green", "No changes")}

_STYLE = """
:root{color-scheme:dark;--page:#040a14;--card:#07111f;--line:#1d3a5c;--text:#c9e4f2;--strong:#fff;
--muted:#8aa8bf;--cyan:#3ad7ff;--green:#3ddc97;--amber:#ffb547;--red:#ff6b79;--brow:#ff5d6c}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--text);
font:15px/1.55 Inter,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1160px;margin:0 auto;padding:24px 20px 40px}
a{color:var(--cyan)}
h1,h2{color:var(--strong);font-family:Orbitron,Inter,system-ui,sans-serif;line-height:1.25;margin:0}
h1{font-size:30px}h2{font-size:18px;display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}
h2 small{color:var(--muted);font:500 13px Inter,system-ui,sans-serif}
header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
.logo{display:flex;align-items:center;gap:12px}
.name{fill:var(--strong)}.tick{fill:var(--cyan)}.brow{fill:var(--brow)}
.card,.tiles>div{background:var(--card);border:1px solid var(--line);border-radius:12px}
.card{padding:22px 24px;margin-top:18px}.card p{margin:10px 0 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;
margin:18px 0 0}
.tiles>div{padding:16px 18px}
dt,.note{color:var(--muted);font-size:13px}dd{margin:0}
.big{color:var(--strong);font:700 30px/1.3 Orbitron,Inter,system-ui,sans-serif}
.scroll{overflow-x:auto;margin-top:14px}
table{border-collapse:collapse;width:100%;min-width:640px}
th{color:var(--muted);font-size:12px;font-weight:600;letter-spacing:.06em;text-align:left;
text-transform:uppercase}
th,td{border-bottom:1px solid var(--line);padding:9px 14px 9px 0;vertical-align:top}
tr:last-child td{border-bottom:0}
.changes th{width:18%}.changes th:first-child,.changes th:last-child{width:11%}
.changes th:nth-child(2){width:19%}.changes th:nth-child(3){width:23%}
.failed th:first-child{width:20%}.passed th:last-child{width:34%}
code{font:13px/1.5 "JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
overflow-wrap:anywhere}
.after code{color:var(--strong)}
.pill{border:1px solid var(--line);border-radius:99px;color:var(--text);display:inline-block;
font-size:12px;font-weight:600;padding:2px 10px;white-space:nowrap}
.pill::before{background:var(--dot);border-radius:50%;content:"";display:inline-block;height:7px;
margin-right:7px;vertical-align:1px;width:7px}
.cyan{--dot:var(--cyan)}.green{--dot:var(--green)}.amber{--dot:var(--amber)}.red{--dot:var(--red)}
footer{color:var(--muted);font-size:13px;margin-top:22px}
@media print{:root{color-scheme:light;--page:#fff;--card:#fff;--line:#c4d3de;--text:#21384c;
--strong:#0a2138;--muted:#4f6a7e;--cyan:#0f86c2;--green:#12804f;--amber:#a86200;--red:#c21807;
--brow:#b81606}
body{font-size:12px}code{font-size:10.5px}main{max-width:none;padding:0}table{min-width:0}
.tiles{grid-template-columns:repeat(4,1fr)}tr,.tiles>div{break-inside:avoid}
.pill::before{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"""


@cache
def _logo() -> str:
    here = files("pynsv.report")
    emblem = base64.b64encode(here.joinpath("emblem.png").read_bytes()).decode()
    word = here.joinpath("wordmark.svg").read_text(encoding="utf-8").strip()
    return (f'<div class="logo"><img src="data:image/png;base64,{emblem}" alt="" width="48" '
            f'height="48">{word}</div>')


def _e(text: str) -> str:
    return escape(clean(text), quote=True)


def _code(text: str) -> str:
    """A value as the device or the model spells it. A long one breaks where it has a joint."""
    joints = re.sub(r"([.|/_,])(?=.)", r"\1<wbr>", _e(text))
    return f"<code>{joints}</code>" if text else ""


def _pill(look: tuple[str, str]) -> str:
    return f'<span class="pill {look[0]}">{look[1]}</span>'


def _tile(label: str, number: str, note: str = "") -> str:
    return (f'<div><dt>{label}</dt><dd class="big">{number}</dd>'
            f'<dd class="note">{note or "&nbsp;"}</dd></div>')


def _table(head: tuple[str, ...], rows: list[str], kind: str = "") -> str:
    titles = "".join(f'<th scope="col">{title}</th>' for title in head)
    return (f'<div class="scroll"><table class="{kind}"><thead><tr>{titles}</tr></thead>\n<tbody>\n'
            + "\n".join(rows) + "\n</tbody></table></div>")


def _change(change: Change) -> str:
    record, name = place(change)
    before, after = sides(change)
    return (f"<tr><td>{_e(change.feature)}</td><td>{_code(record)}</td><td>{_code(name)}</td>"
            f'<td>{_code(before)}</td><td class="after">{_code(after)}</td>'
            f"<td>{_pill(_PILL[change.kind])}</td></tr>")


def _named(names: list[str]) -> str:
    more = len(names) - MAX_NAMED
    return ", ".join(names[:MAX_NAMED]) + (f" and {more:,} more" if more > 0 else "")


@dataclass
class _Room:
    """How many more rows the page takes. A browser has to be able to open it."""

    left: int

    def take(self, rows: list[str], most: int) -> tuple[list[str], str]:
        """The rows to list, and what to say of the others."""
        listed = rows[:min(most, self.left)]
        self.left -= len(listed)
        cut = len(rows) - len(listed)
        return listed, (f"<p>{cut:,} more not listed here. The JSON report has them all.</p>"
                        if cut else "")


def _card(title: str, body: str, note: str = "", at: str = "") -> str:
    link = f' id="{at}"' if at else ""
    small = f" <small>{note}</small>" if note else ""
    return f'<section class="card"{link}><h2>{title}{small}</h2>{body}</section>'


def _check_tiles(checked: Checked) -> list[str]:
    lines = by_check(checked)
    failed = [line for line in lines if line.outcome == "failed"]
    unmade = missed(checked)
    devices = dict.fromkeys(result.device for line in failed for result in line.mine)
    return [_tile("Checks failed", f"{len(failed):,} of {len(lines):,}",
                  "on " + _named([_e(device) for device in devices]) if devices else ""),
            _tile("Not checked", f"{len(checked.having('not_checked')):,}",
                  _named(list(dict.fromkeys(_e(device) for device, _, _ in unmade))))]


def _checks(checked: Checked, room: _Room) -> list[str]:
    parts, lines = [], by_check(checked)
    for line in (line for line in lines if line.outcome == "failed"):
        rows, more = room.take(
            [f'<tr><td>{_e(result.device)}</td><td class="after">{_e(reason)}</td></tr>'
             for result in line.mine for reason in result.why], MAX_CHANGES)
        body = _table(("Device", "Why"), rows, "failed") if rows else ""
        parts.append(_card(_e(line.check.name), body + more,
                           f"failed on {line.where or count(len(line.mine), 'device')}, "
                           f"{_e(line.check.at)}"))
    if unmade := missed(checked):
        rows, more = room.take([f"<tr><td>{_e(device)}</td><td>{_e(name)}</td><td>{_e(why)}</td>"
                                "</tr>" for device, name, why in unmade], MAX_ROWS)
        parts.append(_card("Not checked", "<p>Nothing is known about these, so they don't count "
                           "as passed.</p>" + _table(("Device", "Check", "Why"), rows) + more))
    if fine := [line for line in lines if line.outcome in ("passed", "skipped")]:
        rows, more = room.take([_fine(line) for line in fine], MAX_ROWS)
        parts.append(_card("Passed", _table(("Check", "Devices"), rows, "passed") + more))
    return parts


def _fine(line: Line) -> str:
    """A check that passed. It was skipped where the device doesn't have what it is about."""
    skipped = sum(result.outcome == "skipped" for result in line.results)
    said = [f"{len(line.results) - skipped:,}"] if skipped < len(line.results) else []
    said += [f"skipped on {skipped:,} without the feature"] if skipped else []
    return f"<tr><td>{_e(line.check.name)}</td><td>{', '.join(said)}</td></tr>"


def _by_device(found: Comparison) -> dict[str, list[Change]]:
    changed: dict[str, list[Change]] = {}
    for change in found.changes:
        changed.setdefault(change.device, []).append(change)
    return changed


def _change_tiles(found: Comparison) -> list[str]:
    changed = _by_device(found)
    devices = {table.device for table in found.tables}
    rose = [change for change in found.changes if change.kind == "rose"]
    links = [f'{len(changes):,} on <a href="#d{at}">{_e(device)}</a>'
             for at, (device, changes) in enumerate(changed.items(), 1)]
    return [
        _tile("Changes", f"{len(found.changes):,}", _named(links)),
        _tile("Devices changed", f"{len(changed):,} of {len(devices):,}"),
        _tile("Error counters up", f"{len(rose):,}",
              _named([_e(name) for name in dict.fromkeys(place(c)[0] for c in rose)])),
        _tile("Not compared", f"{len(found.gaps):,}",
              _named([_e(device) for device in dict.fromkeys(gap.device for gap in found.gaps)]))]


def _changes(found: Comparison, room: _Room) -> list[str]:
    parts, changed = [], _by_device(found)
    for at, (device, changes) in enumerate(changed.items(), 1):
        rows, more = room.take([_change(change) for change in changes], MAX_CHANGES)
        table = _table(("Feature", "Record", "Field", "Before", "After", "Result"), rows,
                       "changes") if rows else ""
        parts.append(_card(_e(device), table + more, count(len(changes), "change"), f"d{at}"))
    if found.gaps:
        rows = [f"<tr><td>{_e(gap.device)}</td><td>{_e(gap.name) or 'all'}</td>"
                f"<td>{_e(why(gap, found))}</td></tr>" for gap in found.gaps]
        parts.append(_card("Not compared", "<p>Nothing is known about these, so they don't count "
                           "as unchanged.</p>" + _table(("Device", "Feature", "Why"), rows)))
    missed = {gap.device for gap in found.gaps}
    quiet = [device for device in dict.fromkeys(table.device for table in found.tables)
             if device not in changed and device not in missed]
    if quiet and changed:
        parts.append(_card("No changes",
                           f"<p>{', '.join(_e(device) for device in quiet)}</p>"))
    if found.left_out:
        parts.append(f"<p>Differed but left out: {_e(ignored(found))}. "
                     "<code>--include-volatile</code> lists them.</p>")
    return parts


def page(found: Comparison | None, checked: Checked | None = None) -> str:
    title, room = headline(found, checked), _Room(MAX_ROWS)
    about, tiles, parts = [], [], []
    if checked:
        about.append(f"<p>Checked {checked_line(checked, _code)}.</p>")
        tiles += _check_tiles(checked)
        parts += _checks(checked, room)
    if found:
        if found.verdict == "incomplete" and found.compared:
            about.append("<p>Nothing changed in what was compared.</p>")
        about.append(f"<p>Compared {compared_line(found, _code)}.</p>")
        tiles += _change_tiles(found)
        parts += _changes(found, room)
    elif checked:
        tiles.append(_tile("Devices", f"{len({one.device for one in checked.results}):,}"))
    verdicts = {half.verdict for half in (found, checked) if half}
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{_e(title)} | pyNSV</title>
<style>{_STYLE}</style>
</head>
<body>
<main>
<header>{_logo()}{_pill(next(look for name, look in _VERDICT.items() if name in verdicts))}</header>
<section class="card"><h1>{_e(title)}</h1>
{chr(10).join(about)}</section>
<dl class="tiles">{"".join(tiles)}</dl>
{chr(10).join(parts)}
<footer>Made with <a href="https://pynsv.readthedocs.io" rel="noreferrer">pyNSV</a> {__version__},
which only sends show commands.</footer>
</main>
</body>
</html>
"""

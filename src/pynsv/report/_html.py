"""The HTML report: one page with nothing to load, for an artifact, a mail or a ticket.

No scripts, and every value is escaped. Jenkins blocks the styles of an archived page
unless told otherwise, so the page has to read well without them.
"""
from __future__ import annotations

import base64
import re
from functools import cache
from html import escape
from importlib.resources import files

from .. import __version__
from ..compare import Comparison
from ..snapshot import Change
from . import clean, compared_line, count, headline, ignored, place, sides, why

MAX_CHANGES = 500       # listed per device
MAX_ROWS = 5000         # listed on the page, so a browser can still open it
MAX_NAMED = 6           # devices linked from the top of the page

_PILL = {"changed": ("cyan", "changed"), "added": ("green", "added"),
         "removed": ("red", "removed"), "rose": ("amber", "went up")}
_VERDICT = {"changed": ("red", "Changed"), "unchanged": ("green", "No changes"),
            "incomplete": ("amber", "Incomplete")}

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


def page(found: Comparison) -> str:
    changed: dict[str, list[Change]] = {}
    for change in found.changes:
        changed.setdefault(change.device, []).append(change)
    at = {device: f"d{n}" for n, device in enumerate(changed, 1)}
    devices = list(dict.fromkeys(table.device for table in found.tables))
    missed = dict.fromkeys(gap.device for gap in found.gaps)
    rose = [change for change in found.changes if change.kind == "rose"]
    quiet = [device for device in devices if device not in changed and device not in missed]

    links = [f'{len(changes):,} on <a href="#{at[device]}">{_e(device)}</a>'
             for device, changes in changed.items()]
    tiles = [
        _tile("Changes", f"{len(found.changes):,}", _named(links)),
        _tile("Devices changed", f"{len(changed):,} of {len(devices):,}"),
        _tile("Error counters up", f"{len(rose):,}",
              _named([_e(name) for name in dict.fromkeys(place(c)[0] for c in rose)])),
        _tile("Not compared", f"{len(found.gaps):,}", _named([_e(device) for device in missed]))]

    parts = []
    room = MAX_ROWS
    for device, changes in changed.items():
        listed = changes[:min(MAX_CHANGES, room)]
        room -= len(listed)
        table = _table(("Feature", "Record", "Field", "Before", "After", "Result"),
                       [_change(change) for change in listed], "changes") if listed else ""
        cut = len(changes) - len(listed)
        parts.append(
            f'<section class="card" id="{at[device]}">'
            f"<h2>{_e(device)} <small>{count(len(changes), 'change')}</small></h2>{table}"
            + (f"<p>{cut:,} more not listed here. The JSON report has them all.</p>" if cut else "")
            + "</section>")
    if found.gaps:
        rows = [f"<tr><td>{_e(gap.device)}</td><td>{_e(gap.name) or 'all'}</td>"
                f"<td>{_e(why(gap, found))}</td></tr>" for gap in found.gaps]
        parts.append('<section class="card"><h2>Not compared</h2>'
                     "<p>Nothing is known about these, so they don't count as unchanged.</p>"
                     + _table(("Device", "Feature", "Why"), rows) + "</section>")
    if quiet and changed:
        parts.append('<section class="card"><h2>No changes</h2><p>'
                     + ", ".join(_e(device) for device in quiet) + "</p></section>")
    if found.left_out:
        parts.append(f"<p>Differed but left out: {_e(ignored(found))}. "
                     "<code>--include-volatile</code> lists them.</p>")

    title = headline(found)
    note = ("<p>Nothing changed in what was compared.</p>"
            if found.verdict == "incomplete" and found.compared else "")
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
<header>{_logo()}{_pill(_VERDICT[found.verdict])}</header>
<section class="card"><h1>{_e(title)}</h1>{note}
<p>Compared {compared_line(found, _code)}.</p></section>
<dl class="tiles">{"".join(tiles)}</dl>
{chr(10).join(parts)}
<footer>Made with <a href="https://pynsv.readthedocs.io" rel="noreferrer">pyNSV</a> {__version__},
which only sends show commands.</footer>
</main>
</body>
</html>
"""

"""A reader for fixed-width CLI tables, for the parsers that call ``oper_fill_tabular``.

Written from how those parsers call it: they name the column headers (as
regexes), give each column a label, say which columns key the rows, and read
``.entries`` from the result. Columns are cut at the positions the headers
occupy in the header line.
"""
from __future__ import annotations

import re
from typing import Any


class Table:
    def __init__(self, entries: dict[str, Any]) -> None:
        self.entries = entries


def _header_pattern(header_fields: list[str]) -> re.Pattern[str]:
    # Some header regexes carry their own trailing spaces, so none are required between them.
    return re.compile(r"\s*" + r"\s*".join(f"({field})" for field in header_fields))


def _header(lines: list[str], pattern: re.Pattern[str]) -> tuple[int, list[tuple[int, int]]] | None:
    """The header line's index and each column's (start, end) in it."""
    for number, line in enumerate(lines):
        m = pattern.match(line)
        if m and all(group is not None for group in m.groups()):
            return number, [m.span(i) for i in range(1, pattern.groups + 1)]
    return None


def _cells(line: str, spans: list[tuple[int, int]], right_justified: bool) -> list[str]:
    cells = []
    for i, (start, end) in enumerate(spans):
        if right_justified:
            left = spans[i - 1][1] if i else 0
            right = end if i < len(spans) - 1 else len(line)
        else:
            left = start if i else 0
            right = spans[i + 1][0] if i < len(spans) - 1 else len(line)
        cells.append(line[left:right].strip())
    return cells


def oper_fill_tabular(*, device_output: str = "", header_fields: list[str] | None = None,
                      label_fields: list[str] | None = None, index: Any = 0,
                      table_terminal_pattern: str | None = None, right_justified: bool = False,
                      **ignored: Any) -> Table:
    header_fields = list(header_fields or [])
    labels = list(label_fields or header_fields)
    keys = list(index) if isinstance(index, list | tuple) else [index]
    lines = device_output.splitlines()
    pattern = _header_pattern(header_fields)
    found = _header(lines, pattern)
    entries: dict[str, Any] = {}
    if found is None:
        return Table(entries)
    number, spans = found
    stop = re.compile(table_terminal_pattern) if table_terminal_pattern else None
    for line in lines[number + 1:]:
        if stop is not None and stop.match(line + "\n"):
            break
        if not line.strip("-=+ |") or pattern.match(line):
            continue                        # blank, a rule, or the header printed again
        row = dict(zip(labels, _cells(line, spans, right_justified), strict=False))
        node = entries
        for key in keys[:-1]:
            node = node.setdefault(row[labels[key]], {})
        node[row[labels[keys[-1]]]] = row
    return Table(entries)

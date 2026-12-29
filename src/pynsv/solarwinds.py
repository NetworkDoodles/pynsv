"""Devices from SolarWinds, with one query to its information service (SWIS).

The query is a POST, and only reads. SolarWinds has no field for the platform, but keeps how a
device describes itself over SNMP, and that says it.
"""
from __future__ import annotations

import json
import re
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from ._source import MOST, Found, Row, Source, SourceError, get, opener, pick

PORT = 17774
_FIELD = re.compile(r"[A-Za-z]\w*(\.[A-Za-z]\w*)*")


class SolarWinds(Source):
    # Fields of Orion.Nodes, such as Vendor or CustomProperties.Site.
    pass


def devices(source: SolarWinds, base: Path, login: dict[str, str]) -> Found:
    query, values = _query(source)
    request = urllib.request.Request(
        f"{_address(source.url)}/SolarWinds/InformationService/v3/Json/Query", method="POST",
        data=json.dumps({"query": query, "parameters": values}).encode(),
        headers=login | {"Content-Type": "application/json", "Accept": "application/json"})
    answer, _ = get(opener(source, base), request, source)
    rows = answer.get("results") if isinstance(answer, dict) else None
    if not isinstance(rows, list):
        raise SourceError(f"{source.url} didn't answer with a list of nodes")
    if len(rows) > MOST:
        raise SourceError(f"more than {MOST:,} nodes. Add a filter")

    def text(row: dict[str, object], field: str) -> str:
        return str(row.get(field) or "").strip()

    return pick((Row(name=text(row, "Caption"), label=f"node {row.get('NodeID')}",
                     address=text(row, "IPAddress"), kinds=(text(row, "MachineType"),),
                     texts=(text(row, "NodeDescription"),))
                 for row in rows if isinstance(row, dict)),
                source.platforms, "SolarWinds has no description of it")


def _address(url: str) -> str:
    return url if urlsplit(url).port else f"{url}:{PORT}"


def _query(source: SolarWinds) -> tuple[str, dict[str, object]]:
    """The values go next to the query, never into it."""
    where: list[str] = []
    values: dict[str, object] = {}
    for field, value in source.filters.items():
        if not _FIELD.fullmatch(field):
            raise SourceError(f"'{field}' isn't a field of a SolarWinds node")
        several = value if isinstance(value, list) else [value]
        if not several:
            raise SourceError(f"the filter '{field}' has no value")
        names = [f"v{len(values) + n}" for n in range(len(several))]
        values |= dict(zip(names, several, strict=True))
        where.append("(" + " OR ".join(f"n.{field} = @{name}" for name in names) + ")")
    return (f"SELECT TOP {MOST + 1} n.NodeID, n.Caption, n.IPAddress, n.MachineType, "
            "n.NodeDescription FROM Orion.Nodes n"
            + (f" WHERE {' AND '.join(where)}" if where else "") + " ORDER BY n.NodeID"), values

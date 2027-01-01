"""Devices from SuzieQ, out of the table it keeps of what it polls. Only read."""
from __future__ import annotations

import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from ._source import KNOWN, MOST, Found, Row, Source, SourceError, get, opener, pick, secret

PORT = 8000
_COLUMNS = ("namespace", "hostname", "address", "os", "model")
_FILTERS = ("namespace", "hostname", "address", "os", "vendor", "model", "version", "status")


class SuzieQ(Source):
    pass


def login(source: Source) -> dict[str, str]:
    # In a header. SuzieQ takes it in the address too, but addresses end up in logs.
    return {"access_token": secret(source.token_env or "SUZIEQ_TOKEN",
                                   "the API_KEY in SuzieQ's own settings"),
            "Accept": "application/json"}


def devices(source: SuzieQ, base: Path, headers: dict[str, str]) -> Found:
    url = source.url if urlsplit(source.url).port else f"{source.url}:{PORT}"
    answer, _ = get(opener(source, base), urllib.request.Request(
        f"{url}/api/v2/device/show?{urlencode(_query(source))}", headers=headers), source)
    if not isinstance(answer, list) or any(
            not isinstance(row, dict) or "hostname" not in row for row in answer):
        raise SourceError(f"{source.url} didn't answer with SuzieQ's table of devices")
    if len(answer) > MOST:
        raise SourceError(f"more than {MOST:,} devices. Add a filter")
    return pick((_row(row) for row in answer), KNOWN | source.platforms,
                "SuzieQ doesn't say what runs on it", hosts=True, system=True)


def _query(source: SuzieQ) -> list[tuple[str, str]]:
    query = [("columns", name) for name in _COLUMNS]
    for name, value in source.filters.items():
        if name not in _FILTERS:
            raise SourceError(f"SuzieQ has no filter '{name}' here. There are "
                              f"{', '.join(_FILTERS)}")
        query += [(name, str(one)) for one in (value if isinstance(value, list) else [value])]
    return query


def _row(row: dict[str, Any]) -> Row:
    def text(field: str) -> str:
        return str(row.get(field) or "").strip()

    address, port = text("address"), ""
    if address.count(":") == 1:     # more of them is IPv6
        address, _, port = address.partition(":")
    runs = text("os")
    # junos-mx, junos-qfx, junos-es and so on: the same system, for other hardware.
    kinds = (runs, "junos") if runs.startswith("junos-") else (runs,)
    return Row(name=text("hostname"), label=address or "a device", address=address,
               port=int(port) if port.isdecimal() and port.isascii() else 0,
               kinds=(*kinds, text("model")) if runs else (), texts=())

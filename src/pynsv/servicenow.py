"""ServiceNow: the results of a check on a change, and devices from the CMDB.

A testbed with ``servicenow:`` only says where it is. Devices come from there if it names a
``table`` too, so they can as well come from somewhere else.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from pydantic import field_validator, model_validator

from ._source import (
    MOST,
    Found,
    NotThere,
    Row,
    Source,
    SourceError,
    basic,
    get,
    opener,
    pick,
    secret,
)

PAGE = 500
NOTE = 3500             # characters. ServiceNow cuts a work note at 4,000
CLIENT = ("SERVICENOW_CLIENT_ID", "SERVICENOW_CLIENT_SECRET")
TICKETS = {"CHG": "change_request", "CTASK": "change_task"}

_FIELD = re.compile(r"[a-z]\w*(\.[a-z]\w*)*")
_READ = ("sys_id", "name", "ip_address", "sys_class_name", "model_id", "short_description", "os")


class ServiceNow(Source):
    table: str = ""     # such as cmdb_ci_netgear

    @field_validator("table")
    @classmethod
    def _a_table(cls, value: str) -> str:
        if value and not re.fullmatch(r"[a-z]\w*", value):
            raise ValueError("write the name of a table, such as cmdb_ci_netgear")
        return value

    @model_validator(mode="after")
    def _needs_a_table(self) -> ServiceNow:
        if (self.filters or self.platforms) and not self.table:
            raise ValueError("filters and platforms are for the devices of a table. Name it, "
                             "such as table: cmdb_ci_netgear")
        return self


def login(source: Source) -> dict[str, str]:
    """What there is to log in with: an API key, an OAuth client, or a user name and a password.
    ``_headers`` makes the headers of a request from it."""
    variable = source.token_env or "SERVICENOW_TOKEN"
    if source.token_env or os.environ.get(variable, "").strip():
        return {"x-sn-apikey": secret(variable, "an API key")}
    if os.environ.get(CLIENT[0], "").strip():
        return {name: secret(name, "that of an OAuth client") for name in CLIENT}
    try:
        return basic("servicenow", source)
    except SourceError as exc:
        raise SourceError(f"{exc}, or {variable} to an API key, or {' and '.join(CLIENT)} to "
                          "those of an OAuth client") from None


def _headers(opened: urllib.request.OpenerDirector, source: Source,
             held: dict[str, str]) -> dict[str, str]:
    """An OAuth client first asks for a token, which is good for a while."""
    accept = {"Accept": "application/json"}
    if CLIENT[0] not in held:
        return held | accept
    asked = {"grant_type": "client_credentials", "client_id": held[CLIENT[0]],
             "client_secret": held[CLIENT[1]]}
    try:
        answer, _ = get(opened, urllib.request.Request(
            f"{source.url}/oauth_token.do", method="POST", data=urlencode(asked).encode(),
            headers=accept | {"Content-Type": "application/x-www-form-urlencoded"}), source)
    except SourceError as exc:
        raise SourceError(f"no token for the OAuth client: {exc}") from None
    token = answer.get("access_token") if isinstance(answer, dict) else None
    if not isinstance(token, str) or not token.isascii() or not token.isprintable():
        raise SourceError(f"{source.url} gave no token to the OAuth client")
    return accept | {"Authorization": f"Bearer {token}"}


def devices(source: ServiceNow, base: Path, held: dict[str, str]) -> Found:
    return pick((Row(name=_said(row, "name"), label=_said(row, "sys_id"),
                     address=_said(row, "ip_address"),
                     kinds=(_said(row, "model_id"), _said(row, "sys_class_name")),
                     texts=(_said(row, "short_description"), _said(row, "os"),
                            _said(row, "model_id")))
                 for row in _read(source, base, held)),
                source.platforms, "ServiceNow doesn't say what runs on it")


def _said(row: dict[str, Any], field: str) -> str:
    """A reference, such as the model, is shown by its name."""
    held = row.get(field)
    return str((held.get("display_value") if isinstance(held, dict) else held) or "").strip()


def _read(source: ServiceNow, base: Path, held: dict[str, str]) -> Iterator[dict[str, Any]]:
    filters = dict(source.filters)
    filters.setdefault("operational_status", 1)     # as NetBox's active ones
    query = "^".join([*(_term(field, value) for field, value in filters.items()),
                      "ORDERBYsys_id"])
    fields = ",".join(dict.fromkeys((*_READ, *filters)))
    opened = opener(source, base)
    headers = _headers(opened, source, held)
    start = 0
    while True:
        asked = urlencode({"sysparm_query": query, "sysparm_fields": fields,
                           "sysparm_display_value": "all", "sysparm_exclude_reference_link": "true",
                           "sysparm_limit": PAGE, "sysparm_offset": start})
        rows, more = _rows(opened, urllib.request.Request(
            f"{source.url}/api/now/table/{source.table}?{asked}",
            headers=headers), source)
        for row in rows:
            # A condition on a field that isn't there is ignored, and every device comes back.
            if wrong := [field for field in filters if field not in row]:
                raise SourceError(f"{source.table} has no field '{wrong[0]}' that this login may "
                                  "read, so ServiceNow ignores the filter")
            yield row
        start += PAGE
        # A page can be short, or empty, because of what the login may not see.
        if start >= more:
            return
        if start >= MOST:
            raise SourceError(f"more than {MOST:,} devices. Add a filter")


def _term(field: str, value: Any) -> str:
    if not _FIELD.fullmatch(field):
        raise SourceError(f"'{field}' isn't a field of a ServiceNow table")
    several = [str(one).lower() if isinstance(one, bool) else str(one)
               for one in (value if isinstance(value, list) else [value])]
    if not several or any(not one or "^" in one or "," in one for one in several):
        raise SourceError(f"the filter '{field}' needs a value without ^ or a comma")
    return f"{field}={several[0]}" if len(several) == 1 else f"{field}IN{','.join(several)}"


def _rows(opened: urllib.request.OpenerDirector, request: urllib.request.Request,
          source: Source) -> tuple[list[dict[str, Any]], int]:
    """The records in an answer, and how many there are in all."""
    answer, headers = get(opened, request, source)
    rows = answer.get("result") if isinstance(answer, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise SourceError(f"{source.url} didn't answer with a list of records")
    total = str(headers.get("X-Total-Count") or "")
    return rows, int(total) if total.isdecimal() else len(rows)


def ticket(number: str) -> tuple[str, str]:
    """A number as ServiceNow writes it, and the table it is in."""
    number = number.strip().upper()
    kind = re.fullmatch(r"([A-Z]+)\d+", number)
    if not kind or kind[1] not in TICKETS:
        raise ValueError(f"'{number}' isn't the number of a change, such as CHG0030001, or of a "
                         "change task, such as CTASK0010001")
    return number, TICKETS[kind[1]]


def report(source: Source, base: Path, number: str, said: str, name: str, page: str) -> None:
    """Attach a page to a change, and say in a work note what came out."""
    number, table = ticket(number)
    opened = opener(source, base)
    headers = _headers(opened, source, login(source))
    asked = urlencode({"sysparm_query": f"number={number}", "sysparm_fields": "sys_id,number",
                       "sysparm_limit": 2})
    rows, _ = _rows(opened, urllib.request.Request(
        f"{source.url}/api/now/table/{table}?{asked}", headers=headers), source)
    ids = [str(row.get("sys_id")) for row in rows if row.get("number") == number]
    if len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{32}", ids[0]):
        raise SourceError(f"{source.url} has no {number} that this login may read")
    attached = ""
    try:
        get(opened, urllib.request.Request(
            f"{source.url}/api/now/attachment/file?" + urlencode(
                {"table_name": table, "table_sys_id": ids[0], "file_name": name}),
            method="POST", data=page.encode(),
            headers=headers | {"Content-Type": "text/html"}), source)
    except SourceError as exc:
        attached = str(exc)
    try:
        get(opened, urllib.request.Request(
            f"{source.url}/api/now/table/{table}/{ids[0]}?sysparm_fields=sys_id", method="PATCH",
            data=json.dumps({"work_notes": note(said, "" if attached else name)}).encode(),
            headers=headers | {"Content-Type": "application/json"}), source)
    except NotThere:
        raise SourceError(f"this login may not write to {number}") from None
    if attached:
        raise SourceError(f"{number} has the work note, but not the report: {attached}")


def file_name(number: str) -> str:
    """What the attached report is called."""
    return f"pynsv-{number}-{datetime.now():%Y%m%d-%H%M%S}.html"


def note(said: str, name: str) -> str:
    """The work note, as it will be on the change. ``name`` is the attached report."""
    end = f"\n\nThe whole report is attached: {name}" if name else ""
    # Between [code] and [/code], ServiceNow shows HTML. What a device sent must stay text.
    said = re.sub(r"\[(?=/?code\])", "[ ", said.strip(), flags=re.IGNORECASE)
    if len(said) > NOTE:
        said = said[:NOTE].rsplit("\n", 1)[0] + "\n..."
    return f"pyNSV\n\n{said}{end}"

"""Devices from another tool, such as NetBox, SolarWinds or SuzieQ, so nobody keeps the list twice.

Only read, except for ``send`` and ``servicenow.report``: those hand over the results of a check,
and are only used when asked for. The login is in environment variables, and goes to the address
in the testbed and nowhere else: a redirect isn't followed.
"""
from __future__ import annotations

import ipaddress
import json
import threading
import time
import urllib.request
from collections import Counter
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from . import infrahub, servicenow, solarwinds, suzieq
from ._source import (
    KNOWN,
    MOST,
    Found,
    NotThere,
    Source,
    SourceError,
    basic,
    get,
    opener,
    plain,
    secret,
)
from .infrahub import Infrahub
from .servicenow import ServiceNow
from .solarwinds import SolarWinds
from .suzieq import SuzieQ

__all__ = ["NAMES", "KINDS", "Source", "SourceError", "devices", "send"]

# As they are written in a testbed.
KINDS: dict[str, type[Source]] = {"netbox": Source, "nautobot": Source,
                                  "solarwinds": SolarWinds, "servicenow": ServiceNow,
                                  "infrahub": Infrahub, "suzieq": SuzieQ}
NAMES = {"netbox": "NetBox", "nautobot": "Nautobot", "solarwinds": "SolarWinds",
         "servicenow": "ServiceNow", "infrahub": "Infrahub", "suzieq": "SuzieQ"}
PAGE = 200
SEND = 50               # devices in one request, when results are sent
KEEP = 60               # seconds an answer is good for, in a program that keeps running
KEEP_FAILURE = 5

# NetBox ignores a filter it doesn't know and answers with every device, so a typo has to be
# caught here. Nautobot refuses one itself.
_NETBOX_FILTERS = frozenset((
    "asset_tag", "cluster", "cluster_group", "cluster_group_id", "cluster_id", "description",
    "device_type", "device_type_id", "has_oob_ip", "has_primary_ip", "id", "location",
    "location_id", "manufacturer", "manufacturer_id", "model", "name", "owner", "owner_id",
    "platform", "platform_id", "q", "rack", "rack_id", "region", "region_id", "role", "role_id",
    "serial", "site", "site_group", "site_group_id", "site_id", "status", "tag", "tag_id",
    "tenant", "tenant_group", "tenant_group_id", "tenant_id", "virtual_chassis_id",
    "virtual_chassis_member"))

_answers: dict[str, tuple[float, Found | SourceError]] = {}
_lock = threading.Lock()


def forget() -> None:
    """Ask again next time, also where the last answer is still good."""
    with _lock:
        _answers.clear()


def devices(product: str, source: Source, base: Path) -> Found:
    """The devices of a source, ready for a testbed: name -> host and platform. Next to them,
    the ones left out and why. ``base`` is the folder a relative ``ca_file`` starts at."""
    if isinstance(source, ServiceNow) and not source.table:
        return {}, {}       # it is only there for its changes, and needs no login yet
    login = login_headers(product, source)
    key = json.dumps([product, source.model_dump(), str(base), login])
    with _lock:         # so ten pages that open together ask once
        until, answer = _answers.get(key, (0.0, None))
        if answer is None or time.monotonic() > until:
            try:
                answer = _ask(product, source, base, login)
            except SourceError as exc:
                answer = exc
            _answers.clear()
            _answers[key] = (time.monotonic() + (
                KEEP_FAILURE if isinstance(answer, SourceError) else KEEP), answer)
    if isinstance(answer, SourceError):
        raise SourceError(str(answer))
    return answer


def _ask(product: str, source: Source, base: Path, login: dict[str, str]) -> Found:
    if isinstance(source, SolarWinds):
        return solarwinds.devices(source, base, login)
    if isinstance(source, ServiceNow):
        return servicenow.devices(source, base, login)
    if isinstance(source, Infrahub):
        return infrahub.devices(source, base, login)
    if isinstance(source, SuzieQ):
        return suzieq.devices(source, base, login)
    return _sort(product, source, list(_read(product, source, base, login)))


def login_headers(product: str, source: Source) -> dict[str, str]:
    """The headers that log in."""
    if product == "solarwinds":
        return basic(product, source)
    if product == "servicenow":
        return servicenow.login(source)
    if product == "infrahub":
        return infrahub.login(source)
    if product == "suzieq":
        return suzieq.login(source)
    return _headers(_token(product, source))


def _token(product: str, source: Source) -> str:
    return secret(source.token_env or f"{product.upper()}_TOKEN", "a token that can read devices")


def send(product: str, source: Source, base: Path, entries: list[dict[str, Any]]) -> list[str]:
    """Give results to the pyNSV plugin. What comes back are the devices it doesn't know."""
    token = _token(product, source)
    unknown: list[str] = []
    for start in range(0, len(entries), SEND):
        request = urllib.request.Request(
            f"{source.url}/api/plugins/pynsv/reports/", method="POST",
            data=json.dumps({"results": entries[start:start + SEND]}).encode(),
            headers=_headers(token) | {"Content-Type": "application/json"})
        try:
            answer, _ = get(opener(source, base), request, source)
        except NotThere:
            raise SourceError(f"{source.url} doesn't have the pyNSV plugin") from None
        if not isinstance(answer, dict) or not isinstance(answer.get("unknown"), list):
            raise SourceError(f"{source.url} didn't answer the way the pyNSV plugin does")
        unknown += map(str, answer["unknown"])
    return unknown


def _headers(token: str) -> dict[str, str]:
    # Tokens of NetBox 4.5 and later begin with nbt_ and are sent another way.
    scheme = "Bearer" if token.startswith("nbt_") else "Token"
    return {"Authorization": f"{scheme} {token}", "Accept": "application/json"}


def _query(product: str, source: Source) -> list[tuple[str, str]]:
    filters = dict(source.filters)
    # What is planned or in a box doesn't answer.
    filters.setdefault("status", "active" if product == "netbox" else "Active")
    if product == "netbox":
        unknown = [name for name in filters if name.partition("__")[0] not in _NETBOX_FILTERS
                   and not name.startswith("cf_")]
        if unknown:
            raise SourceError(f"NetBox has no filter '{unknown[0]}' for devices")
    reserved = {"limit", "offset", "depth", "fields", "omit", "brief", "start", "format"}
    if wrong := reserved & filters.keys():
        raise SourceError(f"'{min(wrong)}' isn't a filter")
    return [(name, str(one).lower() if isinstance(one, bool) else str(one))
            for name, value in filters.items()
            for one in (value if isinstance(value, list) else [value])]


def _read(product: str, source: Source, base: Path,
          login: dict[str, str]) -> Iterator[dict[str, Any]]:
    query = _query(product, source)
    query += [("limit", str(PAGE))]
    query += [("fields", "id,name,display,platform,primary_ip")] if product == "netbox" else [
        ("depth", "1")]
    opened = opener(source, base)
    seen = 0
    while True:
        url = f"{source.url}/api/dcim/devices/?{urlencode([*query, ('offset', str(seen))])}"
        request = urllib.request.Request(url, headers=login)
        page, _ = get(opened, request, source)
        rows = page.get("results") if isinstance(page, dict) else None
        if not isinstance(page, dict) or not isinstance(rows, list):
            raise SourceError(f"{source.url} didn't answer with a list of devices")
        yield from (row for row in rows if isinstance(row, dict))
        seen += len(rows)
        # By our own count: the address of the next page comes from the server, and the token
        # goes only where the testbed says.
        if not rows or not page.get("next"):
            return
        if seen >= MOST:
            raise SourceError(f"more than {MOST:,} devices. Add a filter")


def _sort(product: str, source: Source, rows: list[dict[str, Any]]) -> Found:
    known = KNOWN | {plain(name): ours for name, ours in source.platforms.items()}
    names = Counter(row.get("name") for row in rows)
    found: dict[str, dict[str, Any]] = {}
    out: dict[str, str] = {}
    for row in rows:
        name = row.get("name")
        if not name:
            out[str(row.get("display") or row.get("id"))] = "it has no name"
        elif names[name] > 1:
            out[name] = f"{names[name]} devices have this name"
        elif not (host := _address(product, row)):
            out[name] = "it has no primary address"
        elif not (platform := _platform(row, known)):
            what = _words(row.get("platform"))
            out[name] = "it has no platform" if not what else (
                f"pyNSV can't read platform {what[0]}" if "name" in row["platform"] else
                f"the token may not view its platform, {what[0]}")
        else:
            found[name] = {"host": host, "platform": platform}
    return found, out


def _address(product: str, row: Mapping[str, Any]) -> str:
    # NetBox chooses between the two itself. Nautobot says which there are.
    for field in ("primary_ip",) if product == "netbox" else ("primary_ip4", "primary_ip6"):
        held = row.get(field)
        try:
            if held:
                # Of what a token may not view, Nautobot gives the display name alone.
                said = held["address"] if "address" in held else held["display"]
                return str(ipaddress.ip_interface(said).ip)
        except (KeyError, TypeError, ValueError):
            continue
    return ""


def _words(platform: Any) -> list[str]:
    if not isinstance(platform, dict):
        return []
    return [str(platform[key]) for key in ("network_driver", "slug", "name", "display")
            if platform.get(key)]


def _platform(row: Mapping[str, Any], known: Mapping[str, str]) -> str | None:
    words = [plain(one) for one in _words(row.get("platform"))]
    return next((known[word] for word in words if word in known), None)

"""Devices from NetBox or Nautobot, so nobody keeps the list twice.

Only read, with GET requests, except for ``send``: that gives the results of a check to the
pyNSV plugin, and is only used when asked for. The token is in an environment variable, and goes
to the address in the testbed and nowhere else: a redirect isn't followed.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Iterator, Mapping
from email.message import Message
from pathlib import Path
from typing import IO, Any, NoReturn
from urllib.parse import urlencode, urlsplit

from pydantic import BaseModel, ConfigDict, field_validator

from .collectors import PLATFORMS

PAGE = 200
MOST = 50_000           # devices, against a server that never says it is done
SEND = 50               # devices in one request, when results are sent
KEEP = 60               # seconds an answer is good for, in a program that keeps running
KEEP_FAILURE = 5

# NetBox slugs and Nautobot network drivers, without their punctuation.
_KNOWN = {
    "ios": "iosxe", "iosxe": "iosxe", "ciscoios": "iosxe", "ciscoiosxe": "iosxe",
    "ciscoxe": "iosxe", "nxos": "nxos", "cisconxos": "nxos", "cisconexus": "nxos",
    "eos": "eos", "aristaeos": "eos", "junos": "junos", "juniperjunos": "junos",
}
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

Value = str | int | bool


class SourceError(ValueError):
    pass


class _NotThere(SourceError):
    pass


class Source(BaseModel):
    """Where the devices are, as it is written in a testbed."""

    model_config = ConfigDict(extra="forbid")

    url: str
    # The name of the environment variable that holds the token, not the token itself.
    token_env: str = ""
    filters: dict[str, Value | list[Value]] = {}
    # For platforms with names of your own: {campus-switch: iosxe}. These go first.
    platforms: dict[str, str] = {}
    ca_file: str | None = None
    verify: bool = True

    @field_validator("url")
    @classmethod
    def _an_address(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("write the whole address, such as https://netbox.example.com")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("only the address goes here. The token is read from the environment")
        return value.rstrip("/").removesuffix("/api")

    @field_validator("platforms")
    @classmethod
    def _ours(cls, value: dict[str, str]) -> dict[str, str]:
        for name in value.values():
            if name not in PLATFORMS:
                raise ValueError(f"unknown platform '{name}'. Supported: {', '.join(PLATFORMS)}")
        return value


Found = tuple[dict[str, dict[str, Any]], dict[str, str]]       # devices, and why some aren't
_answers: dict[str, tuple[float, Found | SourceError]] = {}
_lock = threading.Lock()


def devices(product: str, source: Source, base: Path) -> Found:
    """The devices of a source, ready for a testbed: name -> host and platform. Next to them,
    the ones left out and why. ``base`` is the folder a relative ``ca_file`` starts at."""
    token = _token(product, source)
    key = json.dumps([product, source.model_dump(), str(base), token])
    with _lock:         # so ten pages that open together ask once
        until, answer = _answers.get(key, (0.0, None))
        if answer is None or time.monotonic() > until:
            try:
                answer = _sort(product, source, list(_read(product, source, base, token)))
            except SourceError as exc:
                answer = exc
            _answers.clear()
            _answers[key] = (time.monotonic() + (
                KEEP_FAILURE if isinstance(answer, SourceError) else KEEP), answer)
    if isinstance(answer, SourceError):
        raise SourceError(str(answer))
    return answer


def _token(product: str, source: Source) -> str:
    variable = source.token_env or f"{product.upper()}_TOKEN"
    token = os.environ.get(variable, "").strip()
    if not token:
        raise SourceError(f"set {variable} to a token that can read devices")
    if not token.isascii() or not token.isprintable():
        raise SourceError(f"{variable} has characters in it that no token has")
    return token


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
            answer = _get(_opener(source, base), request, source)
        except _NotThere:
            raise SourceError(f"{source.url} doesn't have the pyNSV plugin") from None
        if not isinstance(answer, dict) or not isinstance(answer.get("unknown"), list):
            raise SourceError(f"{source.url} didn't answer the way the pyNSV plugin does")
        unknown += map(str, answer["unknown"])
    return unknown


def _headers(token: str) -> dict[str, str]:
    # Tokens of NetBox 4.5 and later begin with nbt_ and are sent another way.
    scheme = "Bearer" if token.startswith("nbt_") else "Token"
    return {"Authorization": f"{scheme} {token}", "Accept": "application/json"}


def _opener(source: Source, base: Path) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=_context(source, base)))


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


def _read(product: str, source: Source, base: Path, token: str) -> Iterator[dict[str, Any]]:
    query = _query(product, source)
    query += [("limit", str(PAGE))]
    query += [("fields", "id,name,display,platform,primary_ip")] if product == "netbox" else [
        ("depth", "1")]
    opener = _opener(source, base)
    seen = 0
    while True:
        url = f"{source.url}/api/dcim/devices/?{urlencode([*query, ('offset', str(seen))])}"
        request = urllib.request.Request(url, headers=_headers(token))
        page = _get(opener, request, source)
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


def _get(opener: urllib.request.OpenerDirector, request: urllib.request.Request,
         source: Source) -> Any:
    try:
        with opener.open(request, timeout=20) as answer:
            return json.loads(answer.read())
    except urllib.error.HTTPError as exc:
        with exc:
            detail = " ".join(exc.read(2000).decode("utf-8", "replace").split())
        if exc.code in (401, 403):
            raise SourceError(f"{source.url} refused the token ({exc.code})") from None
        if exc.code in (301, 302, 303, 307, 308):
            raise SourceError(f"{source.url} redirects to another address. Write that one in the "
                              "testbed: the token isn't sent on") from None
        if exc.code == 404:
            raise _NotThere(f"{source.url} answered 404. Is it the address of the API?") from None
        said = f": {detail[:300]}" if detail.startswith(("{", "[")) else ""
        raise SourceError(f"{source.url} answered {exc.code}{said}") from None
    except ValueError:
        raise SourceError(f"{source.url} didn't answer with JSON") from None
    except OSError as exc:
        reason = getattr(exc, "reason", None) or exc
        raise SourceError(f"{source.url} can't be reached: {reason}") from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str,
                         headers: Message, newurl: str) -> NoReturn:
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


def _context(source: Source, base: Path) -> ssl.SSLContext:
    try:
        context = ssl.create_default_context(
            cafile=str(base / Path(source.ca_file).expanduser()) if source.ca_file else None)
    except OSError as exc:
        raise SourceError(f"ca_file {source.ca_file} can't be read: {exc}") from None
    if not source.verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _sort(product: str, source: Source, rows: list[dict[str, Any]]) -> Found:
    known = _KNOWN | {_plain(name): ours for name, ours in source.platforms.items()}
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
    words = [_plain(one) for one in _words(row.get("platform"))]
    return next((known[word] for word in words if word in known), None)


def _plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.casefold())

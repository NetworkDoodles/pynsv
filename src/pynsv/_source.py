"""What every source of devices has in common: how it is written in a testbed, how it is asked,
and how a device's own description says what runs on it."""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import ssl
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from email.message import Message
from pathlib import Path
from typing import IO, Any, NoReturn
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, field_validator

from . import logins
from .collectors import PLATFORMS

MOST = 50_000           # devices, against a server that never says it is done

Value = str | int | bool

# What others call the platforms: slugs, network drivers and plain names, without their punctuation.
KNOWN = {
    "ios": "iosxe", "iosxe": "iosxe", "ciscoios": "iosxe", "ciscoiosxe": "iosxe",
    "ciscoxe": "iosxe", "nxos": "nxos", "cisconxos": "nxos", "cisconexus": "nxos",
    "eos": "eos", "aristaeos": "eos", "junos": "junos", "juniperjunos": "junos",
    "iosxr": "iosxr", "ciscoiosxr": "iosxr", "ciscoxr": "iosxr",
    "asa": "asa", "ciscoasa": "asa", "asaos": "asa",
}


class SourceError(ValueError):
    pass


class NotThere(SourceError):
    pass


class Source(BaseModel):
    """Where the devices are, as it is written in a testbed."""

    model_config = ConfigDict(extra="forbid")

    url: str
    # The name of the environment variable that holds the token, not the token itself.
    token_env: str = ""
    # The same for a user name and a password, where those are used.
    username_env: str = ""
    password_env: str = ""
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


def held(variable: str) -> str:
    """The value of a login variable, from the environment or the vault. Empty without one."""
    try:
        return logins.get(variable) or ""
    except logins.LoginError as exc:
        raise SourceError(str(exc)) from exc


def secret(variable: str, what: str) -> str:
    """The value of a variable there is no doing without."""
    value = held(variable).strip()
    if not value:
        raise SourceError(f"set {variable} to {what}")
    if not value.isascii() or not value.isprintable():
        raise SourceError(f"{variable} has characters in it that no token has")
    return value


def basic(product: str, source: Source) -> dict[str, str]:
    """A user name and a password, as a header."""
    names = (source.username_env or f"{product.upper()}_USERNAME",
             source.password_env or f"{product.upper()}_PASSWORD")
    user, password = map(held, names)
    if missing := [name for name, value in zip(names, (user, password), strict=True)
                   if not value]:
        raise SourceError(f"set {' and '.join(missing)} to log in to {source.url}")
    if ":" in user:
        raise SourceError(f"{names[0]} can't have a colon in it")
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


def plain(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.casefold())


def opener(source: Source, base: Path) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=_context(source, base)))


def get(opened: urllib.request.OpenerDirector, request: urllib.request.Request,
        source: Source) -> tuple[Any, Message]:
    """The JSON of an answer, and its headers."""
    try:
        with opened.open(request, timeout=20) as answer:
            return json.loads(answer.read()), answer.headers
    except urllib.error.HTTPError as exc:
        with exc:
            detail = " ".join(exc.read(2000).decode("utf-8", "replace").split())
        if exc.code in (401, 403):
            what = "login" if (request.get_header("Authorization") or "").startswith("Basic") else (
                "token")
            raise SourceError(f"{source.url} refused the {what} ({exc.code})") from None
        if exc.code in (301, 302, 303, 307, 308):
            raise SourceError(f"{source.url} redirects to another address. Write that one in the "
                              "testbed: the token isn't sent on") from None
        if exc.code == 404:
            raise NotThere(f"{source.url} answered 404. Is it the address of the API?") from None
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


# How devices describe themselves over SNMP. The first that fits counts: IOS XR is a system of
# its own, and says "Cisco IOS" too.
_SAYS = (
    (re.compile(r"\bIOS[ -]?XR\b", re.I), "iosxr"),
    (re.compile(r"\bAdaptive Security Appliance\b", re.I), "asa"),
    (re.compile(r"\bNX-?OS\b|Nexus Operating System", re.I), "nxos"),
    (re.compile(r"\bArista\b.*\bEOS\b", re.I | re.S), "eos"),
    (re.compile(r"\bJunos\b", re.I), "junos"),
    (re.compile(r"\bIOS[ -]?XE\b|\bCisco IOS\b|Cisco Internetwork Operating System", re.I),
     "iosxe"),
)


_HOST = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")


@dataclass
class Row:
    """A device in a source that has no field for the platform."""

    name: str
    label: str              # for one without a name
    address: str
    kinds: tuple[str, ...]  # what it is called there, such as its model. In ``platforms``
    texts: tuple[str, ...]  # where it may say what runs on it
    port: int = 0           # if it isn't the usual one


def pick(rows: Iterable[Row], platforms: Mapping[str, str], silent: str,
         hosts: bool = False, system: bool = False) -> Found:
    """The devices pyNSV can read. ``silent`` is said of one without any description. With
    ``hosts``, the address can be a name too. With ``system``, the first of the kinds is what
    runs on it, and not what it is."""
    known = {plain(name): ours for name, ours in platforms.items()}
    rows = list(rows)
    names = Counter(row.name for row in rows)
    found: dict[str, dict[str, Any]] = {}
    out: dict[str, str] = {}
    for row in rows:
        platform = next((known[plain(kind)] for kind in row.kinds if plain(kind) in known), None)
        platform = platform or _described(row.texts)
        try:
            # Without an interface behind it: one of another machine means nothing here.
            host = str(ipaddress.ip_address(row.address)) if "%" not in row.address else ""
        except ValueError:
            host = row.address if hosts and _HOST.fullmatch(row.address) else ""
        if not row.name:
            out[row.label] = "it has no name"
        elif names[row.name] > 1:
            out[row.name] = f"{names[row.name]} devices have this name"
        elif not host:
            out[row.name] = "it has no address"
        elif not platform:
            said = next((one for one in (*row.kinds, *row.texts) if one.strip()), "")
            what = "can't read platform" if system else "doesn't know what runs on"
            out[row.name] = f"pyNSV {what} {' '.join(said.split())[:60]}" if said else silent
        else:
            found[row.name] = {"host": host, "platform": platform} | (
                {"port": row.port} if row.port else {})
    return found, out


def _described(texts: Iterable[str]) -> str | None:
    for text in texts:
        for pattern, platform in _SAYS:
            if pattern.search(text):
                return platform
    return None

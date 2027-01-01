"""Devices from Infrahub, with a GraphQL query that only reads.

Every Infrahub has a schema of its own, so where the address and the platform are can be set. The
defaults fit OpsMill's schema library.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

from pydantic import field_validator

from ._source import KNOWN, MOST, Found, Row, Source, SourceError, get, opener, pick, secret

PAGE = 200
_KIND = re.compile(r"[A-Z][A-Za-z0-9]*")
_NAME = re.compile(r"[a-z][a-z0-9_]*")


class Infrahub(Source):
    kind: str = "DcimDevice"
    branch: str = ""            # the default branch
    # In the way Infrahub writes its own filters: the names with two underscores in between.
    name: str = "name__value"
    address: str = "primary_address__address__value"
    platform: str = "platform__name__value"

    @field_validator("kind")
    @classmethod
    def _a_kind(cls, value: str) -> str:
        if not _KIND.fullmatch(value):
            raise ValueError("write a kind of the schema, such as DcimDevice")
        return value

    @field_validator("name", "address", "platform")
    @classmethod
    def _a_path(cls, value: str) -> str:
        parts = value.split("__")
        if len(parts) < 2 or parts[-1] != "value" or not all(map(_NAME.fullmatch, parts)):
            raise ValueError("write it the way of platform__name__value: it ends in __value")
        return value


def login(source: Source) -> dict[str, str]:
    return {"X-INFRAHUB-KEY": secret(source.token_env or "INFRAHUB_TOKEN",
                                     "an API token that can read devices"),
            "Accept": "application/json", "Content-Type": "application/json"}


def devices(source: Infrahub, base: Path, headers: dict[str, str]) -> Found:
    return pick((_row(source, node) for node in _read(source, base, headers)),
                KNOWN | source.platforms, "it has no platform", system=True)


def _read(source: Infrahub, base: Path, headers: dict[str, str]) -> Iterator[dict[str, Any]]:
    where = _filters(source)
    wanted = " ".join(_ask(path, name) for name, path in (
        ("name", source.name), ("address", source.address), ("platform", source.platform)))
    url = f"{source.url}/graphql" + (f"/{quote(source.branch, safe='')}" if source.branch else "")
    opened = opener(source, base)
    seen = 0
    while True:
        query = (f"query {{ found: {source.kind}(offset: {seen}, limit: {PAGE}{where}) "
                 f"{{ edges {{ node {{ id {wanted} }} }} }} }}")
        answer, _ = get(opened, urllib.request.Request(
            url, method="POST", data=json.dumps({"query": query}).encode(), headers=headers),
            source)
        if isinstance(answer, dict) and answer.get("errors"):
            raise SourceError(f"Infrahub says: {_said(answer['errors'])}")
        try:
            edges = answer["data"]["found"]["edges"]
            nodes = [edge["node"] for edge in edges]
        except (KeyError, TypeError):
            raise SourceError(f"{source.url} didn't answer with a list of devices") from None
        yield from nodes
        seen += len(nodes)
        if len(nodes) < PAGE:
            return
        if seen >= MOST:
            raise SourceError(f"more than {MOST:,} devices. Add a filter")


def _ask(path: str, name: str) -> str:
    """platform__name__value -> platform { node { name { value } } }, under a name of ours."""
    *over, attribute, _ = path.split("__")
    asked = f"{attribute} {{ value }}"
    for one in reversed(over):
        asked = f"{one} {{ node {{ {asked} }} }}"
    return f"{name}_: {asked}"


def _value(node: dict[str, Any], path: str, name: str) -> str:
    *over, attribute, _ = path.split("__")
    held: Any = node
    for one in (f"{name}_", *[*over, attribute][1:]):
        held = held.get(one) if isinstance(held, dict) else None
        if isinstance(held, dict) and "node" in held:
            held = held["node"]
    value = held.get("value") if isinstance(held, dict) else None
    return "" if value is None else str(value).strip()


def _row(source: Infrahub, node: dict[str, Any]) -> Row:
    address = _value(node, source.address, "address")
    with contextlib.suppress(ValueError):       # pick says that it has none
        address = str(ipaddress.ip_interface(address).ip)
    return Row(name=_value(node, source.name, "name"), label=f"device {node.get('id')}",
               address=address, kinds=(_value(node, source.platform, "platform"),), texts=())


def _filters(source: Infrahub) -> str:
    """Values as JSON, which is how GraphQL writes them too. Names are only ever names."""
    where = ""
    for name, value in source.filters.items():
        if not _NAME.fullmatch(name) or name in ("offset", "limit", "order"):
            raise SourceError(f"'{name}' isn't a filter of Infrahub")
        if isinstance(value, list) and name.endswith("__value"):
            name += "s"
        where += f", {name}: {json.dumps(value)}"
    return where


def _said(errors: Any) -> str:
    first = errors[0] if isinstance(errors, list) and errors else errors
    said = first.get("message") if isinstance(first, dict) else first
    return " ".join(str(said).split())[:300]

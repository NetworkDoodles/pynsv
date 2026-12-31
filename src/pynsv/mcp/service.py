"""What the MCP tools do: pyNSV's operations, bounded and safe to hand to a model.

Nothing in this module imports the MCP SDK. Each public method of ``Service``
takes plain values and returns a plain dict, so it can be driven from a test or
registered with another server framework.

Every answer carries a ``status``:

    ok        everything asked for was done
    partial   some devices or features could not be read; the answer says which and why
    failed    nothing could be read
    refused   the request itself was not acceptable; ``error`` says what to change

A device that can't be read is reported as that, with a reason. It is never
returned as an empty table: "no neighbours" and "couldn't ask" are different answers.
"""
from __future__ import annotations

import functools
import ipaddress
import json
import logging
import os
import re
import tempfile
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Concatenate, ParamSpec, get_args

import yaml
from pydantic import ValidationError

from .. import __version__, checks, collectors, logins
from ..checks import CheckError
from ..collectors import ParseError
from ..collectors._util import canonical_interface, canonical_ip
from ..compare import Comparison, Table, as_row, compare, status, tried
from ..firewall import Firewall, Flow, read_config
from ..firewall.as_data import change_data, flow_data, rules_data
from ..inventory import Device, InventoryError, Testbed, load_testbed
from ..models import FEATURES, MODELS
from ..models.bgp import BgpState
from ..models.failover import FailoverState
from ..models.gateways import GatewayState
from ..models.health import HealthState
from ..models.ospf import OspfState
from ..models.routes import RouteProtocol
from ..models.switching import StpState
from ..paths import Known, Network, told, trace, words
from ..paths import compare as compare_paths
from ..paths.as_data import end_data, trace_data
from ..paths.changes import Compared, Group, unsure
from ..paths.network import show
from ..pyats_testbed import load_pyats_testbed, looks_like_pyats
from ..redact import Redactor
from ..replay import ReplayTransport
from ..snapshot import DeviceSnapshot, Snapshot, collect, learn
from ..transport import (
    CommandNotSupported,
    NotRecorded,
    Transport,
    TransportError,
    TransportFactory,
    unknown_command_reply,
)
from .config import Settings

log = logging.getLogger(__name__)

DEFAULT_LIMIT = 25
MAX_LIMIT = 200
MAX_CHARS = 20_000      # the rows of one answer, as JSON: a few thousand tokens
MAX_DETAIL = 400        # characters of a device's or a library's error text passed on
MAX_CONFIG = 20_000_000 # bytes of a saved firewall config
MAX_PASTE = 1_000_000   # characters of pasted output parse_output will take
MAX_NAMED = 10          # destinations or devices named for one change of paths
MAX_LISTED = 100        # devices, snapshots or uncompared items named in one answer

_SNAPSHOT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_P = ParamSpec("_P")


class Refusal(Exception):
    """The request can't be carried out as asked. Returned to the caller, not raised at it."""

    def __init__(self, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code, self.message, self.hint = code, message, hint

    def answer(self) -> dict[str, Any]:
        error = {"code": self.code, "message": self.message}
        if self.hint:
            error["hint"] = self.hint
        return {"status": "refused", "error": error}


def _answers(method: Callable[Concatenate[Service, _P], dict[str, Any]],
             ) -> Callable[Concatenate[Service, _P], dict[str, Any]]:
    @functools.wraps(method)
    def wrapper(self: Service, *args: _P.args, **kwargs: _P.kwargs) -> dict[str, Any]:
        try:
            return method(self, *args, **kwargs)
        except Refusal as refusal:
            return refusal.answer()
    return wrapper


# --- what each feature is, for a caller that has never seen pyNSV -------------------------

@dataclass(frozen=True)
class _Facts:
    about: str
    key: str
    filters: tuple[str, ...] = ()
    counted: tuple[str, ...] = ()   # fields the per-device count is broken down by


_FACTS: dict[str, _Facts] = {
    "interfaces": _Facts(
        "Every interface: admin and operational state, description, MTU, speed, MAC address, "
        "IPv4 addresses and error counters.",
        "interface name", ("interface", "state")),
    "bgp": _Facts(
        "BGP neighbours in every VRF: remote AS, session state, whether the neighbour is shut "
        "down in the config (admin_up is false), and prefixes received in each address family.",
        "vrf|address", ("vrf", "neighbor", "state"), ("state", "vrf", "admin_up")),
    "ospf": _Facts(
        "OSPFv2 neighbours: router ID, address, interface, adjacency state, DR role and area.",
        "vrf|neighbor_id|interface", ("vrf", "neighbor", "interface", "state"),
        ("state", "vrf")),
    "ospfv3": _Facts(
        "OSPFv3 neighbours in the IPv6 and IPv4 address families.",
        "vrf|address_family|neighbor_id|interface",
        ("vrf", "neighbor", "interface", "state"), ("state", "vrf", "address_family")),
    "routes": _Facts(
        "The active route for each prefix, IPv4 and IPv6, in every VRF: protocol, next hops, "
        "preference and metric.",
        "vrf|prefix", ("vrf", "prefix", "protocol", "interface"), ("protocol", "vrf")),
    "lldp": _Facts(
        "LLDP neighbours: local interface, remote system name, port, chassis ID and "
        "management address.",
        "local_interface|remote chassis ID or name", ("neighbor", "interface")),
    "vlans": _Facts("VLANs: number, name, and whether each is active.", "VLAN number"),
    "port_channels": _Facts(
        "Port-channels: protocol, the ports bundled in each, and those configured in it that "
        "are not.", "interface name", ("interface",)),
    "spanning_tree": _Facts(
        "The role and state of each port in each spanning tree instance.",
        "instance|interface", ("interface", "state"), ("state", "role")),
    "arp": _Facts(
        "The IPv4 addresses of other devices a device has resolved: MAC address, interface and "
        "VRF.", "vrf|address|interface", ("vrf", "neighbor", "interface"), ("vrf",)),
    "gateways": _Facts(
        "HSRP and VRRP groups: virtual address, state and priority. A VRRP master is active and "
        "a backup is standby.", "interface|protocol|group|address_family",
        ("interface", "state"), ("state", "protocol")),
    "isis": _Facts(
        "IS-IS neighbours: name, interface, level and state.",
        "vrf|neighbor|interface|level", ("vrf", "neighbor", "interface", "state"),
        ("state", "vrf")),
    "vxlan": _Facts(
        "VXLAN segments: VNI, the VLAN or VRF each is for, and the switches it floods to.",
        "VNI", ("vrf",)),
    "health": _Facts(
        "CPU, memory, temperature, fans and power supplies: what the device says of each, and "
        "how much is in use.", "kind|name", ("state",), ("state", "kind")),
    "failover": _Facts(
        "The two units of a firewall failover pair: which is active, the software of each and "
        "its failed interfaces. No units means that failover is off.",
        "primary or secondary", ("state",), ("state",)),
    "vpn": _Facts(
        "Site-to-site IPsec tunnels: peer, the networks each carries, state and encryption. A "
        "tunnel that is down may not be listed.", "peer|local|remote",
        ("interface", "state"), ("state",)),
}
_STATES: dict[str, tuple[str, ...]] = {
    "interfaces": ("up", "down", "admin_down"),
    "bgp": get_args(BgpState),
    "ospf": get_args(OspfState),
    "ospfv3": get_args(OspfState),
    "spanning_tree": get_args(StpState),
    "gateways": get_args(GatewayState),
    "isis": ("up", "init", "down"),
    "health": get_args(HealthState),
    "failover": get_args(FailoverState),
    "vpn": ("up", "down"),
}
_PROTOCOLS: tuple[str, ...] = get_args(RouteProtocol)


def _facts(feature: str) -> _Facts:
    return _FACTS.get(feature, _Facts("", ""))


# --- small helpers -------------------------------------------------------------------------

def _names(value: str | Iterable[str] | None) -> list[str]:
    """A list of names from a list, or from one string with commas. Empty means "all"."""
    if value is None:
        return []
    parts = value.split(",") if isinstance(value, str) else [str(v) for v in value]
    return list(dict.fromkeys(p.strip() for p in parts if p and p.strip()))


def _some(names: Iterable[str]) -> str:
    names = list(names)
    more = f" and {len(names) - MAX_LISTED} more" if len(names) > MAX_LISTED else ""
    return ", ".join(names[:MAX_LISTED]) + more


def _text(value: str | None) -> str | None:
    return (value.strip() or None) if isinstance(value, str) else None


def _word(value: Any) -> str:
    """A value as the name of a count: true and false as JSON writes them."""
    return str(value).lower() if isinstance(value, bool) else str(value)


def _brief(text: str) -> str:
    text = text.strip()
    return text if len(text) <= MAX_DETAIL else text[:MAX_DETAIL].rstrip() + " ..."


def _table(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The records of one feature. Every model holds a single table, keyed by a string."""
    for value in data.values():
        if isinstance(value, dict):
            return value
    return {}


def _lean(value: Any) -> Any:
    """Drop what a device didn't report (nulls, empty lists) to keep a record short."""
    if isinstance(value, dict):
        return {k: _lean(v) for k, v in value.items() if v is not None and v != []}
    if isinstance(value, list):
        return [_lean(v) for v in value]
    return value


def _window(limit: int, offset: int) -> tuple[int, int]:
    return max(0, min(int(limit), MAX_LIMIT)), max(0, int(offset))


def _page(rows: list[dict[str, Any]], limit: int, offset: int) -> tuple[list[dict[str, Any]],
                                                                        dict[str, Any]]:
    """One page of rows, cut short if it would outgrow a model's context."""
    page: list[dict[str, Any]] = []
    used = 0
    window = rows[offset:offset + limit]
    for row in window:
        size = len(json.dumps(row, separators=(",", ":"), default=str)) + 1
        if page and used + size > MAX_CHARS:
            break
        page.append(row)
        used += size
    after = offset + len(page)
    paging: dict[str, Any] = {
        "count": len(page), "offset": offset, "limit": limit,
        "has_more": after < len(rows), "next_offset": after if after < len(rows) else None,
    }
    if len(page) < len(window):
        paging["truncated"] = True      # the page hit the size budget before the limit
    return page, paging


def _bounded(devices: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """The per-device entries, the ones that weren't read first, and how many don't fit."""
    if len(devices) <= MAX_LISTED:
        return {"devices": devices}
    kept = sorted(devices, key=lambda name: devices[name].get("status") == "ok")[:MAX_LISTED]
    return {"devices": {name: devices[name] for name in kept},
            "devices_not_listed": len(devices) - len(kept)}


def _overall(statuses: Iterable[str]) -> str:
    statuses = list(statuses)
    if statuses and all(s == "ok" for s in statuses):
        return "ok"
    return "partial" if any(s in ("ok", "partial") for s in statuses) else "failed"


def _kind(schema: dict[str, Any], defs: dict[str, Any]) -> str:
    """A JSON Schema fragment as a few words: 'integer | null', 'list of string'."""
    if "$ref" in schema:
        inner = defs.get(schema["$ref"].rsplit("/", 1)[-1], {}).get("properties", {})
        return "{" + ", ".join(f"{k}: {_kind(v, defs)}" for k, v in inner.items()) + "}"
    if "enum" in schema:
        return " | ".join(str(v) for v in schema["enum"])
    if "anyOf" in schema:
        return " | ".join(_kind(s, defs) for s in schema["anyOf"])
    if schema.get("type") == "array":
        return f"list of {_kind(schema.get('items', {}), defs)}"
    if isinstance(schema.get("additionalProperties"), dict):
        names = " | ".join(schema.get("propertyNames", {}).get("enum", ["name"]))
        return f"{{{names}: {_kind(schema['additionalProperties'], defs)}}}"
    return str(schema.get("type", "any"))


def _fields(feature: str) -> dict[str, str]:
    """Each field of a feature's records, and what it holds."""
    schema = MODELS[feature].model_json_schema()
    defs = schema.get("$defs", {})
    for table in schema.get("properties", {}).values():
        ref = table.get("additionalProperties", {}).get("$ref")
        if ref:
            record = defs.get(ref.rsplit("/", 1)[-1], {})
            return {k: _kind(v, defs) for k, v in record.get("properties", {}).items()}
    return {}


# --- filters -------------------------------------------------------------------------------

@dataclass(frozen=True)
class _Filters:
    vrf: str | None = None
    prefix: str | None = None
    protocol: str | None = None
    neighbor: str | None = None
    interface: str | None = None
    state: str | None = None

    def given(self) -> dict[str, str]:
        return {k: v for k, v in asdict(self).items() if v is not None}


def _same_interface(asked: str, found: Any, platform: str) -> bool:
    return isinstance(found, str) and (
        canonical_interface(asked, platform).casefold()
        == canonical_interface(found, platform).casefold())


def _same_neighbor(asked: str, found: Any) -> bool:
    if not isinstance(found, str):
        return False
    asked, found = canonical_ip(asked).casefold(), canonical_ip(found).casefold()
    if asked == found:
        return True
    # An LLDP name is often the FQDN; the short name is what people type.
    return not found[:1].isdigit() and asked == found.split(".", 1)[0]


def _matcher(feature: str, filters: _Filters) -> Callable[[str, dict[str, Any]], bool]:
    """Check the filters make sense for this feature, and return the test for one record."""
    allowed = _facts(feature).filters
    wrong = [name for name in filters.given() if name not in allowed]
    if wrong:
        raise Refusal(
            "filter_not_applicable",
            f"{', '.join(wrong)} {'does' if len(wrong) == 1 else 'do'} not apply to {feature}",
            f"filters for {feature}: {', '.join(allowed) or 'none'}")
    if filters.state is not None and filters.state not in _STATES[feature]:
        raise Refusal("invalid_filter", f"'{filters.state}' is not a state of {feature}",
                      f"states: {', '.join(_STATES[feature])}")
    if filters.protocol is not None and filters.protocol not in _PROTOCOLS:
        raise Refusal("invalid_filter", f"'{filters.protocol}' is not a route protocol",
                      f"protocols: {', '.join(_PROTOCOLS)}")
    network = address = None
    if filters.prefix is not None:
        try:
            if "/" in filters.prefix:
                network = ipaddress.ip_network(filters.prefix, strict=False)
            else:
                address = ipaddress.ip_address(filters.prefix)
        except ValueError:
            raise Refusal("invalid_filter", f"'{filters.prefix}' is not a prefix or an address",
                          "for example 10.1.0.0/16 (that prefix and everything inside it) or "
                          "10.1.2.3 (the route used to reach that address)") from None

    def covers(prefix: Any) -> bool:
        try:
            route = ipaddress.ip_network(str(prefix), strict=False)
        except ValueError:
            return False
        if network is not None:     # the route is that prefix or a part of it
            return route.prefixlen >= network.prefixlen and route.network_address in network
        return address is not None and address in route

    def matches(platform: str, record: dict[str, Any]) -> bool:
        if filters.vrf is not None and record.get("vrf") != filters.vrf:
            return False
        if filters.protocol is not None and record.get("protocol") != filters.protocol:
            return False
        if filters.state is not None:
            if feature == "interfaces":
                up, enabled = bool(record.get("oper_up")), bool(record.get("admin_up"))
                if not {"up": up, "down": not up, "admin_down": not enabled}[filters.state]:
                    return False
            elif record.get("state") != filters.state:
                return False
        if filters.prefix is not None and not covers(record.get("prefix")):
            return False
        if filters.interface is not None:
            found = [record.get("name"), record.get("interface"), record.get("local_interface"),
                     *(hop.get("interface") for hop in record.get("next_hops") or [])]
            if not any(_same_interface(filters.interface, f, platform) for f in found):
                return False
        if filters.neighbor is not None:
            found = ([record.get("remote_system_name"), record.get("remote_chassis_id"),
                      record.get("management_address")] if feature == "lldp"
                     else [record.get("address"), record.get("neighbor_id"),
                           record.get("neighbor")])
            if not any(_same_neighbor(filters.neighbor, f) for f in found):
                return False
        return True

    return matches


def _longest(covering: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Of the routes that cover an address, the one each VRF would use: the longest."""
    best: dict[str, tuple[int, str]] = {}
    for key, record in covering.items():
        length = ipaddress.ip_network(record["prefix"], strict=False).prefixlen
        vrf = str(record.get("vrf"))
        if vrf not in best or length > best[vrf][0]:
            best[vrf] = (length, key)
    used = {key for _, key in best.values()}
    return {key: record for key, record in covering.items() if key in used}


def _breakdown(feature: str, records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Counts by state, protocol and so on: the answer to most questions without the rows."""
    records = list(records)
    if feature == "interfaces":
        return {"summary": {"state": {
            "up": sum(1 for r in records if r.get("oper_up")),
            "down": sum(1 for r in records if not r.get("oper_up")),
            "admin_down": sum(1 for r in records if not r.get("admin_up")),
        }}}
    counted = _facts(feature).counted
    if not counted:
        return {}
    return {"summary": {name: dict(sorted(Counter(
        _word(r[name]) for r in records if r.get(name) is not None).items())) for name in counted}}


# --- the testbed ---------------------------------------------------------------------------

def load_inventory(path: Path, fmt: str = "auto") -> tuple[Testbed, dict[str, str], str]:
    """A testbed in either format: its devices, the ones left out and why, and the format."""
    if fmt == "auto":
        fmt = "pynsv"
        if path.suffix.lower() != ".csv" and path.is_file():
            try:
                if looks_like_pyats(yaml.safe_load(path.read_text(encoding="utf-8"))):
                    fmt = "pyats"
            except (yaml.YAMLError, OSError, UnicodeDecodeError):
                pass    # load_testbed reports it properly
    if fmt == "pyats":
        found = load_pyats_testbed(path)
        return found.testbed, found.skipped, fmt
    testbed = load_testbed(path)
    return testbed, testbed.skipped, fmt


def _testbed_problem(path: Path, exc: Exception) -> str:
    """Why a testbed didn't load, without quoting the file.

    The parsers' own messages show the line or the value they choked on, and that
    could be a password somebody typed into the file.
    """
    cause = exc.__cause__ if isinstance(exc, InventoryError) else exc
    if cause is None:       # written by pyNSV: file not found, no devices block
        return str(exc).replace(str(path), path.name)
    if isinstance(cause, ValidationError):
        problems = "; ".join(
            f"{'.'.join(str(part) for part in e['loc']) or 'device'}: {e['msg']}"
            for e in cause.errors(include_input=False, include_url=False))
        return f"{path.name}: {problems}"
    if isinstance(cause, yaml.YAMLError):
        mark = getattr(cause, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        return f"{path.name}: not valid YAML{where}"
    return f"{path.name}: could not be read ({type(cause).__name__})"


# --- snapshots on disk ---------------------------------------------------------------------

class SnapshotStore:
    """Named snapshots in one directory. A name can't reach outside it or replace a file."""

    def __init__(self, directory: Path | None) -> None:
        self.directory = directory

    def _directory(self) -> Path:
        if self.directory is None:
            raise Refusal("snapshots_not_configured",
                          "the server was started without a snapshot directory",
                          "set PYNSV_SNAPSHOT_DIR, or start it with --snapshot-dir, and restart")
        return self.directory

    def path(self, name: str) -> tuple[str, Path]:
        directory = self._directory()
        name = name.strip().removesuffix(".json") if isinstance(name, str) else ""
        if not _SNAPSHOT_NAME.fullmatch(name):
            raise Refusal("invalid_snapshot_name",
                          "a snapshot name is 1 to 64 letters, digits, dots, dashes or "
                          "underscores, starting with a letter or digit",
                          "for example: before-change-1234")
        path = directory / f"{name}.json"
        # A link planted in the directory must not lead a read or a write out of it.
        if path.is_symlink() or path.resolve().parent != directory.resolve():
            raise Refusal("invalid_snapshot_name",
                          f"'{name}' is not a file in the snapshot directory")
        return name, path

    def names(self) -> list[str]:
        directory = self._directory()
        if not directory.is_dir():
            return []
        return sorted(p.stem for p in directory.glob("*.json")
                      if p.is_file() and not p.is_symlink() and _SNAPSHOT_NAME.fullmatch(p.stem))

    def exists(self, name: str) -> bool:
        return self.path(name)[1].exists()

    def load(self, name: str) -> tuple[str, Snapshot]:
        name, path = self.path(name)
        if not path.is_file():
            known = self.names()
            raise Refusal("unknown_snapshot", f"no snapshot named '{name}'",
                          f"snapshots: {_some(known)}" if known else "no snapshots are saved yet")
        try:
            return name, Snapshot.load(path)
        except (OSError, ValueError) as exc:
            log.warning("snapshot %s could not be read: %s", name, type(exc).__name__)
            raise Refusal("invalid_snapshot",
                          f"'{name}' doesn't read as a pyNSV snapshot") from None

    def save(self, name: str, snapshot: Snapshot) -> None:
        """Write a new snapshot. Never replaces one: a name that is taken is refused."""
        name, path = self.path(name)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Written whole under another name, then linked into place: the name appears
        # only when the file is complete, and linking fails if the name is taken.
        handle, scratch = tempfile.mkstemp(dir=path.parent, prefix=f".{name}.", suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as out:
                out.write(snapshot.model_dump_json(indent=2) + "\n")
            try:
                os.link(scratch, path)
            except FileExistsError:
                raise
            except OSError:     # a filesystem without hard links: create it directly
                with open(path, "x", encoding="utf-8") as out:
                    out.write(snapshot.model_dump_json(indent=2) + "\n")
                path.chmod(0o600)
        except FileExistsError:
            raise Refusal("snapshot_exists", f"a snapshot named '{name}' already exists",
                          "snapshots are never overwritten; choose another name") from None
        finally:
            Path(scratch).unlink(missing_ok=True)

    def listing(self) -> list[dict[str, Any]]:
        """What is saved, newest first, without loading every record into a model."""
        found: list[dict[str, Any]] = []
        for name in self.names():
            path = self._directory() / f"{name}.json"
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                devices = raw["devices"]
                found.append({
                    "name": name,
                    "created": str(raw.get("created", "")),
                    "devices": len(devices),
                    "features": sorted({f for d in devices.values()
                                        for f in d.get("features", {})}),
                    "not_read": sum(len(d.get("errors", {})) for d in devices.values()),
                })
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                continue    # some other JSON file; not ours to describe
        return sorted(found, key=lambda s: (s["created"], s["name"]), reverse=True)


# --- reading devices -----------------------------------------------------------------------

@dataclass
class _Reading:
    """One device as read: the same entry a snapshot holds, plus what kind each failure was.

    A snapshot keeps a failure as text only, so one loaded from disk has no kinds:
    its failures come back as ``unreachable`` (the device) or ``read_error`` (a feature).
    """
    entry: DeviceSnapshot
    kinds: dict[str, str] = field(default_factory=dict)     # feature, or "connect" -> kind


def _why(reading: _Reading, feature: str) -> tuple[str, str] | None:
    """None if the feature was read. Otherwise the kind of failure and what was said."""
    kind, said = status(reading.entry, feature, reading.kinds)
    return None if kind == "read" else (kind, said)


def _versions(features: Iterable[str]) -> dict[str, int]:
    """The version of each model, as a snapshot records it."""
    return {feature: MODELS[feature].schema_version for feature in features}


def _recorded(entry: DeviceSnapshot) -> set[str]:
    """The features a snapshot tried to read from a device, whether or not it could."""
    return tried(entry)[0]


def _commands(devices: Iterable[str], *snapshots: Snapshot) -> set[str]:
    """The extra Genie commands these snapshots hold for some devices."""
    return {command for snapshot in snapshots for name in devices if name in snapshot.devices
            for command in snapshot.devices[name].commands}


def _path_change(found: Compared, group: Group) -> dict[str, Any]:
    """What became of some paths, with one of them as it was and as it is."""
    was, now = told.example(found, group)
    starts = list(dict.fromkeys(words.called(node) for nodes in group.paths.values()
                                for node in nodes))
    row: dict[str, Any] = {
        "kind": group.said.kind, "meaning": told.TITLES[group.said.kind],
        "paths": told.size(group), "from": starts[:MAX_NAMED],
        "destinations": [show(prefix) for prefix in list(group.paths)[:MAX_NAMED]]}
    if happened := told.happened(group):
        row["what"] = happened
    for name, number in (("from_count", len(starts)), ("destinations_count", len(group.paths))):
        if number > MAX_NAMED:
            row[name] = number
    return row | {"example": {
        "from": words.called(now.start), "destination": show(now.address),
        "before": told.line(was, "did not have"),
        "after": told.line(now, "no longer has")}}


class Service:
    def __init__(self, settings: Settings, factory: TransportFactory | None = None,
                 redactor: Redactor | None = None) -> None:
        self.settings = settings
        self.redact = redactor or Redactor()
        self.store = SnapshotStore(settings.snapshot_dir)
        self._factory = factory or self._transport
        # Where the server's own files live is the operator's business, not the caller's.
        places = {text: place.name
                  for place in (settings.replay, settings.snapshot_dir,
                                settings.testbed.parent if settings.testbed else None,
                                settings.checks.parent if settings.checks else None,
                                settings.firewall_dir) if place
                  for text in (str(place), str(place.resolve())) if len(text) > 1}
        self._places = sorted(places.items(), key=lambda item: len(item[0]), reverse=True)
        collectors.available()      # load every collector now, before worker threads ask

    @property
    def source(self) -> str:
        return "replay" if self.settings.replay else "live"

    def _transport(self, device: Device) -> Transport:
        if self.settings.replay:
            return ReplayTransport(self.settings.replay, device.name)
        from ..transport.ssh import ssh_transport
        return ssh_transport(device)

    def _said(self, text: str) -> str:
        """Somebody else's words (a device, a library), made safe to pass on."""
        text = self.redact(text)
        for full, short in self._places:
            text = text.replace(full, short)
        return _brief(text)

    def _inventory(self) -> tuple[Testbed, dict[str, str], str]:
        path = self.settings.testbed
        if path is None:
            raise Refusal("testbed_not_configured", "the server was started without a testbed",
                          "set PYNSV_TESTBED, or start it with --testbed, and restart")
        try:
            testbed, skipped, fmt = load_inventory(path, self.settings.testbed_format)
        except Exception as exc:    # whatever a hand-written file can provoke
            log.warning("testbed %s did not load: %s", path, type(exc.__cause__ or exc).__name__)
            raise Refusal("testbed_invalid", _testbed_problem(path, exc)) from None
        self.redact.watch(testbed)
        return testbed, skipped, fmt

    @staticmethod
    def _feature(name: str) -> str:
        name = name.strip().lower() if isinstance(name, str) else ""
        if name not in MODELS:
            raise Refusal("unknown_feature", f"'{name}' is not a feature pyNSV reads",
                          f"features: {', '.join(MODELS)}")
        return name

    @staticmethod
    def _platform(name: str) -> str:
        name = name.strip().lower() if isinstance(name, str) else ""
        if name not in collectors.PLATFORMS:
            raise Refusal("unknown_platform", f"'{name}' is not a platform pyNSV reads",
                          f"platforms: {', '.join(collectors.PLATFORMS)}")
        return name

    def _features(self, names: str | Iterable[str] | None) -> list[str]:
        return [self._feature(n) for n in _names(names)] or list(FEATURES)

    @staticmethod
    def _chosen(known: Iterable[str], asked: str | Iterable[str] | None, where: str) -> list[str]:
        known = list(known)
        wanted = _names(asked)
        unknown = [n for n in wanted if n not in known]
        if unknown:
            raise Refusal("unknown_device", f"no device named {_some(unknown)} in {where}",
                          f"devices: {_some(known)}" if known else f"{where} has no devices")
        return wanted or known

    def _read_device(self, device: Device, features: list[str]) -> _Reading:
        """Read some features from one device. Whatever goes wrong is recorded, not raised."""
        reading = _Reading(DeviceSnapshot(platform=device.platform))
        entry = reading.entry

        def failed(key: str, kind: str, said: str) -> None:
            reading.kinds[key] = kind
            (entry.unsupported if kind == "not_supported" else entry.errors)[key] = self.redact(
                said)

        try:
            if not self.settings.replay:
                device.credentials()    # fail early and plainly if no login is set
            transport = self._factory(device)
            transport.open()
        except (InventoryError, logins.LoginError) as exc:
            failed("connect", "no_credentials", str(exc))
            return reading
        except TransportError as exc:
            failed("connect", "not_recorded" if self.settings.replay else "unreachable", str(exc))
            return reading
        except Exception as exc:    # one device must not take the others down with it
            log.exception("%s: unexpected error while connecting", device.name)
            failed("connect", "internal_error", f"unexpected {type(exc).__name__}")
            return reading
        try:
            for feature in features:
                try:
                    entry.features[feature] = collect(device, feature, transport).model_dump(
                        mode="json")
                except CommandNotSupported as exc:
                    failed(feature, "not_supported", str(exc).strip())
                except NotRecorded as exc:
                    failed(feature, "not_recorded", str(exc))
                except TransportError as exc:
                    failed(feature, "read_error", str(exc))
                except ParseError as exc:
                    failed(feature, "parse_error", str(exc))
                except LookupError as exc:
                    failed(feature, "no_collector", str(exc))
                except Exception as exc:
                    log.exception("%s: unexpected error reading %s", device.name, feature)
                    failed(feature, "internal_error", f"unexpected {type(exc).__name__}")
        finally:
            try:
                transport.close()
            except Exception:
                log.exception("%s: error while disconnecting", device.name)
        return reading

    def _read(self, devices: list[Device], features: list[str]) -> dict[str, _Reading]:
        workers = max(1, min(self.settings.workers, len(devices)))
        if workers == 1:
            return {d.name: self._read_device(d, features) for d in devices}
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="pynsv-read") as pool:
            readings = pool.map(lambda d: self._read_device(d, features), devices)
            return dict(zip((d.name for d in devices), readings, strict=True))

    def _device_report(self, reading: _Reading, features: list[str]) -> dict[str, Any]:
        """How reading one device went: a count per feature read, a reason per feature not."""
        entry = reading.entry
        report: dict[str, Any] = {"platform": entry.platform}
        if "connect" in entry.errors:
            return {**report, "status": reading.kinds.get("connect", "unreachable"),
                    "detail": self._said(entry.errors["connect"])}
        read: dict[str, int] = {}
        not_read: dict[str, dict[str, str]] = {}
        for feature in features:
            why = _why(reading, feature)
            if why is None:
                read[feature] = len(_table(entry.features[feature]))
            else:
                not_read[feature] = {"reason": why[0], "detail": self._said(why[1])}
        # A feature the device doesn't run is listed, but there was nothing to read.
        gaps = [f for f, why in not_read.items() if why["reason"] != "not_supported"]
        report["status"] = ("ok" if not not_read or (read and not gaps)
                            else "partial" if read else "failed")
        report["records"] = read
        if not_read:
            report["not_read"] = not_read
        return report

    # --- tools ----------------------------------------------------------------------------

    @_answers
    def list_devices(self, platform: str | None = None, limit: int = MAX_LISTED,
                     offset: int = 0) -> dict[str, Any]:
        testbed, skipped, fmt = self._inventory()
        asked = _text(platform)
        only = self._platform(asked) if asked else None
        rows: list[dict[str, Any]] = []
        missing: set[str] = set()
        for device in testbed.devices.values():
            if only is not None and device.platform != only:
                continue
            row: dict[str, Any] = {"name": device.name, "platform": device.platform,
                                   "host": device.host, "port": device.port}
            if self.settings.replay:
                row["recorded"] = (self.settings.replay / device.name).is_dir()
            else:
                unset = [v for v in (device.username_env, device.password_env)
                         if not logins.get(v)]
                row["login_ready"] = not unset
                missing.update(unset)
            rows.append(row)
        limit, offset = _window(limit, offset)
        page, paging = _page(rows, limit, offset)
        answer: dict[str, Any] = {
            "status": "ok", "testbed": self.settings.testbed.name if self.settings.testbed else "",
            "format": fmt, "source": self.source, "total": len(rows), "devices": page, **paging,
            "snapshots": "available" if self.settings.snapshot_dir else "not configured",
            "checks": "available" if self.settings.checks else "not configured",
            "firewall_configs": ("available" if self.settings.firewall_dir
                                 else "not configured"),
        }
        if missing:
            # The names of the variables, so the operator knows what to set. Never the values.
            answer["login_variables_not_set"] = sorted(missing)
        if skipped:
            # Devices in a pyATS testbed that pyNSV can't use, and why.
            answer["left_out"] = {name: self._said(why)
                                  for name, why in list(skipped.items())[:MAX_LISTED]}
            answer["left_out_count"] = len(skipped)
        return answer

    @_answers
    def list_features(self, feature: str | None = None,
                      platform: str | None = None) -> dict[str, Any]:
        one = _text(feature)
        wanted = [self._feature(one)] if one else list(MODELS)
        only = _text(platform)
        platforms = [self._platform(only)] if only else list(collectors.PLATFORMS)
        sent: dict[tuple[str, str], list[str]] = {}
        for found in collectors.available():
            commands = list(found.commands)
            if found.each:
                commands += [found.each.listing, found.each.command.format(name="<name>")]
            sent[(found.feature, found.platform)] = commands
        features: dict[str, Any] = {}
        for name in wanted:
            facts = _facts(name)
            values = {"state": list(_STATES[name])} if name in _STATES else {}
            if "protocol" in facts.filters:
                values["protocol"] = list(_PROTOCOLS)
            features[name] = {
                "about": facts.about,
                "key": facts.key,
                "fields": _fields(name),
                "filters": list(facts.filters),
                "filter_values": values,
                "not_compared_by_default": sorted(MODELS[name].volatile),
                **({"listed_when_higher": sorted(MODELS[name].rising)}
                   if MODELS[name].rising else {}),
                **({"taken_as_one_by_default": {field: sorted(values) for field, values
                                                in MODELS[name].alike.items()}}
                   if MODELS[name].alike else {}),
                "commands": {p: sent[(name, p)] for p in platforms if (name, p) in sent},
                "not_supported_on": [p for p in platforms if (name, p) not in sent],
            }
        return {"status": "ok", "pynsv_version": __version__, "platforms": platforms,
                "features": features}

    @_answers
    def get_state(self, feature: str, devices: str | Iterable[str] | None = None,
                  snapshot: str | None = None, vrf: str | None = None,
                  prefix: str | None = None, protocol: str | None = None,
                  neighbor: str | None = None, interface: str | None = None,
                  state: str | None = None, limit: int = DEFAULT_LIMIT,
                  offset: int = 0) -> dict[str, Any]:
        feature = self._feature(feature)
        filters = _Filters(_text(vrf), _text(prefix), _text(protocol), _text(neighbor),
                           _text(interface), _text(state))
        matches = _matcher(feature, filters)
        limit, offset = _window(limit, offset)
        saved_as = _text(snapshot)
        if saved_as:
            name, saved = self.store.load(saved_as)
            chosen = self._chosen(saved.devices, devices, f"snapshot '{name}'")
            readings = {n: _Reading(saved.devices[n]) for n in chosen}
            origin: dict[str, Any] = {"source": "snapshot", "snapshot": name,
                                      "created": saved.created}
        else:
            testbed, _, _ = self._inventory()
            chosen = self._chosen(testbed.devices, devices, "the testbed")
            readings = self._read([testbed.devices[n] for n in chosen], [feature])
            origin = {"source": self.source}
        per_device: dict[str, dict[str, Any]] = {}
        rows: list[dict[str, Any]] = []
        for name, reading in readings.items():
            why = _why(reading, feature)
            if why is not None:
                per_device[name] = {"status": why[0], "platform": reading.entry.platform}
                if why[1]:
                    per_device[name]["detail"] = self._said(why[1])
                continue
            table = _table(reading.entry.features[feature])
            matched = {key: record for key, record in sorted(table.items())
                       if matches(reading.entry.platform, record)}
            if filters.prefix and "/" not in filters.prefix:
                matched = _longest(matched)     # a route lookup, not a list of supernets
            per_device[name] = {"status": "ok", "platform": reading.entry.platform,
                                "total": len(table), "matched": len(matched),
                                **_breakdown(feature, matched.values())}
            rows.extend({"device": name, "key": key, **_lean(record)}
                        for key, record in matched.items())
        page, paging = _page(rows, limit, offset)
        return {"status": _overall(d["status"] for d in per_device.values()),
                "feature": feature, **origin, "filters": filters.given(),
                **_bounded(per_device), "matched": len(rows), "records": page, **paging}

    @_answers
    def take_snapshot(self, name: str, devices: str | Iterable[str] | None = None,
                      features: str | Iterable[str] | None = None) -> dict[str, Any]:
        name, _ = self.store.path(name)
        if self.store.exists(name):
            raise Refusal("snapshot_exists", f"a snapshot named '{name}' already exists",
                          "snapshots are never overwritten; choose another name")
        wanted = self._features(features)
        testbed, _, _ = self._inventory()
        chosen = self._chosen(testbed.devices, devices, "the testbed")
        readings = self._read([testbed.devices[n] for n in chosen], wanted)
        snapshot = Snapshot(created=datetime.now(UTC).isoformat(timespec="seconds"),
                            models=_versions(wanted),
                            devices={n: r.entry for n, r in readings.items()})
        reports = {n: self._device_report(r, wanted) for n, r in readings.items()}
        status = _overall(r["status"] for r in reports.values())
        saved = any(r.entry.features for r in readings.values())
        if saved:
            self.store.save(name, snapshot)
        answer: dict[str, Any] = {"status": status, "snapshot": name, "saved": saved,
                                  "created": snapshot.created, "source": self.source,
                                  "features": wanted, **_bounded(reports)}
        if not saved:
            answer["note"] = "Nothing could be read, so no snapshot was saved."
        elif status != "ok":
            answer["note"] = ("Saved, but incomplete: what could not be read is recorded in the "
                              "snapshot and can't be compared later.")
        return answer

    @_answers
    def list_snapshots(self, limit: int = MAX_LISTED, offset: int = 0) -> dict[str, Any]:
        limit, offset = _window(limit, offset)
        saved = self.store.listing()
        page, paging = _page(saved, limit, offset)
        return {"status": "ok", "total": len(saved), "snapshots": page, **paging}

    def _verdict(self, found: Comparison, commands: Iterable[str], limit: int, offset: int,
                 **about: Any) -> dict[str, Any]:
        """The verdict first, then ``about`` (which snapshots, when), then the detail."""
        rows = [{key: _lean(value) if key in ("before", "after") else value
                 for key, value in as_row(change).items()} for change in found.changes]
        page, paging = _page(rows, limit, offset)
        tally = {f"by_{name}": dict(Counter(r[name] for r in rows).most_common(MAX_LISTED))
                 for name in ("device", "feature", "kind")}
        gaps = [self._gap(table) for table in found.tables if not table.compared]
        answer = {"verdict": found.verdict, "complete": found.complete, **about,
                  "compared": found.compared,
                  "summary": {"changes": len(rows), **tally},
                  "changes": page, **paging,
                  "ignored_fields": {feature: sorted(names) for feature, names
                                     in sorted(found.left_out.items())},
                  "not_compared": gaps[:MAX_LISTED], "not_compared_count": len(gaps)}
        if unused := sorted(set(commands)):     # extra Genie commands; not compared here
            answer["commands_not_compared"] = unused[:MAX_LISTED]
        return answer

    def _gap(self, table: Table) -> dict[str, Any]:
        """One thing that wasn't compared: how each side stood, and what was said."""
        found: dict[str, Any] = {"device": table.device}
        if table.name:
            found["feature"] = table.name
        found |= {"before": table.before, "after": table.after}
        if table.model_changed:
            found["reason"] = "model_changed"
        if table.detail:
            found["detail"] = self._said(table.detail)
        return found

    @_answers
    def diff_snapshots(self, before: str, after: str,
                       devices: str | Iterable[str] | None = None,
                       features: str | Iterable[str] | None = None,
                       include_volatile: bool = False, limit: int = DEFAULT_LIMIT,
                       offset: int = 0) -> dict[str, Any]:
        before_name, old = self.store.load(before)
        after_name, new = self.store.load(after)
        both = list(dict.fromkeys((*old.devices, *new.devices)))
        chosen = self._chosen(both, devices, "these snapshots")
        wanted = self._features(features) if _names(features) else None
        limit, offset = _window(limit, offset)
        found = compare(old, new, devices=chosen, features=wanted, commands=False,
                        include_volatile=include_volatile)
        return {"status": "ok", **self._verdict(
            found, _commands(chosen, old, new), limit, offset,
            before={"snapshot": before_name, "created": old.created},
            after={"snapshot": after_name, "created": new.created})}

    @_answers
    def check_baseline(self, baseline: str, devices: str | Iterable[str] | None = None,
                       features: str | Iterable[str] | None = None,
                       include_volatile: bool = False,
                       limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
        baseline_name, old = self.store.load(baseline)
        chosen = self._chosen(old.devices, devices, f"baseline '{baseline_name}'")
        if not chosen:
            raise Refusal("empty_snapshot", f"baseline '{baseline_name}' holds no devices")
        asked = self._features(features) if _names(features) else None
        held: set[str] = set().union(*(_recorded(old.devices[n]) for n in chosen))
        wanted = asked or sorted(held, key=list(MODELS).index) or list(FEATURES)
        testbed, _, _ = self._inventory()
        limit, _ = _window(limit, 0)
        present = [n for n in chosen if n in testbed.devices]
        readings = self._read([testbed.devices[n] for n in present], wanted)
        new = Snapshot(created=datetime.now(UTC).isoformat(timespec="seconds"),
                       models=_versions(wanted),
                       devices={n: r.entry for n, r in readings.items()})
        found = compare(old, new, devices=present, features=asked, commands=False, baseline=True,
                        include_volatile=include_volatile,
                        kinds={n: reading.kinds for n, reading in readings.items()})
        found.tables += [Table(n, after="not_in_testbed") for n in chosen
                         if n not in testbed.devices]
        reports: dict[str, str] = {n: self._device_report(r, wanted)["status"]
                                   for n, r in readings.items()}
        not_read = {n: status for n, status in reports.items() if status != "ok"}
        answer: dict[str, Any] = {"status": _overall(reports.values()), **self._verdict(
            found, _commands(present, old, new), limit, 0,
            baseline={"snapshot": baseline_name, "created": old.created},
            checked=new.created, source=self.source, features=wanted,
            devices_checked=len(chosen),
            devices_not_fully_read=dict(list(not_read.items())[:MAX_LISTED]))}
        for unused in ("offset", "next_offset"):    # every call reads the devices again
            answer.pop(unused)
        if answer["has_more"]:
            answer["note"] = ("More changes than fit in one answer. To page through them, save "
                              "the current state with pynsv_take_snapshot and compare it to the "
                              "baseline with pynsv_diff_snapshots.")
        return answer

    # The operator's own checks

    def _mistakes(self, exc: CheckError) -> Refusal:
        said = [self._said(one) for one in exc.mistakes[:MAX_NAMED]]
        more = len(exc.mistakes) - len(said)
        return Refusal("checks_invalid", "; ".join(said) + (f"; and {more} more" if more else ""),
                       "the operator has to correct the file of checks, or what it names")

    @_answers
    def run_checks(self, snapshot: str | None = None, baseline: str | None = None,
                   limit: int = DEFAULT_LIMIT, offset: int = 0) -> dict[str, Any]:
        path = self.settings.checks
        if path is None:
            raise Refusal("checks_not_configured", "the server was started without checks",
                          "set PYNSV_CHECKS to a file of YAML checks, or start it with "
                          "--checks, and restart")
        limit, offset = _window(limit, offset)
        before = self.store.load(baseline)[1] if _text(baseline) and baseline else None
        saved_as = _text(snapshot)
        try:
            listed = checks.load(path)
            on_configs = checks.on_configs(listed)
            if saved_as:
                name, now = self.store.load(saved_as)
                planned = checks.plan(listed, {device: entry.platform for device, entry
                                               in now.devices.items()}, f"snapshot '{name}'")
                made = checks.make(planned, now, before)
                origin = {"source": "snapshot", "snapshot": name, "created": now.created}
            elif all(check.flows for check in listed):      # no device is needed for any of them
                made, origin = [], {"source": "saved configs"}
            else:
                made, created = self._check_devices(listed, before)
                origin = {"source": self.source, "created": created}
        except CheckError as exc:
            raise self._mistakes(exc) from None
        except (OSError, UnicodeDecodeError) as exc:
            log.warning("the checks did not load: %s", type(exc).__name__)
            raise Refusal("checks_invalid", f"{path.name} can't be read") from None
        order = ("failed", "not_checked", "passed", "skipped")
        results = sorted((*made, *on_configs), key=lambda one: order.index(one.outcome))
        outcomes = Counter(result.outcome for result in results)
        rows: list[dict[str, Any]] = []
        for result in results:
            row: dict[str, Any] = {"check": result.check.name, "device": result.device,
                                   "outcome": result.outcome}
            if result.why:
                row["why"] = [self._said(why) for why in result.why[:MAX_NAMED]]
            if len(result.why) > MAX_NAMED:
                row["why_count"] = len(result.why)
            rows.append(row)
        page, paging = _page(rows, limit, offset)
        open_ = outcomes["not_checked"]
        return {
            "status": "ok" if results and not open_ else
                      "failed" if open_ == len(results) else "partial",
            "verdict": "failed" if outcomes["failed"] else
                       "incomplete" if open_ or not results else "passed",
            "checks": path.name, **origin,
            "summary": {"checks": len({result.check.name for result in results}),
                        "devices": len({result.device for result in results}),
                        **{outcome: outcomes[outcome] for outcome in order}},
            "results": page, **paging}

    def _check_devices(self, listed: list[checks.Check], before: Snapshot | None,
                       ) -> tuple[list[checks.Result], str]:
        """Make the checks on the devices themselves. Only what a check needs is read."""
        testbed, _, _ = self._inventory()
        planned = checks.plan(listed, {name: device.platform for name, device
                                       in testbed.devices.items()}, "the testbed")
        plan = None
        if any(check.anta for check in listed):     # it takes a while to import
            from .. import anta
            try:
                plan = anta.prepare(listed, planned)
            except CheckError:
                raise
            except ValueError as exc:
                raise Refusal("anta_not_installed", self._said(str(exc))) from None
            planned = {device: rest for device, mine in planned.items()
                       if (rest := [check for check in mine if not check.anta])}
        needed = checks.needs(planned, testbed.devices)
        now = learn(Testbed(devices={name: testbed.devices[name] for name in needed}),
                    self._factory, {name: [f for f in MODELS if f in mine]
                                    for name, mine in needed.items()},
                    workers=self.settings.workers)
        made = checks.make(planned, now, before)
        if plan:
            from .. import anta
            made += anta.run(plan, testbed, self._factory, self.settings.workers)
        return made, now.created

    # What a firewall does, by its saved config

    def _configs(self) -> dict[str, Path]:
        """The saved configs there are, by name. A caller can only name one of these."""
        folder = self.settings.firewall_dir
        if folder is None:
            raise Refusal("firewall_configs_not_configured",
                          "the server was started without a folder of firewall configs",
                          "set PYNSV_FIREWALL_DIR, or start it with --firewall-dir, and restart")
        if not folder.is_dir():
            return {}
        return {path.name: path for path in sorted(folder.iterdir())
                if path.is_file() and not path.is_symlink()
                and _SNAPSHOT_NAME.fullmatch(path.name)}

    def _firewall(self, name: str) -> tuple[str, Firewall]:
        known, name = self._configs(), _text(name) or ""
        if name not in known:
            raise Refusal("unknown_config", f"there is no saved config '{_brief(name)}'",
                          f"configs: {_some(list(known))}" if known else
                          "no config is saved in the server's folder yet")
        try:
            if known[name].stat().st_size > MAX_CONFIG:
                raise Refusal("config_too_large", f"'{name}' is too large to be a config")
            return name, read_config(known[name].read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError) as exc:
            log.warning("config %s could not be read: %s", name, type(exc).__name__)
            raise Refusal("invalid_config", f"'{name}' doesn't read as the config of an ASA or "
                          "an FTD") from None

    def _bounded_lists(self, data: dict[str, Any], *names: str) -> dict[str, Any]:
        """Leave out the lists with nothing in them, and cut the others short."""
        found: dict[str, Any] = {}
        for name in names:
            if listed := data[name]:
                found[name] = [self._said(one) for one in listed[:MAX_NAMED * 2]]
                if len(listed) > MAX_NAMED * 2:
                    found[f"{name}_count"] = len(listed)
        return found

    @_answers
    def firewall_flow(self, config: str, source: str, destination: str, service: str,
                      interface: str | None = None,
                      source_port: int | None = None) -> dict[str, Any]:
        name, firewall = self._firewall(config)
        if source_port is not None and not 0 <= source_port <= 65535:
            raise Refusal("invalid_flow", "source_port goes up to 65535")
        asked = Flow(source.strip(), destination.strip(), service.strip(), source_port,
                     _text(interface))
        try:
            data = flow_data(firewall, asked)
        except ValueError as exc:
            raise Refusal("invalid_flow", self._said(str(exc)),
                          "for example from 10.0.10.20 to 10.0.0.20, service tcp/445") from None
        answer: dict[str, Any] = {
            "status": "partial" if data["verdict"] == "unsure" else "ok", "config": name,
            "firewall": firewall.name, "kind": firewall.kind, "flow": str(asked),
            "verdict": data["verdict"], "reason": self._said(data["reason"])}
        for key in ("rule", "otherwise", "to_ask_the_firewall"):
            if data[key] and data[key] != data["reason"]:
                answer[key] = self._said(data[key])
        answer |= {key: data[key] for key in ("arrives", "leaves") if data[key]}
        answer |= self._bounded_lists(data, "depends_on", "steps")
        if data["up_to_snort"]:
            answer["note"] = ("The rule passes this to Snort, which can still block it. What the "
                              "policy does there isn't in the config.")
        return answer

    @_answers
    def firewall_rules(self, config: str | None = None, compare_with: str | None = None,
                       limit: int = DEFAULT_LIMIT, offset: int = 0) -> dict[str, Any]:
        limit, offset = _window(limit, offset)
        if not _text(config):
            if _text(compare_with):
                raise Refusal("config_missing", "compare_with needs a config to compare")
            names = list(self._configs())
            page, paging = _page([{"config": name} for name in names], limit or MAX_LISTED, offset)
            return {"status": "ok", "total": len(names),
                    "configs": [row["config"] for row in page], **paging}
        name, firewall = self._firewall(config or "")
        if _text(compare_with):
            other, now = self._firewall(compare_with or "")
            data = change_data(firewall, now)
            rows = [{key: self._said(value) if isinstance(value, str) else
                     [self._said(one) for one in value[:MAX_NAMED]] if isinstance(value, list)
                     else value for key, value in row.items()} for row in data["changes"]]
            page, paging = _page(rows, limit, offset)
            gaps = self._bounded_lists(data, "too_tangled", "different_but_not_compared",
                                       "not_understood")
            answer: dict[str, Any] = {
                "status": "partial" if gaps else "ok",
                "verdict": "changed" if rows else "incomplete" if gaps else "unchanged",
                "before": name, "after": other, "summary": {"changes": len(rows)},
                "changes": page, **paging, **gaps}
        else:
            data = rules_data(firewall)
            rows = [{"rule": self._said(row["rule"]), "why": row["why"],
                     "after": [self._said(one) for one in row["after"][:MAX_NAMED]]}
                    for row in data["hidden"]]
            page, paging = _page(rows, limit, offset)
            gaps = self._bounded_lists(data, "too_tangled", "not_understood")
            answer = {"status": "partial" if gaps else "ok", "config": name,
                      "firewall": firewall.name, "kind": firewall.kind,
                      "summary": {"rules": data["rules"],
                                  "by_why": dict(Counter(row["why"] for row in rows)),
                                  "not_hit": len(data["not_hit"])},
                      "rules_that_do_nothing": page, **paging,
                      **self._bounded_lists(data, "not_hit"), **gaps}
        if firewall.kind == "FTD":
            answer["note"] = ("On an FTD a permit means that Snort decides, and what the policy "
                              "does there isn't in the config.")
        return answer

    # Where packets go, by the routing tables of a snapshot

    def _known(self, snapshot: str) -> tuple[str, Snapshot, Known]:
        name, saved = self.store.load(snapshot)
        try:
            return name, saved, Known(saved, name)
        except ValueError as exc:
            raise Refusal("no_routes", self._said(str(exc)),
                          "following a path takes the routes of the devices: take a snapshot "
                          "with every feature") from None

    @_answers
    def trace_path(self, snapshot: str, device: str, destination: str,
                   vrf: str | None = None) -> dict[str, Any]:
        name, saved, known = self._known(snapshot)
        self._chosen(known.devices, device, f"snapshot '{name}'")
        try:
            address = told.destination(destination.strip())
        except ValueError as exc:
            raise Refusal("invalid_destination", str(exc),
                          "give one IPv4 or IPv6 address") from None
        try:
            start = told.start(known, _text(device) or "", _text(vrf) or "default")
        except ValueError as exc:
            raise Refusal("no_routing_table", self._said(str(exc))) from None
        found = trace(Network(known), start, address)
        data = trace_data(found)
        hops, _ = _page(data.pop("hops"), MAX_LIMIT, 0)
        answer = {"status": "partial" if data["arrives"] is None else "ok",
                  "snapshot": name, "created": saved.created, **data,
                  "verdict": told.verdict(found.fate.ends),
                  "path": told.line(found, "no longer has"), "hops": hops}
        if len(hops) < len(found.hops):
            answer["hops_not_listed"] = len(found.hops) - len(hops)
        return answer | self._not_read(known.unread)

    @_answers
    def compare_paths(self, before: str, after: str, limit: int = DEFAULT_LIMIT,
                      offset: int = 0) -> dict[str, Any]:
        before_name, old, was = self._known(before)
        after_name, new, now = self._known(after)
        found = compare_paths(was, now)
        kinds = told.ordered(found)
        limit, offset = _window(limit, offset)
        page, paging = _page([_path_change(found, group) for groups in kinds.values()
                              for group in groups], limit, offset)
        sizes = {kind: sum(map(told.size, groups)) for kind, groups in kinds.items()}
        complete = not found.missing and "unknown" not in kinds
        doubts = unsure([found.before, found.after])
        answer: dict[str, Any] = {
            "status": "ok",
            "verdict": "changed" if kinds.keys() - {"unknown"} else
                       "unchanged" if complete else "incomplete",
            "complete": complete,
            "before": {"snapshot": before_name, "created": old.created},
            "after": {"snapshot": after_name, "created": new.created},
            "destinations": len(found.destinations),
            "summary": {"paths": sum(sizes.values()), "by_kind": sizes},
            "changes": page, **paging}
        if doubts:
            answer["next_hop_not_known"] = [end_data(end) for end in doubts[:MAX_LISTED]]
        return answer | self._not_read(found.missing, "not_compared")

    def _not_read(self, missing: dict[str, str], name: str = "routes_not_read") -> dict[str, Any]:
        """The devices a path can't be followed through, if there are any."""
        if not missing:
            return {}
        found: dict[str, Any] = {name: {device: self._said(why) for device, why
                                        in sorted(missing.items())[:MAX_LISTED]}}
        if len(missing) > MAX_LISTED:
            found[f"{name}_count"] = len(missing)
        return found

    @_answers
    def parse_output(self, platform: str, feature: str, output: str,
                     context: str | None = None, limit: int = DEFAULT_LIMIT,
                     offset: int = 0) -> dict[str, Any]:
        platform = self._platform(platform)
        feature = self._feature(feature)
        try:
            found = collectors.get(platform, feature)
        except LookupError:
            raise Refusal("not_supported", f"pyNSV does not read {feature} on {platform}",
                          "pynsv_list_features shows what each platform supports") from None
        expected: dict[str, Any] = {"command": found.command}
        if found.fallback:
            expected["or"] = list(found.fallback)
        if found.context:
            expected["context_commands"] = list(found.context)
        if not isinstance(output, str) or not output.strip():
            raise Refusal("empty_output", "there is no output to parse",
                          f"paste what the device printed for: {found.command}")
        if len(output) + len(context or "") > MAX_PASTE:
            raise Refusal("output_too_large",
                          f"more than {MAX_PASTE} characters; parse it with the pynsv "
                          "command line instead")
        limit, offset = _window(limit, offset)
        base = {"platform": platform, "feature": feature, "expects": expected}
        said = unknown_command_reply(output)
        if said:
            return {"status": "failed", **base,
                    "error": {"code": "not_supported",
                              "message": f"the device did not know the command: {_brief(said)}"}}
        try:
            model = found.read(output, context or "")
        except ParseError as exc:
            return {"status": "failed", **base,
                    "error": {"code": "parse_error", "message": self._said(str(exc))}}
        except Exception as exc:    # pasted text can be anything at all
            log.warning("parse_output: %s reading %s %s", type(exc).__name__, platform, feature)
            return {"status": "failed", **base,
                    "error": {"code": "parse_error",
                              "message": f"the output is not what '{found.command}' prints"}}
        table = _table(model.model_dump(mode="json"))
        rows = [{"key": key, **_lean(record)} for key, record in sorted(table.items())]
        page, paging = _page(rows, limit, offset)
        answer: dict[str, Any] = {"status": "ok", **base, "total": len(rows),
                                  **_breakdown(feature, table.values()),
                                  "records": page, **paging}
        if not rows:
            answer["note"] = (f"No records were found. That is the right answer only if the "
                              f"output came from: {found.command}")
        return answer

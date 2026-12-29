"""Helpers shared by the collectors."""
from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable
from typing import Any

from ..models import Health, HealthReading
from . import ParseError

# Abbreviations each platform uses in some outputs -> the name it uses in its config.
_ABBREVIATIONS: dict[str, dict[str, str]] = {
    "iosxe": {
        "et": "Ethernet", "fa": "FastEthernet", "gi": "GigabitEthernet", "te": "TenGigabitEthernet",
        "twe": "TwentyFiveGigE", "fo": "FortyGigabitEthernet", "hu": "HundredGigE",
        "lo": "Loopback", "po": "Port-channel", "vl": "Vlan", "tu": "Tunnel",
    },
    "iosxr": {
        "fa": "FastEthernet", "gi": "GigabitEthernet", "te": "TenGigE", "tf": "TwentyFiveGigE",
        "fo": "FortyGigE", "fi": "FiftyGigE", "hu": "HundredGigE", "th": "TwoHundredGigE",
        "fh": "FourHundredGigE", "be": "Bundle-Ether", "lo": "Loopback", "mg": "MgmtEth",
        "bv": "BVI", "ti": "tunnel-ip", "tt": "tunnel-te",
    },
    "asa": {
        "et": "Ethernet", "gi": "GigabitEthernet", "te": "TenGigabitEthernet",
        "ma": "Management", "po": "Port-channel", "lo": "Loopback", "tu": "Tunnel",
    },
    "nxos": {"eth": "Ethernet", "lo": "loopback", "po": "port-channel", "vlan": "Vlan"},
    "eos": {
        "et": "Ethernet", "lo": "Loopback", "po": "Port-Channel", "ma": "Management",
        "vl": "Vlan",
    },
}
_NAME = re.compile(r"^([A-Za-z-]+?)(\d.*)$")


def canonical_interface(name: str, platform: str) -> str:
    """Expand an abbreviated interface name (Gi0/1 -> GigabitEthernet0/1); full names pass."""
    name = name.strip()
    m = _NAME.match(name)
    if not m:
        return name
    full = _ABBREVIATIONS.get(platform, {}).get(m.group(1).lower())
    return f"{full}{m.group(2)}" if full else name


def _alike(name: str) -> str:
    """TenGigE on IOS-XR is TenGigabitEthernet on IOS-XE."""
    return re.sub(r"(?<=[a-z])gigabitethernet$", "gige", name)


# Every platform's names together, in lower case, and what each abbreviation is short for.
_FULL = {full.lower() for names in _ABBREVIATIONS.values() for full in names.values()}
_SHORT = {short: full.lower() for names in _ABBREVIATIONS.values()
          for short, full in names.items()}


def any_interface(name: str) -> str:
    """One spelling for Gi1/0/1, gig1/0/1 and GigabitEthernet1/0/1, whatever the platform."""
    name = name.strip().lower()
    m = re.match(r"([a-z-]+)(\d.*)", name)
    if not m:
        return name
    full = {_alike(known) for known in _FULL if known.startswith(m[1])}
    return (full.pop() if len(full) == 1 else _alike(_SHORT.get(m[1], m[1]))) + m[2]


def normalize_mac(value: str | None) -> str | None:
    """Any common MAC format -> aa:bb:cc:dd:ee:ff. None if it isn't a MAC."""
    digits = re.sub(r"[^0-9a-fA-F]", "", value or "").lower()
    if len(digits) != 12:
        return None
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def to_int(value: Any) -> int | None:
    """An int from device output, or None when it is blank or not a number."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip().replace(",", "")
    return int(text) if re.fullmatch(r"-?\d+", text) else None


def cidr(address: str, length_or_mask: Any) -> str:
    """Address plus a prefix length or dotted mask -> 'address/length'."""
    net = ipaddress.ip_interface(f"{address}/{length_or_mask}")
    return f"{net.ip}/{net.network.prefixlen}"


def canonical_ip(text: str) -> str:
    """An IPv6 address or prefix in its short lower-case form. Anything else is returned as is.

    IOS prints 2001:DB8::1 where every other platform prints 2001:db8::1.
    """
    if ":" not in text:
        return text
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def blank_to_none(value: Any) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None


def load_json(output: str, command: str) -> dict[str, Any]:
    """Parse a device's JSON output, tolerating text before the first brace (a prompt, a banner)."""
    start = output.find("{")
    if start < 0:
        raise ParseError(f"'{command}' did not return JSON")
    try:
        data = json.loads(output[start:])
    except json.JSONDecodeError as exc:
        raise ParseError(f"'{command}' returned JSON that doesn't parse: {exc}") from exc
    if not isinstance(data, dict):
        raise ParseError(f"'{command}' returned JSON that isn't an object")
    return data


def load_json_documents(output: str, command: str) -> list[dict[str, Any]]:
    """Every JSON object in the output of several commands, one after another."""
    decoder = json.JSONDecoder()
    found: list[dict[str, Any]] = []
    start = output.find("{")
    while start >= 0:
        try:
            data, end = decoder.raw_decode(output, start)
        except json.JSONDecodeError as exc:
            raise ParseError(f"'{command}' returned JSON that doesn't parse: {exc}") from exc
        if not isinstance(data, dict):
            raise ParseError(f"'{command}' returned JSON that isn't an object")
        found.append(data)
        start = output.find("{", end)
    return found


_BGP_STATES = ("idle", "connect", "active", "opensent", "openconfirm", "established")


def bgp_state(text: str) -> str:
    """'Idle (Admin)', 'OpenSent', 'Estab' -> one of the six BGP states."""
    word = re.sub(r"[^a-z]", "", text.split("(")[0].lower())
    if word.startswith("estab"):
        return "established"
    if word == "shut":
        # NX-OS, for a neighbour shut down in the config: 'Shut (Admin)'.
        return "idle"
    if word in _BGP_STATES:
        return word
    raise ParseError(f"unknown BGP state '{text}'")


def bgp_shut(text: str) -> bool:
    """True when a state says the neighbour is shut down in the config: 'Idle (Admin)'."""
    return "(admin)" in text.lower().replace(" ", "")


_OSPF_STATES = {
    "down": "down", "attempt": "attempt", "init": "init",
    "2way": "2way", "2ways": "2way", "twoway": "2way",
    "exstart": "exstart", "exchstart": "exstart",
    "exchange": "exchange", "loading": "loading", "full": "full",
}


def ospf_state(text: str) -> str:
    word = re.sub(r"[^a-z0-9]", "", text.lower())
    if word in _OSPF_STATES:
        return _OSPF_STATES[word]
    raise ParseError(f"unknown OSPF state '{text}'")


def ospf_role(text: str | None) -> str | None:
    word = re.sub(r"[^a-z]", "", (text or "").lower())
    return word if word in ("dr", "bdr", "drother") else None


def elected_role(who: str | None, dr: Any, bdr: Any) -> str | None:
    """A neighbour's role from the DR and BDR of its segment, for output with no role column.

    ``who`` is the neighbour the way the DR and BDR are named: its interface address
    in OSPFv2, its router ID in OSPFv3. No DR means a point-to-point link, or an
    election that hasn't finished: no role.
    """
    dr, bdr = blank_to_none(dr), blank_to_none(bdr)
    if not who or dr in (None, "0.0.0.0"):
        return None
    if who == dr:
        return "dr"
    return "bdr" if who == bdr else "drother"


def dotted_area(value: Any) -> str | None:
    """OSPF area as dotted quad: 0 -> 0.0.0.0, '0.0.0.10' unchanged."""
    text = blank_to_none(value)
    if text is None:
        return None
    if text.isdigit():
        return str(ipaddress.IPv4Address(int(text)))
    return text


def attached_default(protocol: str, value: int | None) -> int | None:
    """Preference or metric for a route: 0 for the device's own subnets when it prints none."""
    return 0 if value is None and protocol in ("connected", "local") else value


def _one_of(known: dict[str, str], what: str, text: Any) -> str:
    word = re.sub(r"[^a-z]", "", str(text).lower())
    if word in known:
        return known[word]
    raise ParseError(f"unknown {what} '{text}'")


def stp_role(text: Any) -> str:
    return _one_of({
        "root": "root", "desg": "designated", "designated": "designated", "altn": "alternate",
        "alternate": "alternate", "back": "backup", "backup": "backup", "mstr": "master",
        "master": "master", "disabled": "disabled", "dis": "disabled"}, "spanning tree role", text)


def stp_state(text: Any) -> str:
    return _one_of({
        "fwd": "forwarding", "forwarding": "forwarding", "blk": "blocking",
        "blocking": "blocking", "discarding": "blocking", "lrn": "learning",
        "learning": "learning", "lis": "listening", "listening": "listening",
        "dis": "disabled", "disabled": "disabled", "bkn": "broken", "broken": "broken"},
        "spanning tree state", text)


def gateway_state(text: Any) -> str:
    """HSRP's and VRRP's states in one set of words."""
    return _one_of({
        "active": "active", "master": "active", "standby": "standby", "backup": "standby",
        "listen": "listen", "speak": "listen", "learn": "down", "init": "down",
        "initial": "down", "initialize": "down", "stopped": "down", "disabled": "down"},
        "gateway state", str(text).partition("(")[0])


def isis_level(text: Any) -> str:
    """L1, level-1 and 1; L1L2, level-1-2 and 1-2."""
    digits = re.sub(r"[^12]", "", str(text))
    if digits in ("1", "2", "12"):
        return "-".join(digits)
    raise ParseError(f"unknown IS-IS level '{text}'")


def isis_state(text: Any) -> str:
    return _one_of({"up": "up", "init": "init", "initializing": "init", "down": "down",
                    "lost": "down"},
                   "IS-IS state", text)


# What devices call the state of a fan, a sensor, a power supply or the memory.
_HEALTH = (
    ("critical", ("not ok", "critical", "fault", "fail", "bad", "red", "no input", "shutdown")),
    ("warning", ("warning", "minor", "major", "severe", "yellow")),
    ("ok", ("ok", "good", "green", "normal", "healthy")),
)


def health_state(word: str) -> str:
    """'No Input Power' is critical, 'GREEN' is ok, and a word nobody knows is unknown."""
    said = word.lower()
    return next((state for state, words in _HEALTH
                 if any(re.search(rf"\b{one}", said) for one in words)), "unknown")


def readings(found: Iterable[HealthReading]) -> Health:
    return Health(readings={f"{one.kind}|{one.name}": one for one in found})

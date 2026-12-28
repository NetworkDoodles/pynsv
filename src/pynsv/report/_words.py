"""What the formats share: how a value, a number and a time are written."""
from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from ..compare import Side

MAX_VALUE = 160     # characters of one value

# What XML can't hold, escaped or not, and what does no good in the other formats either.
_UNPRINTABLE = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def clean(text: str) -> str:
    return _UNPRINTABLE.sub("\ufffd", text)


def count(number: int, noun: str) -> str:
    return f"{number:,} {noun}{'' if number == 1 else 's'}"


def short(said: str, most: int = 400) -> str:
    return said if len(said) <= most else said[:most - 3] + "..."


def when(side: Side) -> str:
    """The time a side was read, as a person writes it. Empty if the snapshot doesn't say."""
    try:
        at = datetime.fromisoformat(side.created)
    except ValueError:
        return ""
    at = at.astimezone(UTC) if at.tzinfo else at
    return f"{at.day} {at:%B %Y, %H:%M}{' UTC' if at.tzinfo else ''}"


def shown(value: Any) -> str:
    """A value as a person would write it, on one line."""
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict):
        kept = {k: v for k, v in value.items() if v is not None and v != [] and v != {}}
        out = ", ".join(f"{k}: {shown(v)}" for k, v in kept.items()) or "empty"
    elif isinstance(value, list):
        out = ", ".join(shown(v) for v in value) or "empty"
    else:
        out = str(value)
    return short(" ".join(clean(out).split()), MAX_VALUE)


def code(value: str) -> str:
    """Text as Markdown code: nothing in it is formatting, a link or the end of the cell."""
    value = " ".join(clean(value).split()).replace("|", "\\|")
    longest = max((len(run) for run in re.findall("`+", value)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if value.startswith("`") or value.endswith("`") else ""
    return f"{fence}{pad}{value}{pad}{fence}" if value else ""


def rows(head: tuple[str, ...], body: list[tuple[str, ...]]) -> list[str]:
    """A Markdown table."""
    lines = [head, ("---",) * len(head), *body]
    return ["| " + " | ".join(line) + " |" for line in lines]

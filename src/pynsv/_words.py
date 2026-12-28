"""How a number, a list of names and a likely slip are written, the same way in every message."""
from __future__ import annotations

import difflib
from collections.abc import Iterable
from typing import Any


def count(number: int, noun: str) -> str:
    """'1 device', '1,200 devices'"""
    return f"{number:,} {noun}{'' if number == 1 else 's'}"


def either(words: Iterable[Any], last: str = "or") -> str:
    """'r1, r2 or r3'"""
    *most, end = map(str, words)
    return f" {last} ".join(filter(None, (", ".join(most), end)))


def suggest(word: str, known: Iterable[str]) -> str:
    """'. Did you mean state?', if something is close to what was written."""
    names = {name.casefold(): name for name in known}
    close = difflib.get_close_matches(word.casefold(), names, 1)
    return f". Did you mean {names[close[0]]}?" if close else ""

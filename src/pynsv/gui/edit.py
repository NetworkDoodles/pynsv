"""Adding a device to the testbed and a check to the list, for people who'd rather not write
YAML. The files stay the ones a person can edit: something is only ever added at the end, and
only if the file then says what it said before, and the new part."""
from __future__ import annotations

import json
import re
import tempfile
from collections.abc import Callable
from pathlib import Path

import yaml

from .. import checks
from ..checks import CheckError
from ..inventory import InventoryError, load_testbed
from .folder import Folder, Problem

NEW_CHECKS = "checks.yaml"
_PLAIN = re.compile(r"[A-Za-z0-9][\w.-]*")


def scalar(text: str) -> str:
    """A name as YAML: bare where that is safe, quoted where it would be read as something
    else, such as 'on' or 'null'."""
    plain = _PLAIN.fullmatch(text) and yaml.safe_load(text) == text
    return text if plain else json.dumps(text)


def add_device(folder: Folder, name: str, host: str, platform: str) -> None:
    """Add a device to the testbed. Makes the file if there is none."""
    name, host = " ".join(name.split()), host.strip()
    if not name or not host:
        raise Problem("A device needs a name and an address")
    path = folder.testbed or folder.root / "testbed.yaml"
    before = load_testbed(path).devices if path.is_file() else {}
    if name in before:
        raise Problem(f"There is a device {name} in {path.name} already")
    old = path.read_text(encoding="utf-8") if path.is_file() else ""
    if path.suffix.lower() == ".csv":
        raise Problem(f"{path.name} is a CSV file. Add a line to it: {name},{host},{platform}")
    indent = re.search(r"^devices:[^\n]*\n(?:[ \t]*(?:#[^\n]*)?\n)*( +)\S", old, re.MULTILINE)
    pad = indent[1] if indent else "  "
    lines = [f"{pad}{scalar(name)}:", f"{pad}  host: {scalar(host)}",
             f"{pad}  platform: {scalar(platform)}"]
    start = "" if re.search(r"^devices:\s*(#.*)?$", old, re.MULTILINE) else "devices:\n"
    text = (old.rstrip("\n") + "\n" if old.strip() else "") + start + "\n".join(lines) + "\n"

    def right(file: Path) -> bool:
        after = load_testbed(file).devices
        new = after.pop(name, None)
        return after == before and new is not None and (new.host, new.platform) == (host, platform)

    _replace(path, text, right, "\n".join(lines))


def add_check(folder: Folder, text: str) -> None:
    """Add a check, written as an item of the list: '- name: ...'"""
    there = folder.checks
    path = there[0] if there else folder.root / NEW_CHECKS
    if path.is_dir():
        path /= "added.yaml"
    before = [check.name for check in folder.listed()]
    old = path.read_text(encoding="utf-8") if path.is_file() else ""
    indent = re.search(r"^( *)- ", old, re.MULTILINE)
    pad = indent[1] if indent else "  "
    lines = "\n".join(pad + line if line else "" for line in text.strip("\n").split("\n"))
    text = f"{old.rstrip(chr(10))}\n\n{lines}\n" if old.strip() else f"checks:\n{lines}\n"
    mine = [check.name for check in checks.load(path)] if old.strip() else []

    def right(file: Path) -> bool:
        after = [check.name for check in checks.load(file)]
        if after[-1] in before:
            raise Problem(f"There is a check named '{after[-1]}' already")
        return after[:-1] == mine

    _replace(path, text, right, lines)


def _replace(path: Path, text: str, right: Callable[[Path], bool], lines: str) -> None:
    """Write a file, once it is clear that it reads the way it should."""
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".pynsv-") as room:
        new = Path(room) / path.name
        new.write_text(text, encoding="utf-8")
        try:
            good = right(new)
        except (InventoryError, CheckError) as exc:
            said = str(exc).replace(str(new), path.name)
            raise Problem(f"That can't be added: {said}") from exc
        if not good:
            raise Problem(f"{path.name} is laid out in a way that nothing can be added to it from "
                          f"here. Add this to it yourself:\n{lines}")
        if path.exists():
            new.chmod(path.stat().st_mode & 0o777)
        new.replace(path)

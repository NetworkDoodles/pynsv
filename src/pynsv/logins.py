"""Where a login comes from: the environment first, then the vault if there is one.

A testbed names variables, never values. Everything that needs a value asks here, so a login
can be in either place without the testbed saying which.
"""
from __future__ import annotations

import os
import sys
from typing import Protocol

VAULT, KEY_FILE = "PYNSV_VAULT", "PYNSV_VAULT_KEY_FILE"


class LoginError(ValueError):
    """There is a place to look for logins, but it can't be read."""


class Store(Protocol):
    """Something other than the environment that holds logins."""

    def get(self, name: str) -> str | None: ...


def store() -> Store | None:
    """The vault the environment points to. It is read anew each time, so a login that was
    changed counts from the next connection on."""
    if not os.environ.get(VAULT) and not os.environ.get(KEY_FILE):
        return None
    from .vault import Vault
    return Vault.from_environment()


def get(name: str) -> str | None:
    """The value of a login variable. An empty one in the environment doesn't hide the vault's."""
    value = os.environ.get(name)
    if value:
        return value
    held = store()
    found = held.get(name) if held else None
    return value if found is None else found


if __name__ == "__main__":      # how ssh gets the password of a jump host: see transport/_jump.py
    sys.stdout.buffer.write((get(sys.argv[1]) or "").encode() + b"\n")

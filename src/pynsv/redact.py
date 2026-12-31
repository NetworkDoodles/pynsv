"""Keep login values out of what pyNSV says: answers, snapshots, reports and logs.

pyNSV looks a login up when it opens a connection and never writes it anywhere.
What could still carry one is text written by something else: an SSH library's
error, a device's refusal. So every such string goes
through a ``Redactor`` before it is returned, logged or written into a snapshot.

Parsed device state is not rewritten. It comes from show commands through typed
parsers, and replacing a login that happens to be a common word ("cisco") would
corrupt the data.
"""
from __future__ import annotations

import logging
from collections.abc import Mapping

from . import logins
from .inventory import Testbed

MARK = "<redacted>"
_DEFAULT_NAMES = ("PYNSV_USERNAME", "PYNSV_PASSWORD", "PYNSV_ENABLE",
                  "PYNSV_JUMP_USERNAME", "PYNSV_JUMP_PASSWORD")


class Redactor:
    """Replaces the testbed's login values wherever they appear in a string."""

    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        self._look_up = logins.get if environ is None else environ.get
        self._values: tuple[str, ...] = ()
        self._watch(_DEFAULT_NAMES)

    def _watch(self, names: tuple[str, ...]) -> None:
        values = set(self._values) | {self._look_up(name) for name in set(names)}
        # Longest first, so a password that contains the username goes whole.
        self._values = tuple(sorted((v for v in values if v), key=len, reverse=True))

    def watch(self, testbed: Testbed) -> None:
        """Start hiding the logins this testbed's devices use. Nothing is ever forgotten."""
        self._watch(tuple(name for device in testbed.devices.values()
                          for name in (device.username_env, device.password_env,
                                       device.enable_env)))
        self._watch(tuple(name for device in testbed.devices.values() if device.jump
                          for name in (device.jump.username_env, device.jump.password_env)))

    def __call__(self, text: str) -> str:
        for value in self._values:
            text = text.replace(value, MARK)
        return text


class RedactingFormatter(logging.Formatter):
    """A log formatter that redacts the finished line, traceback included."""

    def __init__(self, redactor: Redactor, fmt: str) -> None:
        super().__init__(fmt)
        self._redactor = redactor

    def format(self, record: logging.LogRecord) -> str:
        return self._redactor(super().format(record))

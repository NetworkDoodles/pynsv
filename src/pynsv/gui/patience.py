"""How long ``pynsv serve`` waits for somebody who connects and then doesn't ask for anything.

uvicorn waits for ever. A thousand connections, each with half a request, are then enough to keep
everybody else out, and that takes no login.
"""
from __future__ import annotations

import asyncio
from typing import Any

import h11
from uvicorn.protocols.http.h11_impl import H11Protocol

PATIENCE = 20       # seconds for a whole request to get here


class Patient(H11Protocol):
    _late: asyncio.TimerHandle | None = None

    def connection_made(self, transport: Any) -> None:
        super().connection_made(transport)
        self._watch()

    def data_received(self, data: bytes) -> None:
        super().data_received(data)
        self._watch()

    def connection_lost(self, exc: Exception | None) -> None:
        self._calm()
        super().connection_lost(exc)

    def _watch(self) -> None:
        """Start to wait for the rest of a request, or stop if all of it is here. More of it
        doesn't start the wait anew: a byte now and then would keep it going."""
        if self.conn.their_state not in (h11.IDLE, h11.SEND_BODY):
            self._calm()
        elif self._late is None:
            self._late = self.loop.call_later(PATIENCE, self.transport.abort)

    def _calm(self) -> None:
        if self._late:
            self._late.cancel()
            self._late = None

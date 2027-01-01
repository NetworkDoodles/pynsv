"""Taking a snapshot while the pages show how far it is."""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

from ..checks import Result
from ..collectors import ParseError
from ..inventory import InventoryError, Testbed
from ..snapshot import DeviceSnapshot, Snapshot
from .folder import Folder, Problem

State = Literal["waiting", "reading", "read", "partly", "failed"]


@dataclass
class Row:
    """One device of a job."""

    state: State = "waiting"
    said: str = ""


@dataclass
class Job:
    """One snapshot being taken. Devices are read on several threads, each on its own row."""

    rows: dict[str, Row]
    more: tuple[str, ...] = ()      # tables to read besides the usual ones
    anta: list[Result] = field(default_factory=list)    # of the tests that ask a device itself
    started: datetime = field(default_factory=lambda: datetime.now(UTC))
    saved: str = ""         # the name of the snapshot, once it is there
    error: str = ""         # why there isn't one
    over: bool = False
    _then: Callable[[], object] | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def finished(self) -> int:
        return sum(row.state not in ("waiting", "reading") for row in self.rows.values())

    def then(self, do: Callable[[], object]) -> None:
        """Something to do once it is over, which it may be already."""
        with self._lock:
            if not self.over:
                self._then = do
                return
        do()

    def end(self) -> None:
        with self._lock:
            self.over, do = True, self._then
        if do:
            do()

    def reading(self, device: str) -> None:
        self.rows[device].state = "reading"

    def done(self, device: str, entry: DeviceSnapshot) -> None:
        row = self.rows[device]
        if "connect" in entry.errors:
            row.said, row.state = entry.errors["connect"], "failed"
        elif entry.errors:
            row.said = "Not read: " + ", ".join(sorted(entry.errors))
            row.state = "partly"
        else:
            row.state = "read"


# Reads the devices of a testbed, and tells the job about each of them as it goes.
Read = Callable[[Testbed, Job], Snapshot]


class Jobs:
    """The snapshot being taken, or the last one that was. There is one at a time."""

    def __init__(self, folder: Folder, read: Read):
        self.folder = folder
        self.last: Job | None = None
        self._read = read
        self._lock = threading.Lock()

    @property
    def running(self) -> bool:
        return self.last is not None and not self.last.over

    def start(self, testbed: Testbed, more: Iterable[str] = ()) -> Job:
        if not testbed.devices:
            raise Problem("There are no devices to read")
        with self._lock:
            if self.running:
                raise Problem("A snapshot is being taken already")
            job = self.last = Job({name: Row() for name in testbed.devices}, tuple(more))
        threading.Thread(target=self._run, args=(testbed, job), name="pynsv-gui-snapshot",
                         daemon=True).start()
        return job

    def _run(self, testbed: Testbed, job: Job) -> None:
        try:
            snapshot = self._read(testbed, job)
            job.saved = self.folder.keep(snapshot, job.anta).name
        except (Problem, InventoryError, ParseError, OSError, ValueError) as exc:
            job.error = str(exc)
        except Exception:
            logging.getLogger(__name__).exception("the snapshot failed")
            job.error = ("Something went wrong in pyNSV. The terminal it runs in, or its log, "
                         "says more.")
        finally:
            job.end()

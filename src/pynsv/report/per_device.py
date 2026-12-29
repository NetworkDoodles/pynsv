"""A check, cut up by device, for the plugins that show it on a device's page in NetBox or
Nautobot. What is made here is what both plugins store, so a change to it needs a new
``FORMAT`` and plugins that know both."""
from __future__ import annotations

from typing import Any

from .. import __version__
from ..checks import Checked
from ..compare import Comparison
from . import _as_data, _checks

FORMAT = 1
MOST = 500      # changes kept of one device. The report has them all


def per_device(found: Comparison | None, checked: Checked | None) -> list[dict[str, Any]]:
    """One entry for each device that something can be said about."""
    compared = _as_data(found) if found else {}
    made = _checks.as_data(checked) if checked else {}
    after = compared.get("after") or made.get("read") or {}
    names = dict.fromkeys([
        *(table.device for table in (found.tables if found else [])),
        *(row["device"] for row in made.get("results", []) if row["outcome"] != "skipped")])
    entries = []
    for name in names:
        changes, gaps, results = (
            [{key: value for key, value in row.items() if key != "device"}
             for row in rows if row["device"] == name]
            for rows in (compared.get("changes", []), compared.get("not_compared", []),
                         made.get("results", [])))
        # What a device has never had is no gap. It is in the report, and says nothing here.
        gaps = [row for row in gaps if row["gap"]]
        outcomes = {row["outcome"] for row in results}
        entries.append({
            "device": name,
            "verdict": "failed" if "failed" in outcomes else "changed" if changes else
                       "incomplete" if gaps or "not_checked" in outcomes else "passed",
            "read": after.get("created"),
            "data": {
                "format": FORMAT, "pynsv_version": __version__, "live": after.get("live", False),
                "baseline": compared.get("before"),
                "change_count": len(changes), "changes": changes[:MOST],
                "not_compared": gaps, "checks": results}})
    return entries

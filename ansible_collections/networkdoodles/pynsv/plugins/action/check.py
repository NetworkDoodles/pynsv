from __future__ import annotations

import json
import os

from ansible_collections.networkdoodles.pynsv.plugins.plugin_utils.pynsv import (
    COMMON,
    PynsvAction,
    said,
)

SHOWN = 20         # lines in the message. The result has everything


class ActionModule(PynsvAction):
    BYPASS_HOST_LOOP = True

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        _, args = self.validate_argument_spec({
            "baseline": {"type": "path"},
            "checks": {"type": "list", "elements": "path"},
            "snapshot": {"type": "path"},
            "save": {"type": "path"},
            "reports": {"type": "list", "elements": "path"},
            "hosts": {"type": "list", "elements": "str"},
            **COMMON}, required_one_of=[["baseline", "checks"]],
            mutually_exclusive=[["snapshot", "hosts"], ["snapshot", "save"]])
        command = ["check", "--format", "json"]
        if args["baseline"]:
            command += ["--baseline", self.path(args["baseline"])]
        if args["checks"]:
            command += ["--checks"] + [self.path(one) for one in args["checks"]]
        written = []
        if not self._task.check_mode:
            for option, names in (("--report", args["reports"] or []),
                                  ("--save", [args["save"]] if args["save"] else [])):
                for name in names:
                    written.append(self.path(name))
                    os.makedirs(os.path.dirname(written[-1]), exist_ok=True)
                    command += [option, written[-1]]
        hosts = None
        if args["snapshot"]:
            command += ["--snapshot", self.path(args["snapshot"])]
        else:
            hosts = self.hosts(args, task_vars)
        done = self.run_pynsv(args, command, task_vars, hosts)
        try:
            answer = json.loads(done.stdout)
        except ValueError:
            return {**result, "failed": True, "msg": said(done)}
        checked = answer.get("checks") or {}
        failed = [one for one in checked.get("results", []) if one["outcome"] == "failed"]
        unread = [one for one in checked.get("results", []) if one["outcome"] == "not_checked"]
        changes, gaps = answer.get("changes", []), answer.get("not_compared", [])
        result.update(
            changed=False, failed=done.returncode != 0, written=written, changes=changes,
            not_compared=gaps, failed_checks=failed, not_checked=unread,
            msg=_headline(args, changes, gaps, failed, unread))
        if done.returncode and done.stderr.strip():
            result["warnings"] = [done.stderr.strip()]
        return result


def _headline(args, changes, gaps, failed, unread):
    """What came out, and the first reasons."""
    parts = []
    if args["checks"]:
        names = ", ".join(dict.fromkeys(one["check"] for one in failed))
        parts.append(f"Failed checks: {names}" if names else
                     "Not everything could be checked" if unread else "Every check passed")
    if args["baseline"]:
        devices = ", ".join(dict.fromkeys(one["device"] for one in changes))
        parts.append(f"{len(changes)} changed on {devices}" if changes else "Nothing changed")
        if gaps:
            parts.append(f"{len(gaps)} not compared")
    lines = [f"{one['device']}: {why}" for one in failed + unread
             for why in one.get("why") or [one["check"]]]
    for one in changes:
        what = f"{one['device']}: {one['feature']} {one.get('key') or ''}"
        lines.append(f"{what} {one['field']} was {one.get('before')}, is {one.get('after')}"
                     if one.get("field") else f"{what} {one['kind']}")
    left = [f"and {len(lines) - SHOWN} more"] if len(lines) > SHOWN else []
    return "\n".join([". ".join(parts), *lines[:SHOWN], *left])

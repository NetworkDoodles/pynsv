from __future__ import annotations

import os

from ansible_collections.networkdoodles.pynsv.plugins.plugin_utils.pynsv import (
    COMMON,
    PynsvAction,
    said,
)


class ActionModule(PynsvAction):
    BYPASS_HOST_LOOP = True         # one task for the whole play: pynsv reads side by side

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        _, args = self.validate_argument_spec({
            "dest": {"type": "path", "required": True},
            "features": {"type": "list", "elements": "str"},
            "genie": {"type": "list", "elements": "str"},
            "hosts": {"type": "list", "elements": "str"},
            **COMMON})
        hosts = self.hosts(args, task_vars)
        dest = self.path(args["dest"])
        if self._task.check_mode:
            return {**result, "skipped": True, "msg": "check mode: no snapshot is taken"}
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        command = ["learn", "--output", dest]
        if args["features"]:
            command += ["--features", ",".join(args["features"])]
        for one in args["genie"] or []:
            command += ["--genie", one]
        before = _written(dest)
        done = self.run_pynsv(args, command, task_vars, hosts)
        result.update(dest=dest, hosts=list(hosts), changed=_written(dest) != before)
        if done.returncode:
            result.update(failed=True, msg=said(done))
        return result


def _written(path):
    return os.stat(path).st_mtime_ns if os.path.exists(path) else None

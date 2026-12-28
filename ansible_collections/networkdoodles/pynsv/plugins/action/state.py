from __future__ import annotations

import json
import os
import tempfile

from ansible_collections.networkdoodles.pynsv.plugins.plugin_utils.pynsv import (
    COMMON,
    PynsvAction,
    said,
)


class ActionModule(PynsvAction):
    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        common = {name: spec for name, spec in COMMON.items() if name != "workers"}
        _, args = self.validate_argument_spec({
            "features": {"type": "list", "elements": "str"}, **common})
        args["workers"] = 1
        name = task_vars["inventory_hostname"]
        with tempfile.TemporaryDirectory(prefix="pynsv-") as room:
            file = os.path.join(room, "state.json")
            command = ["learn", "--output", file]
            if args["features"]:
                command += ["--features", ",".join(args["features"])]
            done = self.run_pynsv(args, command, task_vars, [name])
            if done.returncode and not os.path.exists(file):
                return {**result, "failed": True, "msg": said(done)}
            with open(file, encoding="utf-8") as opened:
                entry = json.load(opened)["devices"][name]
        # Each feature is one table: {"neighbors": {key: row}}. Hand out the table itself.
        state = {feature: next((of for of in data.values() if isinstance(of, dict)), {})
                 for feature, data in entry["features"].items()}
        errors = entry.get("errors") or {}
        result.update(changed=False, state=state, errors=errors,
                      unsupported=entry.get("unsupported") or {})
        if errors:
            result.update(failed=True, msg="; ".join(
                "{}: {}".format(*one) for one in errors.items()))
        return result

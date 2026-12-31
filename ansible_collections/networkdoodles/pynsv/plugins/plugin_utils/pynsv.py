"""Runs the pynsv command for the hosts of a play.

It is a program of its own and not an import, so Ansible and pyNSV can have different Pythons.
Logins go to it in its environment, never in a file or on the command line.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

from ansible.errors import AnsibleActionFail
from ansible.module_utils.common.text.converters import to_text
from ansible.plugins.action import ActionBase

PLATFORMS = {
    "ios": "iosxe", "iosxe": "iosxe", "cisco.ios.ios": "iosxe",
    "nxos": "nxos", "cisco.nxos.nxos": "nxos",
    "eos": "eos", "arista.eos.eos": "eos",
    "iosxr": "iosxr", "cisco.iosxr.iosxr": "iosxr",
    "asa": "asa", "cisco.asa.asa": "asa",
    "junos": "junos", "junipernetworks.junos.junos": "junos",
}
PASSWORDS = ("ansible_password", "ansible_ssh_pass", "ansible_ssh_password")
# Shared by every module of the collection.
COMMON = {
    "known_hosts": {"type": "path"},
    "workers": {"type": "int", "default": 10},
    "replay": {"type": "path"},
    "executable": {"type": "str", "default": "pynsv"},
}


class PynsvAction(ActionBase):
    """What the three modules share."""

    TRANSFERS_FILES = False
    _requires_connection = False

    def path(self, name):
        """A path on this machine. Relative ones start at the playbook."""
        return self._loader.path_dwim(name)

    def hosts(self, args, task_vars):
        names = args.get("hosts") or task_vars.get("ansible_play_hosts") or []
        unknown = [name for name in names if name not in task_vars["hostvars"]]
        if unknown:
            raise AnsibleActionFail("not in the inventory: {}".format(", ".join(unknown)))
        if not names:
            raise AnsibleActionFail("there are no hosts to read")
        return names

    def run_pynsv(self, args, command, task_vars, hosts=None):
        """Run a pynsv command. ``hosts`` are written to a testbed for it, without logins."""
        program = shutil.which(args["executable"]) or shutil.which(
            args["executable"], path=os.path.dirname(sys.executable))
        if not program:
            raise AnsibleActionFail(f"'{args['executable']}' isn't on this machine. "
                                    'Install it with: pip install "pynsv[ssh]"')
        env = dict(os.environ)
        with tempfile.TemporaryDirectory(prefix="pynsv-") as room:
            command = [program] + command
            if hosts:
                testbed = os.path.join(room, "testbed.yaml")
                devices = {to_text(name): _device(name, task_vars["hostvars"][name], number, env)
                           for number, name in enumerate(hosts)}
                with open(testbed, "w", encoding="utf-8") as file:
                    json.dump({"devices": devices}, file)       # which is YAML, too
                command += ["--testbed", testbed, "--workers", str(args["workers"])]
                for option in ("known_hosts", "replay"):
                    if args[option]:
                        command += ["--" + option.replace("_", "-"), self.path(args[option])]
            return subprocess.run(command, env=env, stdin=subprocess.DEVNULL, check=False,
                                  capture_output=True, encoding="utf-8", errors="replace")


def said(done):
    """What went wrong, from a command that gave no answer."""
    lines = [line.strip() for line in done.stderr.splitlines() if line.strip()]
    # A table a platform doesn't have is no failure, so it isn't named next to one.
    text = "\n".join([line for line in lines if not line.startswith("not supported:")] or lines)
    return text or f"pynsv stopped with exit code {done.returncode}"


def _device(name, known, number, env):
    system = known.get("pynsv_platform") or known.get("ansible_network_os") or ""
    platform = PLATFORMS.get(to_text(system))
    if not platform:
        what = f"'{system}'" if system else "a host without a platform"
        raise AnsibleActionFail(f"{name}: pyNSV can't read {what}. Set ansible_network_os or "
                                f"pynsv_platform to one of: {', '.join(sorted(PLATFORMS))}")
    device = {"host": to_text(known.get("ansible_host") or name), "platform": platform}
    port = known.get("pynsv_port")
    if port is None and to_text(known.get("ansible_connection") or "ssh") in (
            "ssh", "network_cli", "ansible.netcommon.network_cli"):
        port = known.get("ansible_port")        # that of an API is no use for SSH
    if port:
        device["port"] = int(port)
    for option in ("legacy_ssh", "check_host_key", "jump"):
        value = known.get("pynsv_" + option)
        if value is not None:
            device[option] = value
    user = known.get("ansible_user") or known.get("ansible_ssh_user")
    password = next((known.get(one) for one in PASSWORDS if known.get(one)), None)
    # Without these, pynsv looks for PYNSV_USERNAME and PYNSV_PASSWORD.
    for field, value in (("username_env", user), ("password_env", password),
                         ("enable_env", known.get("ansible_become_password"))):
        if value:
            device[field] = f"PYNSV_HOST_{number}_{field[:-4].upper()}"
            env[device[field]] = to_text(value)
    return device

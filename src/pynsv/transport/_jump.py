"""Reaching a device through a jump host, with the ``ssh`` program."""
from __future__ import annotations

import os
import re
import shlex
import shutil
import sys
import tempfile
from pathlib import Path

from .. import logins
from ..inventory import Device, JumpHost
from . import TransportError

# Hands the password to ssh when it asks for one, and says no to everything else, such as a
# one-time code. The password stays where it is: this file holds the variable's name, and for one
# in the vault, how to ask pyNSV for it.
_ASKPASS = """\
#!/bin/sh
case "$1" in
  *[Pp]assword*) printf '%s\\n' "${NAME}";;
  *) exit 1;;
esac
"""
_FROM_VAULT = """\
#!/bin/sh
case "$1" in
  *[Pp]assword*) exec PYTHON -P -m pynsv.logins NAME;;
  *) exit 1;;
esac
"""


class JumpSetup:
    """The files one login through a jump host needs. They are gone after ``close``.

    The hop is a second ``ssh``, started by the first. It never asks anything in the terminal the
    device's login runs in: there, the answer would be the device's password.
    """

    def __init__(self, device: Device, jump: JumpHost, host_key_args: list[str]) -> None:
        self.device, self.jump = device, jump
        self._folder = Path(tempfile.mkdtemp(prefix="pynsv-"))       # only its owner can read it
        self._said = self._folder / "said"
        try:
            self.args = ["-F", str(self._config(host_key_args))]
        except BaseException:
            self.close()
            raise

    def _config(self, host_key_args: list[str]) -> Path:
        jump = self.jump
        username = logins.get(jump.username_env)
        command = ["ssh", "-W", "[%h]:%p", "-p", str(jump.port),
                   *(["-l", username] if username else []),
                   "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10",
                   # What the person's own settings say of a jump host mustn't lead back here
                   "-o", "NumberOfPasswordPrompts=1",
                   # ssh replaces % signs once for the outer command and once for this one
                   *(arg.replace("%", "%%") for arg in host_key_args)]
        if logins.get(jump.password_env):
            askpass = self._folder / "askpass"
            how = _ASKPASS if os.environ.get(jump.password_env) else _FROM_VAULT
            askpass.write_text(how.replace("NAME", jump.password_env).replace(
                "PYTHON", shlex.quote(sys.executable)), encoding="utf-8")
            askpass.chmod(0o700)
            command = ["env", f"SSH_ASKPASS={askpass}", "SSH_ASKPASS_REQUIRE=force", *command]
        else:
            command += ["-o", "BatchMode=yes"]
        line = f"{shlex.join([*command, '--', jump.host])} 2>{shlex.quote(str(self._said))}"
        if "\n" in line:
            raise TransportError(f"{self.device.name}: a jump host can't have a line break in it")
        config = self._folder / "config"
        # Naming a file makes ssh skip the usual two, so they are read from here. What comes
        # first counts.
        config.write_text(f"ProxyCommand {line}\nInclude ~/.ssh/config\n"
                          "Include /etc/ssh/ssh_config\n", encoding="utf-8")
        return config

    def why(self) -> str | None:
        """What the jump host's own login said went wrong, if it did."""
        try:
            said = self._said.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        return explain(self.device, self.jump, said)

    def close(self) -> None:
        shutil.rmtree(self._folder, ignore_errors=True)


def explain(device: Device, jump: JumpHost, said: str) -> str | None:
    """What went wrong at the jump host or behind it, in words that say what to do about it."""
    where = f"the jump host {jump.host} port {jump.port}"
    low = said.lower()
    if "identification has changed" in low:
        name = jump.host if jump.port == 22 else f"[{jump.host}]:{jump.port}"
        return (f"the SSH key of {where} has changed since it was last seen. Find out why before "
                f"you forget the old one with: ssh-keygen -R '{name}'")
    if "host key verification failed" in low:
        return (f"the SSH key of {where} isn't among the known ones. Compare it with the jump "
                "host before you add it")
    if "permission denied" in low or "too many authentication failures" in low:
        return (f"{where} refused the login. pyNSV uses your SSH key, or the password in "
                f"{jump.password_env}")
    if "could not resolve hostname" in low and "open failed" not in low:
        return f"there is no host named {jump.host} (the jump host)"
    behind = re.search(r"open failed: (.*)", said)
    if behind:
        return (f"{where} let pyNSV in, but can't reach {device.host} port {device.port}: "
                f"{behind.group(1).strip()}")
    failed = re.search(r"connect to host .*: (.*)", said)
    if failed:
        return f"can't reach {where}: {failed.group(1).strip()}"
    return None

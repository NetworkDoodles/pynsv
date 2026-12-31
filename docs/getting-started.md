# Getting started

## Install

```bash
pip install pynsv              # models, snapshots, diffs, the pytest plugin, replay
pip install "pynsv[ssh]"       # adds SSH, for talking to real devices
pip install "pynsv[genie]"     # adds Genie's parser library for other show commands
pip install "pynsv[anta]"      # adds Arista's own tests, with SSH
pip install "pynsv[mcp]"       # adds the MCP server, pynsv-mcp (from 0.2.0)
pip install "pynsv[vault]"     # adds the encrypted file for logins (from 0.6.0)
```

Python 3.11 or newer.

## Try it without a network

The example replays recorded output for two devices, before and after a change
that takes down a link. It lives in the repository, so this part starts from a
clone.

```bash
git clone https://gitlab.com/networkdoodles/pynsv.git && cd pynsv
uv sync
cd examples/prepost

# Compare two points in time
uv run pynsv learn --testbed testbed.yaml --replay recordings/after -o after.snapshot.json
uv run pynsv diff baseline.json after.snapshot.json
```

```
leaf1  bgp  ~ neighbors / default|10.0.12.2 / address_families / ipv4 / prefixes_received: 12 -> None
leaf1  bgp  ~ neighbors / default|10.0.12.2 / state: 'established' -> 'idle'
leaf1  interfaces  ~ interfaces / Ethernet1 / oper_up: True -> False
leaf1  interfaces  ^ interfaces / Management1 / in_errors: 0 -> 17
r1  interfaces  ^ interfaces / GigabitEthernet1 / in_errors: 3 -> 9

5 changes.
```

The two lines marked `^` are error counters that went up, on ports the change
didn't touch. A diff always lists those. A counter that stayed or fell is left
out unless you pass `--include-volatile`.

The same check as a test, which fails on the device that changed:

```bash
uv run pytest --testbed testbed.yaml --replay recordings/after
```

A baseline says what the network was like. [Checks in YAML](checks.md) say what it must
be like, and take no Python:

```bash
uv run pynsv check --checks checks.yaml --testbed testbed.yaml --replay recordings/after
```

## Against real devices

```yaml
# lab.yaml
devices:
  leaf1:
    host: 192.0.2.11
    platform: eos        # iosxe, iosxr, nxos, asa, eos or junos
```

```bash
pip install "pynsv[ssh]"
export PYNSV_USERNAME=... PYNSV_PASSWORD=...
pynsv learn --testbed lab.yaml --record recordings/today -o today.snapshot.json
```

Passwords are read from the environment, or from an [encrypted vault](vault.md), and are not
accepted in the testbed file. An ASA also asks for an enable password: set `PYNSV_ENABLE` if it isn't the
login's own password. `--record` saves what each device said, with passwords and keys removed,
so the run can be replayed later or turned into a test case. Read a recording
before you share it: the scrubbing is a safety net, not a guarantee.

Three things real networks need:

- **Old switches.** IOS 15 and older only offer SHA-1 key exchange and `ssh-rsa`
  host keys. Add `legacy_ssh: true` to that device in the testbed; it applies to
  that device only.
- **Host keys.** pyNSV remembers a device's SSH key the first time it logs in, in
  `~/.ssh/known_hosts`, and refuses to log in if the key is a different one later.
  `check_host_key: strict` also refuses a device whose key isn't known yet. A lab
  node gets new keys whenever it is rebuilt: set `check_host_key: false` for it,
  and leave the check on for anything real.
  `--known-hosts FILE` keeps the keys in a file of your own, for a
  [pipeline](ci.md).
- **Features a device doesn't have.** A switch with no BGP in its image answers
  `% Invalid input`. That is reported as "not supported" in the snapshot and is
  not a failure.

## Through a jump host

Name it once, and every device is reached through it:

```yaml
# lab.yaml
jump: bastion.example.net
devices:
  leaf1: {host: 192.0.2.11, platform: eos}
  leaf2: {host: 192.0.2.12, platform: eos, jump: false}      # this one directly
  leaf3:
    host: 192.0.2.13
    platform: eos
    jump: {host: other.example.net, port: 2222}
```

pyNSV logs in to the jump host with your SSH key. If it takes a password instead, set that in
the environment, apart from the devices' own login:

```bash
export PYNSV_JUMP_USERNAME=... PYNSV_JUMP_PASSWORD=...
```

- The devices' password is never given to the jump host.
- The jump host's key is always checked, also for a device with `check_host_key: false`. Its own
  `check_host_key` can be set next to `host`, and so can `username_env` and `password_env` if
  you have more than one.
- A jump host that asks for a one-time code doesn't work. One that needs another jump host first
  does if `~/.ssh/config` says how to reach it, except on Windows.

## On Windows

The same commands work in PowerShell, where the login is set like this:

```powershell
$env:PYNSV_USERNAME = "..."
$env:PYNSV_PASSWORD = "..."
```

There, pyNSV logs in with [Netmiko](https://github.com/ktbyers/netmiko), which `pynsv[ssh]`
installs by itself, and needs no `ssh` program. That makes for three differences:

- `~/.ssh/config` isn't read. Host keys are kept in `.ssh\known_hosts` in your user folder.
- A device that needs `legacy_ssh: true` also needs an older Paramiko:
  `pip install "paramiko<5"`.
- The [Ansible collection](ansible.md) needs WSL, because Ansible itself does.

In WSL, everything is as on Linux.
